// Package api serves the REST + SSE interface and the embedded dashboard. It
// binds to loopback only and validates Host, Origin, session cookie and CSRF
// token on every request.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"netmon/internal/app"
	"netmon/internal/security"
)

type Server struct {
	app    *app.App
	static fs.FS
	srv    *http.Server

	bearer  string // master token for CLI use (written to runtime.json)
	session string // value of the session cookie
	csrf    string
	port    string

	mu     sync.Mutex
	launch map[string]time.Time
}

func New(a *app.App, static fs.FS) *Server {
	return &Server{app: a, static: static, bearer: security.RandomToken(32), session: security.RandomToken(32),
		csrf: security.RandomToken(16), launch: map[string]time.Time{}}
}

func (s *Server) BearerToken() string { return s.bearer }

// NewLaunchToken mints a single-use token that signs a browser in.
func (s *Server) NewLaunchToken() string {
	t := security.RandomToken(24)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.launch {
		if now.After(exp) {
			delete(s.launch, k)
		}
	}
	s.launch[t] = now.Add(5 * time.Minute)
	return t
}

func (s *Server) useLaunch(t string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.launch[t]
	if ok {
		delete(s.launch, t)
	}
	return ok && time.Now().Before(exp)
}

// Start listens on addr (loopback only) and returns the bound address.
func (s *Server) Start(ctx context.Context, addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	_, s.port, _ = net.SplitHostPort(ln.Addr().String())
	s.srv = &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.app.Log.Error("api server", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(c)
		_ = s.srv.Close()
	}()
	return ln.Addr().String(), nil
}

func (s *Server) allowedHost(h string) bool {
	h = strings.ToLower(h)
	for _, ok := range []string{"127.0.0.1:" + s.port, "localhost:" + s.port, "[::1]:" + s.port} {
		if h == ok {
			return true
		}
	}
	return false
}

type apiErr struct {
	Status  int
	Code    string
	Message string
	Details map[string]any
}

func (e *apiErr) Error() string { return e.Message }

func badRequest(msg string) *apiErr { return &apiErr{400, "invalid_argument", msg, nil} }
func notFound(msg string) *apiErr   { return &apiErr{404, "not_found", msg, nil} }
func conflict(msg string) *apiErr   { return &apiErr{409, "conflict", msg, nil} }
func internal(err error) *apiErr    { return &apiErr{500, "internal", err.Error(), nil} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *apiErr) {
	body := map[string]any{"code": e.Code, "message": e.Message}
	if e.Details != nil {
		body["details"] = e.Details
	}
	writeJSON(w, e.Status, map[string]any{"error": body})
}

type handlerFunc func(w http.ResponseWriter, r *http.Request) *apiErr

func wrap(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if e := h(w, r); e != nil {
			writeErr(w, e)
		}
	}
}

func (s *Server) authenticated(r *http.Request) (ok, viaCookie bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") && security.TokenEqual(strings.TrimPrefix(h, "Bearer "), s.bearer) {
		return true, false
	}
	if c, err := r.Cookie("netmon_session"); err == nil && security.TokenEqual(c.Value, s.session) {
		return true, true
	}
	return false, false
}

func (s *Server) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && s.allowedHost(u.Host) && u.Scheme == "http"
}

func secHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	static := http.FileServerFS(s.static)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if t := r.URL.Query().Get("token"); t != "" {
				if !s.useLaunch(t) {
					http.Error(w, "invalid or expired launch token; run `netmon open`", http.StatusUnauthorized)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "netmon_session", Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
				http.SetCookie(w, &http.Cookie{Name: "netmon_csrf", Value: s.csrf, Path: "/", SameSite: http.SameSiteStrictMode})
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			if ok, _ := s.authenticated(r); !ok {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `<!doctype html><title>netmon</title><body style="font:15px system-ui;background:#0b0f14;color:#cbd5e1;padding:3em"><h2>netmon</h2><p>This dashboard needs a signed-in session.</p><p>Run <code>netmon open</code> in a terminal to open it.</p>`)
				return
			}
			// refresh csrf cookie (it is not secret from the signed-in page)
			http.SetCookie(w, &http.Cookie{Name: "netmon_csrf", Value: s.csrf, Path: "/", SameSite: http.SameSiteStrictMode})
		}
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secHeaders(w)
		if !s.allowedHost(r.Host) { // DNS-rebinding protection
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if !s.originOK(r) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			ok, viaCookie := s.authenticated(r)
			if !ok {
				writeErr(w, &apiErr{401, "unauthorized", "session required; run `netmon open`", nil})
				return
			}
			if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead {
				if !security.TokenEqual(r.Header.Get("X-CSRF-Token"), s.csrf) {
					writeErr(w, &apiErr{403, "csrf", "missing or invalid X-CSRF-Token", nil})
					return
				}
				if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
					writeErr(w, &apiErr{403, "csrf", "cross-site request refused", nil})
					return
				}
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.ContentLength != 0 &&
				!strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeErr(w, &apiErr{415, "unsupported_media_type", "Content-Type must be application/json", nil})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func decodeBody(r *http.Request, v any) *apiErr {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON body: " + err.Error())
	}
	return nil
}
