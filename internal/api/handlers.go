package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netmon/internal/app"
	"netmon/internal/capture"
	"netmon/internal/config"
	"netmon/internal/events"
	"netmon/internal/platform"
	"netmon/internal/statistics"
	"netmon/internal/storage"
)

func (s *Server) routes(m *http.ServeMux) {
	m.HandleFunc("GET /api/status", wrap(s.status))
	m.HandleFunc("GET /api/interfaces", wrap(s.interfaces))
	m.HandleFunc("GET /api/events", wrap(s.listEvents))
	m.HandleFunc("GET /api/events/stream", s.stream)
	m.HandleFunc("GET /api/events/{id}", wrap(s.getEvent))
	m.HandleFunc("GET /api/events/{id}/payload", wrap(s.payload))
	m.HandleFunc("GET /api/applications", wrap(s.applications))
	m.HandleFunc("GET /api/destinations", wrap(s.destinations))
	m.HandleFunc("GET /api/connections", wrap(s.connections))
	m.HandleFunc("GET /api/statistics", wrap(s.statistics))
	m.HandleFunc("GET /api/sessions", wrap(s.listSessions))
	m.HandleFunc("GET /api/sessions/{id}", wrap(s.getSession))
	m.HandleFunc("POST /api/sessions", wrap(s.createSession))
	m.HandleFunc("PATCH /api/sessions/{id}", wrap(s.renameSession))
	m.HandleFunc("DELETE /api/sessions/{id}", wrap(s.deleteSession))
	m.HandleFunc("POST /api/capture/start", wrap(s.captureStart))
	m.HandleFunc("POST /api/capture/stop", wrap(s.captureStop))
	m.HandleFunc("POST /api/proxy/enable", wrap(s.proxyEnable))
	m.HandleFunc("POST /api/proxy/disable", wrap(s.proxyDisable))
	m.HandleFunc("POST /api/https/enable", wrap(s.httpsToggle(true)))
	m.HandleFunc("POST /api/https/disable", wrap(s.httpsToggle(false)))
	m.HandleFunc("POST /api/ca/generate", wrap(s.caGenerate))
	m.HandleFunc("POST /api/ca/install", wrap(s.caInstall))
	m.HandleFunc("POST /api/ca/uninstall", wrap(s.caUninstall))
	m.HandleFunc("GET /api/ca/cert", wrap(s.caCert))
	m.HandleFunc("GET /api/settings", wrap(s.getSettings))
	m.HandleFunc("PUT /api/settings", wrap(s.putSettings))
	m.HandleFunc("POST /api/export", wrap(s.export))
	m.HandleFunc("POST /api/auth/launch", wrap(s.launchToken))
}

func (s *Server) launchToken(w http.ResponseWriter, r *http.Request) *apiErr {
	writeJSON(w, 200, map[string]string{"token": s.NewLaunchToken()})
	return nil
}

// ---------- status ----------

func (s *Server) status(w http.ResponseWriter, r *http.Request) *apiErr {
	a := s.app
	cfg := a.Cfg.Get()
	cs := a.Engine.Status()
	var sess any
	if act := a.Store.Active(); act != nil {
		m := act.Meta()
		sess = map[string]any{"id": m.ID, "name": m.Name, "status": m.Status, "startedAt": m.StartedAt, "eventCount": m.EventCount}
	}
	ca := map[string]any{"exists": false, "trusted": false}
	if c := a.CurrentCA(); c != nil {
		inKC, trusted := a.TrustStatus()
		ca = map[string]any{"exists": true, "trusted": trusted, "inKeychain": inKC, "fingerprint": c.Fingerprint(), "notAfter": c.Certificate().NotAfter,
			"path": c.Path(), "subject": c.Certificate().Subject.String()}
	}
	var qlen, qcap int = a.Pipe.QueueLen(), a.Pipe.QueueCap()
	var wlen int
	var serr int64 = a.Pipe.StorageErrors.Load()
	var total int64
	if act := a.Store.Active(); act != nil {
		wlen, serr, total = act.QueueLen(), serr+act.StorageErrors(), act.Meta().EventCount
	}
	capInfo := map[string]any{"running": cs.Running, "mode": cs.Mode, "interfaces": orEmpty(cs.Interfaces), "packetsSeen": cs.PacketsSeen,
		"packetsDropped": cs.PacketsDropped, "rawRecording": cs.RawRecording, "enabled": cfg.Capture.Enabled}
	if cs.Error != "" {
		capInfo["error"] = cs.Error
	}
	if cs.Hint != "" {
		capInfo["hint"] = cs.Hint
	}
	svcs, _ := a.Sys.Services(r.Context())
	st, _ := a.Sys.LoadState()
	writeJSON(w, 200, map[string]any{
		"version": app.Version, "startedAt": a.Started, "uptimeSec": int(time.Since(a.Started).Seconds()),
		"platform":  map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH, "osVersion": platform.OSVersion()},
		"dashboard": s.srv.Addr, "session": sess, "capture": capInfo,
		"proxy": map[string]any{"listening": a.Proxy.Listening(), "addr": a.Proxy.Addr(), "interceptHTTPS": cfg.Proxy.InterceptHTTPS,
			"systemProxyEnabled": st.Active, "services": orEmpty(svcs), "activeConnections": a.Proxy.Active(),
			"transactions": a.Proxy.Txns.Load(), "tunnels": a.Proxy.Tunnels.Load(), "failed": a.Proxy.Failed.Load(), "error": a.ProxyError()},
		"ca": ca,
		"pipeline": map[string]any{"queueLen": qlen, "queueCap": qcap, "droppedEvents": a.Pipe.Dropped.Load(), "storageErrors": serr,
			"writerQueueLen": wlen, "eventsTotal": total, "droppedNoSession": a.Pipe.DroppedNoSess.Load(), "sseDropped": a.Hub.Dropped.Load()},
		"privileges":       map[string]any{"isRoot": platform.IsElevated(), "bpfReadable": capture.CanCaptureDirectly(), "agentSocketPresent": fileExists(capture.DefaultAgentSocket(a.DataDir))},
		"unsafeUnredacted": cfg.Privacy.UnsafeCaptureUnredacted, "redaction": a.Red.Enabled(), "csrf": s.csrf,
	})
	return nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func orEmpty[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) *apiErr {
	writeJSON(w, 200, capture.ListInterfaces(s.app.Cfg.Get().Capture.Interfaces))
	return nil
}

// ---------- events ----------

// sessionFor resolves ?session=: "" means the active session, or the newest one.
func (s *Server) sessionFor(id string) (*storage.Session, *apiErr) {
	if id == "" {
		if act := s.app.Store.Active(); act != nil {
			return act, nil
		}
		l := s.app.Store.List()
		if len(l) == 0 {
			return nil, nil
		}
		id = l[0].ID
	}
	sess, err := s.app.Store.Open(id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, notFound("session not found")
		}
		return nil, badRequest(err.Error())
	}
	if err := sess.WaitIndex(); err != nil {
		return nil, internal(err)
	}
	return sess, nil
}

func parseLimit(q url.Values, def, max int) (int, *apiErr) {
	v := q.Get("limit")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, badRequest(fmt.Sprintf("limit must be 1..%d", max))
	}
	return n, nil
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	f, err := storage.ParseFilter(q)
	if err != nil {
		return badRequest(err.Error())
	}
	limit, e := parseLimit(q, 200, 1000)
	if e != nil {
		return e
	}
	cursor := q.Get("cursor")
	if !storage.ValidCursor(cursor) {
		return badRequest("invalid cursor")
	}
	sortKey := q.Get("sort")
	if !storage.ValidSort(sortKey) {
		return badRequest("invalid sort field")
	}
	if o := q.Get("order"); o != "" && o != "asc" && o != "desc" {
		return badRequest("order must be asc or desc")
	}
	if d := q.Get("dir"); d != "" && d != "asc" && d != "desc" {
		return badRequest("dir must be asc or desc")
	}
	sess, e := s.sessionFor(q.Get("session"))
	if e != nil {
		return e
	}
	if sess == nil {
		writeJSON(w, 200, map[string]any{"events": []any{}, "nextCursor": "", "total": 0, "indexTruncated": false})
		return nil
	}
	res := sess.Index().Query(f, storage.Page{Limit: limit, Cursor: cursor, Asc: q.Get("order") == "asc", Sort: sortKey, SortAsc: q.Get("dir") == "asc"})
	writeJSON(w, 200, map[string]any{"events": orEmpty(res.Items), "nextCursor": res.NextCursor, "total": res.Total, "indexTruncated": res.Truncated})
	return nil
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) *apiErr {
	sess, e := s.sessionFor(r.URL.Query().Get("session"))
	if e != nil {
		return e
	}
	if sess == nil {
		return notFound("event not found")
	}
	ev, err := sess.Get(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return notFound("event not found")
		}
		return internal(err)
	}
	writeJSON(w, 200, ev)
	return nil
}

func (s *Server) payload(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	sess, e := s.sessionFor(q.Get("session"))
	if e != nil {
		return e
	}
	if sess == nil {
		return notFound("event not found")
	}
	ev, err := sess.Get(r.PathValue("id"))
	if err != nil {
		return notFound("event not found")
	}
	var body *events.Body
	var wsRef string
	switch q.Get("part") {
	case "request":
		if ev.HTTP != nil {
			body = ev.HTTP.Request.Body
		}
	case "response":
		if ev.HTTP != nil && ev.HTTP.Response != nil {
			body = ev.HTTP.Response.Body
		}
	case "ws":
		if ev.WebSocket != nil {
			wsRef = ev.WebSocket.PayloadRef
			if wsRef == "" && ev.WebSocket.Text != "" {
				body = &events.Body{Inline: ev.WebSocket.Text}
			}
		}
	default:
		return badRequest("part must be request, response or ws")
	}
	// payloads are inert downloads: never rendered by the browser
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="payload.bin"`)
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	ref := wsRef
	if body != nil {
		ref = body.PayloadRef
		if ref == "" {
			h.Set("Content-Length", strconv.Itoa(len(body.Inline)))
			_, _ = io.WriteString(w, body.Inline)
			return nil
		}
	}
	if ref == "" {
		return notFound("no payload for this part")
	}
	f, err := sess.OpenPayload(ref)
	if err != nil {
		return notFound("payload unavailable")
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		h.Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	_, _ = io.Copy(w, f)
	return nil
}

// ---------- stream (SSE) ----------

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	f, err := storage.ParseFilter(r.URL.Query())
	if err != nil {
		writeErr(w, badRequest(err.Error()))
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, &apiErr{500, "internal", "streaming unsupported", nil})
		return
	}
	sub := s.app.Hub.Subscribe(f)
	if sub == nil {
		writeErr(w, &apiErr{429, "too_many_streams", "too many open event streams", nil})
		return
	}
	defer s.app.Hub.Unsubscribe(sub)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fmt.Fprint(w, "retry: 2000\n\n")
	fl.Flush()

	var last uint64
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseUint(le, 10, 64); err == nil {
			if act := s.app.Store.Active(); act != nil {
				items, complete := act.Index().After(n, f, 5000)
				if !complete {
					fmt.Fprint(w, "event: reset\ndata: {}\n\n")
				}
				for _, it := range items {
					writeSSE(w, it)
					last = it.Seq
				}
				if len(items) == 0 {
					last = n
				}
				fl.Flush()
			}
		}
	}
	hb := time.NewTicker(15 * time.Second)
	defer hb.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case it := <-sub.C:
			if it.Seq <= last && last != 0 {
				continue
			}
			writeSSE(w, it)
			if n := sub.TakeDropped(); n > 0 {
				fmt.Fprintf(w, "event: dropped\ndata: {\"count\":%d}\n\n", n)
			}
			// batch: drain whatever is already queued before flushing
			for drained := false; !drained; {
				select {
				case it := <-sub.C:
					writeSSE(w, it)
				default:
					drained = true
				}
			}
			fl.Flush()
		case <-hb.C:
			fmt.Fprint(w, ": hb\n\n")
			if n := sub.TakeDropped(); n > 0 {
				fmt.Fprintf(w, "event: dropped\ndata: {\"count\":%d}\n\n", n)
			}
			fl.Flush()
		}
	}
}

func writeSSE(w io.Writer, it events.Summary) {
	b, _ := jsonMarshal(it)
	fmt.Fprintf(w, "id: %d\nevent: event\ndata: %s\n\n", it.Seq, b)
}

// ---------- aggregates ----------

func (s *Server) stats(r *http.Request) (*statistics.Aggregator, *apiErr) {
	id := r.URL.Query().Get("session")
	if id == "" && s.app.Store.Active() == nil {
		if l := s.app.Store.List(); len(l) > 0 {
			id = l[0].ID
		}
	}
	agg, err := s.app.Stats(id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, notFound("session not found")
		}
		return nil, badRequest(err.Error())
	}
	return agg, nil
}

func (s *Server) applications(w http.ResponseWriter, r *http.Request) *apiErr {
	agg, e := s.stats(r)
	if e != nil {
		return e
	}
	writeJSON(w, 200, orEmpty(agg.Applications()))
	return nil
}

func (s *Server) destinations(w http.ResponseWriter, r *http.Request) *apiErr {
	agg, e := s.stats(r)
	if e != nil {
		return e
	}
	writeJSON(w, 200, orEmpty(agg.Destinations()))
	return nil
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	limit, e := parseLimit(q, 1000, 5000)
	if e != nil {
		return e
	}
	writeJSON(w, 200, orEmpty(s.app.Engine.Connections(q.Get("active") != "false", limit)))
	return nil
}

func (s *Server) statistics(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	agg, e := s.stats(r)
	if e != nil {
		return e
	}
	live := q.Get("session") == "" || (s.app.Store.Active() != nil && q.Get("session") == s.app.Store.Active().ID())
	active := -1
	if live {
		active = s.app.Engine.ActiveCount()
	}
	snap := agg.Snapshot(active)
	cs := s.app.Engine.Status()
	qcap := s.app.Pipe.QueueCap()
	util := 0.0
	if qcap > 0 {
		util = float64(s.app.Pipe.QueueLen()) / float64(qcap)
	}
	var serr = s.app.Pipe.StorageErrors.Load()
	if act := s.app.Store.Active(); act != nil {
		serr += act.StorageErrors()
	}
	if snap.Series == nil {
		snap.Series = []statisticsBucket{}
	}
	lim := snap.Limitations
	writeJSON(w, 200, map[string]any{
		"totals": snap.Totals, "bucketSec": snap.BucketSec, "series": snap.Series,
		"protocols": orEmpty(snap.Protocols), "topApps": orEmpty(snap.TopApps), "topDomains": orEmpty(snap.TopDomains), "topIPs": orEmpty(snap.TopIPs),
		"coverage": map[string]any{
			"packetsSeen": cs.PacketsSeen, "packetsDropped": cs.PacketsDropped, "eventsDropped": s.app.Pipe.Dropped.Load(),
			"storageErrors": serr, "queueUtilization": util,
			"attributionExact": snap.Attribution.Exact, "attributionCorrelated": snap.Attribution.Correlated, "attributionUnknown": snap.Attribution.Unknown,
			"captureRunning": cs.Running, "proxyRunning": s.app.Proxy.Listening(), "keyOverflow": snap.Overflow,
		},
		"limitations": lim,
	})
	return nil
}

// ---------- sessions ----------

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) *apiErr {
	writeJSON(w, 200, orEmpty(s.app.Store.List()))
	return nil
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) *apiErr {
	in, err := s.app.Store.Get(r.PathValue("id"))
	if err != nil {
		return notFound("session not found")
	}
	files := []string{}
	if ents, err := os.ReadDir(filepath.Join(s.app.DataDir, "sessions", in.ID)); err == nil {
		for _, e := range ents {
			files = append(files, e.Name())
		}
	}
	writeJSON(w, 200, map[string]any{"id": in.ID, "name": in.Name, "status": in.Status, "startedAt": in.StartedAt, "endedAt": in.EndedAt,
		"durationSec": in.DurationSec, "eventCount": in.EventCount, "sizeBytes": in.SizeBytes, "active": in.Active, "config": in.Config, "files": files})
	return nil
}

type nameBody struct {
	Name string `json:"name"`
}

func cleanName(n string) (string, *apiErr) {
	n = strings.TrimSpace(n)
	if len(n) > 120 {
		return "", badRequest("name too long")
	}
	return n, nil
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) *apiErr {
	var b nameBody
	if e := decodeBody(r, &b); e != nil {
		return e
	}
	name, e := cleanName(b.Name)
	if e != nil {
		return e
	}
	sess, err := s.app.StartRecording(name)
	if err != nil {
		return internal(err)
	}
	in, _ := s.app.Store.Get(sess.ID())
	writeJSON(w, 201, in)
	return nil
}

func (s *Server) renameSession(w http.ResponseWriter, r *http.Request) *apiErr {
	var b nameBody
	if e := decodeBody(r, &b); e != nil {
		return e
	}
	name, e := cleanName(b.Name)
	if e != nil || name == "" {
		return badRequest("name required")
	}
	if err := s.app.Store.Rename(r.PathValue("id"), name); err != nil {
		return notFound("session not found")
	}
	in, _ := s.app.Store.Get(r.PathValue("id"))
	writeJSON(w, 200, in)
	return nil
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) *apiErr {
	err := s.app.Store.Delete(r.PathValue("id"))
	switch {
	case errors.Is(err, storage.ErrActive):
		return conflict("the active session cannot be deleted; stop capture first")
	case errors.Is(err, storage.ErrNotFound):
		return notFound("session not found")
	case err != nil:
		return internal(err)
	}
	w.WriteHeader(204)
	return nil
}

// ---------- capture / proxy / https / CA ----------

func (s *Server) captureStart(w http.ResponseWriter, r *http.Request) *apiErr {
	var b nameBody
	if e := decodeBody(r, &b); e != nil {
		return e
	}
	name, e := cleanName(b.Name)
	if e != nil {
		return e
	}
	if _, err := s.app.StartRecording(name); err != nil {
		return internal(err)
	}
	return s.status(w, r)
}

func (s *Server) captureStop(w http.ResponseWriter, r *http.Request) *apiErr {
	s.app.StopRecording()
	return s.status(w, r)
}

type confirmBody struct {
	Confirm bool `json:"confirm"`
}

func needConfirm(r *http.Request) *apiErr {
	var b confirmBody
	if e := decodeBody(r, &b); e != nil {
		return e
	}
	if !b.Confirm {
		return &apiErr{400, "confirmation_required", "this action changes macOS system state and requires {\"confirm\": true}", nil}
	}
	return nil
}

func (s *Server) proxyEnable(w http.ResponseWriter, r *http.Request) *apiErr {
	if e := needConfirm(r); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if _, err := s.app.EnableSystemProxy(ctx); err != nil {
		return &apiErr{500, "system_proxy_failed", err.Error(), nil}
	}
	return s.status(w, r)
}

func (s *Server) proxyDisable(w http.ResponseWriter, r *http.Request) *apiErr {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if err := s.app.DisableSystemProxy(ctx); err != nil {
		return &apiErr{500, "system_proxy_failed", err.Error(), nil}
	}
	return s.status(w, r)
}

func (s *Server) httpsToggle(on bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) *apiErr {
		if on && s.app.CurrentCA() == nil {
			return &apiErr{409, "no_ca", "generate a CA first", nil}
		}
		old := s.app.Cfg.Get()
		if _, err := s.app.Cfg.Update(func(c *config.Config) { c.Proxy.InterceptHTTPS = on }); err != nil {
			return badRequest(err.Error())
		}
		_ = old
		return s.status(w, r)
	}
}

func (s *Server) caGenerate(w http.ResponseWriter, r *http.Request) *apiErr {
	if s.app.CurrentCA() != nil {
		return conflict("a CA already exists; remove it first")
	}
	ca, err := s.app.GenerateCA(false)
	if err != nil {
		return internal(err)
	}
	writeJSON(w, 201, map[string]any{"fingerprint": ca.Fingerprint(), "path": ca.Path()})
	return nil
}

func (s *Server) caInstall(w http.ResponseWriter, r *http.Request) *apiErr {
	if e := needConfirm(r); e != nil {
		return e
	}
	ca := s.app.CurrentCA()
	if ca == nil {
		return &apiErr{409, "no_ca", "generate a CA first", nil}
	}
	// macOS shows its own authorisation dialog; wait for the user.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	err := s.app.Trust.Install(ctx, ca.Path())
	s.app.InvalidateTrust()
	if err != nil {
		return &apiErr{500, "keychain_failed", err.Error(), nil}
	}
	return s.status(w, r)
}

func (s *Server) caUninstall(w http.ResponseWriter, r *http.Request) *apiErr {
	if e := needConfirm(r); e != nil {
		return e
	}
	ca := s.app.CurrentCA()
	if ca == nil {
		return notFound("no CA")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	// interception must stop before trust is removed
	_, _ = s.app.Cfg.Update(func(c *config.Config) { c.Proxy.InterceptHTTPS = false })
	err := s.app.Trust.Uninstall(ctx, ca.Path())
	s.app.InvalidateTrust()
	if err != nil {
		return &apiErr{500, "keychain_failed", err.Error(), nil}
	}
	return s.status(w, r)
}

func (s *Server) caCert(w http.ResponseWriter, r *http.Request) *apiErr {
	ca := s.app.CurrentCA()
	if ca == nil {
		return notFound("no CA")
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="netmon-ca.pem"`)
	_, _ = w.Write(ca.PEM())
	return nil
}

// ---------- settings ----------

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) *apiErr {
	writeJSON(w, 200, s.app.Cfg.Get())
	return nil
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) *apiErr {
	old := s.app.Cfg.Get()
	cur := old
	if e := decodeBody(r, &cur); e != nil {
		return e
	}
	if err := s.app.Cfg.Set(cur); err != nil {
		return badRequest(err.Error())
	}
	cur = s.app.Cfg.Get()
	restart := s.app.ApplyConfig(old, cur)
	writeJSON(w, 200, map[string]any{"settings": cur, "restartRequired": orEmpty(restart)})
	return nil
}

// ---------- export ----------

type exportBody struct {
	Session string            `json:"session"`
	Format  string            `json:"format"`
	Filter  map[string]string `json:"filter"`
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) *apiErr {
	var b exportBody
	if e := decodeBody(r, &b); e != nil {
		return e
	}
	if b.Format == "" {
		b.Format = "jsonl"
	}
	ct := map[string]string{"jsonl": "application/x-ndjson", "json": "application/json", "csv": "text/csv", "har": "application/json"}[b.Format]
	if ct == "" {
		return badRequest("format must be jsonl, json, csv or har")
	}
	q := url.Values{}
	for k, v := range b.Filter {
		q.Set(k, v)
	}
	f, err := storage.ParseFilter(q)
	if err != nil {
		return badRequest(err.Error())
	}
	if len(f.Types) == 0 && f.Flow == "" && f.Conn == "" {
		f.Types = map[events.Type]bool{} // export everything, including connection_open
		for _, t := range []events.Type{events.ConnectionOpen, events.ConnectionClose, events.DNSQuery, events.DNSResponse, events.HTTPTransaction,
			events.TLSHandshake, events.WebSocketMessage, events.NetworkFlow, events.CaptureError} {
			f.Types[t] = true
		}
	}
	sess, e := s.sessionFor(b.Session)
	if e != nil {
		return e
	}
	if sess == nil {
		return notFound("no session to export")
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netmon-%s.%s"`, sess.ID(), b.Format))
	if _, err := storage.Export(r.Context(), sess, f, b.Format, w); err != nil {
		s.app.Log.Warn("export failed", "err", err)
	}
	return nil
}
