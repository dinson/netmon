package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"netmon/internal/certificates"
	"netmon/internal/config"
	"netmon/internal/events"
	"netmon/internal/security"
)

type sink struct {
	mu sync.Mutex
	ev []*events.Event
}

func (s *sink) Emit(e *events.Event) { s.mu.Lock(); s.ev = append(s.ev, e); s.mu.Unlock() }
func (s *sink) wait(t *testing.T, typ events.Type, n int) []*events.Event {
	t.Helper()
	for i := 0; i < 200; i++ {
		s.mu.Lock()
		var out []*events.Event
		for _, e := range s.ev {
			if e.EventType == typ {
				out = append(out, e)
			}
		}
		s.mu.Unlock()
		if len(out) >= n {
			return out
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %d %s events", n, typ)
	return nil
}

type store struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *store) WritePayload(n string, d []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[n] = d
	return "payloads/" + n, nil
}

type env struct {
	srv   *Server
	sink  *sink
	ca    *certificates.Authority
	cfg   *config.Config
	store *store
	mu    sync.Mutex
}

func newEnv(t *testing.T, upstreamRoots *x509.CertPool) *env {
	t.Helper()
	ca, err := certificates.Generate(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Proxy.Listen = "127.0.0.1:0"
	cfg.Proxy.InterceptHTTPS = true
	e := &env{sink: &sink{}, ca: ca, cfg: &cfg, store: &store{m: map[string][]byte{}}}
	e.srv = New(Deps{
		Config: func() config.Config { e.mu.Lock(); defer e.mu.Unlock(); return *e.cfg },
		CA:     func() *certificates.Authority { return ca }, Sink: e.sink, Red: security.NewRedactor(true, nil),
		Payloads: func() PayloadStore { return e.store }, UpstreamRoots: upstreamRoots,
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := e.srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.srv.Stop)
	return e
}

func (e *env) set(f func(*config.Config)) { e.mu.Lock(); f(e.cfg); e.mu.Unlock() }

func (e *env) client(trustCA bool) *http.Client {
	pu, _ := url.Parse("http://" + e.srv.Addr())
	tc := &tls.Config{}
	if trustCA {
		tc.RootCAs = e.ca.Pool()
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: tc, ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestPlainHTTPCaptureAndRedaction(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=abc")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gz(`{"echo":` + fmt.Sprint(len(b)) + `,"access_token":"zzz-secret","ok":true}`))
	}))
	defer up.Close()
	e := newEnv(t, nil)
	req, _ := http.NewRequest("POST", up.URL+"/v1/events?api_key=SECRETKEY&q=1", strings.NewReader(`{"user":"u","password":"hunter2"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer abcdefghijklmnop")
	req.Header.Set("Accept-Encoding", "gzip") // explicit: Go's client then leaves the body compressed
	resp, err := e.client(false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body) == 0 {
		t.Fatalf("client view broken: %d %d", resp.StatusCode, len(body))
	}
	// client must receive the *unmodified* (still gzipped) bytes
	if resp.Header.Get("Content-Encoding") != "gzip" || !bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		t.Fatal("proxy must pass compressed bodies through untouched")
	}
	ev := e.sink.wait(t, events.HTTPTransaction, 1)[0]
	h := ev.HTTP
	if h.Method != "POST" || h.Scheme != "http" || h.Path != "/v1/events" || ev.CaptureSource != events.SourceHTTP {
		t.Fatalf("%+v", h)
	}
	if h.Request.Body == nil || strings.Contains(h.Request.Body.Inline, "hunter2") || !strings.Contains(h.Request.Body.Inline, "REDACTED") {
		t.Fatalf("request body not redacted: %+v", h.Request.Body)
	}
	if h.Response == nil || h.Response.StatusCode != 200 || h.Response.Body.Decoded != "gzip" ||
		strings.Contains(h.Response.Body.Inline, "zzz-secret") || !strings.Contains(h.Response.Body.Inline, `"ok":true`) {
		t.Fatalf("response: %+v %+v", h.Response, h.Response.Body)
	}
	if !ev.Inspection.PayloadVisible || ev.Inspection.Decrypted || ev.ConnectionID == "" {
		t.Fatalf("inspection %+v", ev.Inspection)
	}
	if ev.Network.DestinationIP != "127.0.0.1" || ev.Network.SourcePort == 0 {
		t.Fatalf("network %+v", ev.Network)
	}
	// generic redaction is applied by the pipeline; make sure it handles this event
	security.NewRedactor(true, nil).Event(ev)
	if strings.Contains(h.URL, "SECRETKEY") || h.Request.Headers["Authorization"][0] != security.Redacted || h.Response.Headers["Set-Cookie"][0] != security.Redacted {
		t.Fatalf("generic redaction: %s %v", h.URL, h.Request.Headers)
	}
}

func startTLSUpstream(t *testing.T, h http.Handler, h2 bool) (*httptest.Server, *x509.CertPool) {
	up := httptest.NewUnstartedServer(h)
	up.EnableHTTP2 = h2
	up.StartTLS()
	t.Cleanup(up.Close)
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	return up, pool
}

func TestHTTPSInterceptionHTTP1AndH2(t *testing.T) {
	up, pool := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "hello over %s", r.Proto)
	}), true)
	e := newEnv(t, pool)
	u := strings.Replace(up.URL, "127.0.0.1", "localhost", 1) // cert is valid for localhost? use 127.0.0.1 via IP SAN
	_ = u
	resp, err := e.client(true).Get(up.URL + "/secure?token=tok123")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello over HTTP/2.0" || resp.ProtoMajor != 2 {
		t.Fatalf("h2 client<->proxy<->upstream failed: %q proto=%s", b, resp.Proto)
	}
	ev := e.sink.wait(t, events.HTTPTransaction, 1)[0]
	if ev.CaptureSource != events.SourceHTTPS || !ev.Inspection.Decrypted || ev.HTTP.Response.Body.Inline != "hello over HTTP/2.0" {
		t.Fatalf("%+v %+v", ev.Inspection, ev.HTTP.Response)
	}
	if ev.HTTP.ProtocolVersion != "HTTP/2" || ev.TLS == nil || ev.TLS.Version != "TLS 1.3" || ev.TLS.NegotiatedALPN != "h2" || len(ev.TLS.Certificates) == 0 {
		t.Fatalf("tls/proto: %q %+v", ev.HTTP.ProtocolVersion, ev.TLS)
	}
	if ev.HTTP.URL != strings.Replace(up.URL, "https", "https", 1)+"/secure?token=tok123" {
		t.Fatalf("url %s", ev.HTTP.URL)
	}
	// http/1.1 only client
	pu, _ := url.Parse("http://" + e.srv.Addr())
	c1 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool()}, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}}
	resp, err = c1.Get(up.URL + "/h1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 1 || !strings.HasPrefix(string(b), "hello over") {
		t.Fatalf("h1 path: %s %q", resp.Proto, b)
	}
}

func TestUpstreamCertificateVerificationNeverDisabled(t *testing.T) {
	up, _ := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }), false)
	e := newEnv(t, nil) // proxy does NOT trust the upstream's self-signed cert
	resp, err := e.client(true).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || strings.Contains(string(b), "secret") || !strings.Contains(string(b), "certificate") {
		t.Fatalf("expected 502 with x509 error, got %d %q", resp.StatusCode, b)
	}
	ev := e.sink.wait(t, events.HTTPTransaction, 1)[0]
	if ev.Inspection.Reason != events.ReasonUpstreamError || ev.Error == nil {
		t.Fatalf("%+v", ev.Inspection)
	}
}

func TestClientRejectingCAIsReportedAsPinnedAndNotBypassed(t *testing.T) {
	up, pool := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("x")) }), false)
	e := newEnv(t, pool)
	_, err := e.client(false).Get(up.URL) // client does not trust the netmon CA
	if err == nil {
		t.Fatal("client must fail")
	}
	ev := e.sink.wait(t, events.ConnectionClose, 1)[0]
	if ev.Inspection.Reason != events.ReasonPinned || ev.Inspection.PayloadVisible || ev.Network.DestinationPort == 0 {
		t.Fatalf("%+v %+v", ev.Inspection, ev.Network)
	}
	if len(e.sink.wait(t, events.ConnectionClose, 1)) != 1 || func() bool { e.sink.mu.Lock(); defer e.sink.mu.Unlock(); return len(e.sink.ev) != 1 }() {
		t.Fatal("no transaction must be recorded for a rejected handshake")
	}
}

func TestPassthroughWhenInterceptionOffOrExcluded(t *testing.T) {
	up, pool := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("pt-body")) }), false)
	e := newEnv(t, pool)
	for name, tc := range map[string]struct {
		set    func(*config.Config)
		reason string
	}{
		"off":      {func(c *config.Config) { c.Proxy.InterceptHTTPS = false; c.Proxy.ExcludeDomains = nil }, events.ReasonInterceptOff},
		"excluded": {func(c *config.Config) { c.Proxy.InterceptHTTPS = true; c.Proxy.ExcludeDomains = []string{"127.0.0.1"} }, events.ReasonExcluded},
	} {
		t.Run(name, func(t *testing.T) {
			e.sink.mu.Lock()
			e.sink.ev = nil
			e.sink.mu.Unlock()
			e.set(tc.set)
			// client talks TLS end-to-end with the *real* upstream cert
			pu, _ := url.Parse("http://" + e.srv.Addr())
			c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
			resp, err := c.Get(up.URL)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			c.CloseIdleConnections()
			if string(b) != "pt-body" {
				t.Fatalf("body %q", b)
			}
			ev := e.sink.wait(t, events.ConnectionClose, 1)[0]
			if ev.Inspection.Reason != tc.reason || ev.Inspection.Decrypted || ev.TLS == nil || ev.BytesReceived == 0 || ev.ByteBasis != events.BasisPayload {
				t.Fatalf("%+v tls=%+v", ev.Inspection, ev.TLS)
			}
		})
	}
}

func TestSSEStreamingIsNotBuffered(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: two\n\n")
	}))
	defer up.Close()
	e := newEnv(t, nil)
	resp, err := e.client(false).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	br := make([]byte, 64)
	n, err := resp.Body.Read(br) // must arrive before the upstream finishes
	if err != nil || !strings.Contains(string(br[:n]), "one") {
		t.Fatalf("first event not streamed: %q %v", br[:n], err)
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rest), "two") {
		t.Fatalf("rest: %q", rest)
	}
	ev := e.sink.wait(t, events.HTTPTransaction, 1)[0]
	if !ev.HTTP.Streaming || !strings.Contains(ev.HTTP.Response.Body.Inline, "data: two") {
		t.Fatalf("%+v", ev.HTTP.Response.Body)
	}
}

func TestLargeBodyTruncatedToPayloadFile(t *testing.T) {
	big := bytes.Repeat([]byte("A"), 3<<20)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(big)
	}))
	defer up.Close()
	e := newEnv(t, nil)
	e.set(func(c *config.Config) { c.Payload.MaxResponseBodyKB = 64 })
	resp, err := e.client(false).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != int64(len(big)) {
		t.Fatalf("client got %d of %d bytes: capture limit must not affect traffic", n, len(big))
	}
	ev := e.sink.wait(t, events.HTTPTransaction, 1)[0]
	b := ev.HTTP.Response.Body
	if !b.Truncated || b.Size != int64(len(big)) || b.StoredSize != 64<<10 || b.PayloadRef == "" || !ev.Inspection.Truncated {
		t.Fatalf("%+v", b)
	}
	if len(e.store.m) != 1 {
		t.Fatalf("payload files %d", len(e.store.m))
	}
}

func TestWebSocketFramesCaptured(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		c, rw, _ := hj.Hijack()
		defer c.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
		rw.Flush()
		// read one masked client frame, answer with an unmasked text frame
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		io.ReadAtLeast(rw, buf, 11)
		c.Write(append([]byte{0x81, 5}, "world"...))
		time.Sleep(200 * time.Millisecond)
	}))
	e := newEnv(t, nil)
	c, err := net.Dial("tcp", e.srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET http://%s/chat HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n", ln.Addr(), ln.Addr())
	br := bufioReader(c)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("status %q", status)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "" {
			break
		}
	}
	mask := []byte{9, 8, 7, 6}
	msg := []byte("hello")
	frame := append([]byte{0x81, 0x80 | 5}, mask...)
	for i, ch := range msg {
		frame = append(frame, ch^mask[i%4])
	}
	c.Write(frame)
	got := make([]byte, 7)
	io.ReadFull(br, got)
	if string(got[2:]) != "world" {
		t.Fatalf("client got %q", got)
	}
	msgs := e.sink.wait(t, events.WebSocketMessage, 2)
	var c2s, s2c *events.Event
	for _, m := range msgs {
		if m.WebSocket.Direction == "client_to_server" {
			c2s = m
		} else {
			s2c = m
		}
	}
	if c2s == nil || s2c == nil || c2s.WebSocket.Text != "hello" || s2c.WebSocket.Text != "world" {
		t.Fatalf("frames: %+v %+v", c2s, s2c)
	}
	e.sink.wait(t, events.HTTPTransaction, 1) // the 101 handshake is recorded too
}

func TestMatchDomain(t *testing.T) {
	for _, c := range []struct {
		h, p string
		want bool
	}{{"a.apple.com", "*.apple.com", true}, {"apple.com", "*.apple.com", false}, {"apple.com", "apple.com", true},
		{"x.apple.com", "apple.com", true}, {"notapple.com", "apple.com", false}} {
		if matchDomain(c.h, c.p) != c.want {
			t.Errorf("%s vs %s", c.h, c.p)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) }))
	defer up.Close()
	e := newEnv(t, nil)
	c := e.client(false)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := c.Get(fmt.Sprintf("%s/p%d", up.URL, i))
			if err != nil {
				t.Error(err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != fmt.Sprintf("/p%d", i) {
				t.Errorf("mixup %q", b)
			}
		}(i)
	}
	wg.Wait()
	e.sink.wait(t, events.HTTPTransaction, 50)
}

func bufioReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }
