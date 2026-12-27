package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"netmon/internal/app"
	"netmon/internal/config"
	"netmon/internal/events"
)

type fixture struct {
	t      *testing.T
	app    *app.App
	srv    *Server
	base   string
	cancel context.CancelFunc
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	cfg := config.Default()
	cfg.Listen, cfg.Proxy.Listen, cfg.Capture.Enabled, cfg.Proxy.Enabled = "127.0.0.1:0", "127.0.0.1:0", false, false
	a, err := app.New(app.Options{DataDir: t.TempDir(), Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	srv := New(a, fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}})
	addr, err := srv.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartRecording("test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Shutdown(); cancel() })
	return &fixture{t: t, app: a, srv: srv, base: "http://" + addr, cancel: cancel}
}

func (f *fixture) do(method, path string, body string, hdr map[string]string) (*http.Response, []byte) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.base+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.srv.BearerToken())
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (f *fixture) emit(n int, mk func(i int) *events.Event) {
	for i := 0; i < n; i++ {
		f.app.Pipe.Emit(mk(i))
	}
	for i := 0; i < 200; i++ {
		if int(f.app.Store.Active().Meta().EventCount) >= n && f.app.Pipe.QueueLen() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func txn(i int, host string, status int) *events.Event {
	return &events.Event{EventType: events.HTTPTransaction, CaptureSource: events.SourceHTTPS, Timestamp: time.Now(),
		Process: &events.Process{PID: 100 + i%3, Name: "curl", AttributionConfidence: events.ConfExact},
		Network: &events.Network{Hostname: host, DestinationIP: "203.0.113.5", DestinationPort: 443, Direction: "outbound", ApplicationProtocol: "HTTPS"},
		HTTP: &events.HTTP{Method: []string{"GET", "POST"}[i%2], URL: "https://" + host + "/p?token=SECRETVALUE&i=" + string(rune('a'+i%26)), Host: host,
			Request:  events.HTTPMessage{Headers: events.Headers{"Authorization": {"Bearer verysecrettoken123"}}},
			Response: &events.HTTPMessage{StatusCode: status, Size: int64(100 * (i + 1)), ContentTyp: "application/json"}},
		Inspection: &events.Inspect{PayloadVisible: true, Decrypted: true}}
}

func TestAuthHostOriginAndCSRF(t *testing.T) {
	f := newFixture(t)
	// no credentials
	req, _ := http.NewRequest("GET", f.base+"/api/status", nil)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("unauth: %d", resp.StatusCode)
	}
	if r, _ := f.do("GET", "/api/status", "", map[string]string{"Host": "evil.example"}); r.StatusCode != 403 {
		// Go's client ignores req.Header Host; use req.Host below
	}
	req, _ = http.NewRequest("GET", f.base+"/api/status", nil)
	req.Host = "attacker.example:80"
	req.Header.Set("Authorization", "Bearer "+f.srv.BearerToken())
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Fatalf("DNS rebinding host accepted: %d", resp.StatusCode)
	}
	if r, _ := f.do("GET", "/api/status", "", map[string]string{"Origin": "http://evil.example"}); r.StatusCode != 403 {
		t.Fatalf("foreign origin accepted: %d", r.StatusCode)
	}
	if r, _ := f.do("GET", "/api/status", "", nil); r.StatusCode != 200 || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("status %d / headers", r.StatusCode)
	}

	// browser flow: single-use launch token -> cookie
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	tok := f.srv.NewLaunchToken()
	resp, _ = c.Get(f.base + "/?token=" + tok)
	if resp.StatusCode != 303 {
		t.Fatalf("launch: %d", resp.StatusCode)
	}
	if resp, _ = c.Get(f.base + "/?token=" + tok); resp.StatusCode != 401 {
		t.Fatalf("launch token must be single use: %d", resp.StatusCode)
	}
	u, _ := url.Parse(f.base)
	var csrf string
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "netmon_csrf" {
			csrf = ck.Value
		}
	}
	if resp, _ = c.Get(f.base + "/api/status"); resp.StatusCode != 200 {
		t.Fatalf("cookie auth: %d", resp.StatusCode)
	}
	post := func(h map[string]string) int {
		req, _ := http.NewRequest("POST", f.base+"/api/sessions", strings.NewReader(`{"name":"via cookie"}`))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := post(nil); code != 403 {
		t.Fatalf("POST without CSRF token: %d", code)
	}
	if code := post(map[string]string{"X-CSRF-Token": "wrong"}); code != 403 {
		t.Fatalf("POST with wrong CSRF token: %d", code)
	}
	if code := post(map[string]string{"X-CSRF-Token": csrf, "Origin": "http://evil.example"}); code != 403 {
		t.Fatalf("POST from foreign origin: %d", code)
	}
	if code := post(map[string]string{"X-CSRF-Token": csrf}); code != 201 {
		t.Fatalf("legit POST: %d", code)
	}
}

func TestEventsFilteringPaginationAndRedaction(t *testing.T) {
	f := newFixture(t)
	f.emit(60, func(i int) *events.Event {
		st := 200
		if i%10 == 0 {
			st = 500
		}
		return txn(i, []string{"api.example.com", "cdn.example.org"}[i%2], st)
	})
	var page struct {
		Events     []events.Summary
		NextCursor string
		Total      int
	}
	get := func(q string) {
		page.Events = nil
		_, b := f.do("GET", "/api/events?"+q, "", nil)
		if err := json.Unmarshal(b, &page); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
	}
	get("type=http_transaction&status=5xx")
	if page.Total != 6 {
		t.Fatalf("5xx total %d", page.Total)
	}
	get("type=http_transaction&domain=cdn.example&method=POST&limit=5")
	if page.Total != 30 || len(page.Events) != 5 || page.NextCursor == "" {
		t.Fatalf("total=%d n=%d next=%q", page.Total, len(page.Events), page.NextCursor)
	}
	seen := map[uint64]bool{}
	cur := ""
	for pages := 0; pages < 20; pages++ {
		get("type=http_transaction&limit=7&cursor=" + cur)
		for _, e := range page.Events {
			if seen[e.Seq] {
				t.Fatalf("duplicate seq %d across pages", e.Seq)
			}
			seen[e.Seq] = true
		}
		if cur = page.NextCursor; cur == "" {
			break
		}
	}
	if len(seen) != 60 {
		t.Fatalf("paged through %d events", len(seen))
	}
	get("type=http_transaction&cidr=203.0.113.0/24&limit=1")
	if page.Total != 60 {
		t.Fatalf("cidr: %d", page.Total)
	}
	get("type=http_transaction&cidr=10.0.0.0/8")
	if page.Total != 0 {
		t.Fatalf("cidr exclusion: %d", page.Total)
	}
	if r, _ := f.do("GET", "/api/events?status=abc", "", nil); r.StatusCode != 400 {
		t.Fatalf("validation: %d", r.StatusCode)
	}
	if r, b := f.do("GET", "/api/events?sort=__proto__", "", nil); r.StatusCode != 400 || !strings.Contains(string(b), `"code":"invalid_argument"`) {
		t.Fatalf("consistent error shape: %d %s", r.StatusCode, b)
	}
	// secrets must be redacted in what was stored and what the API returns
	get("type=http_transaction&limit=1")
	_, b := f.do("GET", "/api/events/"+page.Events[0].ID, "", nil)
	if strings.Contains(string(b), "SECRETVALUE") || strings.Contains(string(b), "verysecrettoken123") || !strings.Contains(string(b), "[REDACTED]") {
		t.Fatalf("secret leaked: %s", b)
	}
	if strings.Contains(page.Events[0].URL, "SECRETVALUE") {
		t.Fatal("secret in summary")
	}
}

func TestSSEStreamsFilteredEvents(t *testing.T) {
	f := newFixture(t)
	req, _ := http.NewRequest("GET", f.base+"/api/events/stream?status=4xx&type=http_transaction", nil)
	req.Header.Set("Authorization", "Bearer "+f.srv.BearerToken())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("ct %s", resp.Header.Get("Content-Type"))
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		f.app.Pipe.Emit(txn(1, "ok.example.com", 200))
		f.app.Pipe.Emit(txn(2, "bad.example.com", 404))
	}()
	sc := bufio.NewScanner(resp.Body)
	var data string
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data: ") {
			data = strings.TrimPrefix(sc.Text(), "data: ")
			break
		}
	}
	var s events.Summary
	if err := json.Unmarshal([]byte(data), &s); err != nil || s.Status != 404 {
		t.Fatalf("expected the 404 event only, got %q (%v)", data, err)
	}
}

func TestSettingsValidationAndSessions(t *testing.T) {
	f := newFixture(t)
	_, b := f.do("GET", "/api/settings", "", nil)
	var cfg config.Config
	_ = json.Unmarshal(b, &cfg)
	cfg.Listen = "0.0.0.0:8080" // LAN exposure must be refused
	nb, _ := json.Marshal(cfg)
	if r, _ := f.do("PUT", "/api/settings", string(nb), nil); r.StatusCode != 400 {
		t.Fatalf("non-loopback listen accepted: %d", r.StatusCode)
	}
	cfg.Listen = "127.0.0.1:0"
	cfg.Privacy.ExtraRedactKeys = []string{"x-custom"}
	nb, _ = json.Marshal(cfg)
	if r, b := f.do("PUT", "/api/settings", string(nb), nil); r.StatusCode != 200 || !strings.Contains(string(b), "restartRequired") {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	// unknown fields are rejected
	if r, _ := f.do("PUT", "/api/settings", `{"nope":1}`, nil); r.StatusCode != 400 {
		t.Fatalf("unknown field accepted: %d", r.StatusCode)
	}
	// sessions: new session, active one cannot be deleted, old one can
	_, b = f.do("GET", "/api/sessions", "", nil)
	var l []struct {
		ID     string
		Active bool
	}
	_ = json.Unmarshal(b, &l)
	first := l[0].ID
	if r, _ := f.do("POST", "/api/sessions", `{"name":"second"}`, nil); r.StatusCode != 201 {
		t.Fatalf("create: %d", r.StatusCode)
	}
	if r, _ := f.do("DELETE", "/api/sessions/"+first, "", nil); r.StatusCode != 204 {
		t.Fatalf("delete old: %d", r.StatusCode)
	}
	_, b = f.do("GET", "/api/sessions", "", nil)
	_ = json.Unmarshal(b, &l)
	if len(l) != 1 || !l[0].Active {
		t.Fatalf("%+v", l)
	}
	if r, _ := f.do("DELETE", "/api/sessions/"+l[0].ID, "", nil); r.StatusCode != 409 {
		t.Fatalf("active session deletion: %d", r.StatusCode)
	}
	if r, _ := f.do("DELETE", "/api/sessions/..%2f..", "", nil); r.StatusCode == 204 {
		t.Fatal("traversal delete")
	}
	// system-changing endpoints need explicit confirmation
	if r, b := f.do("POST", "/api/ca/install", `{}`, nil); r.StatusCode != 409 && r.StatusCode != 400 {
		t.Fatalf("ca install without confirm: %d %s", r.StatusCode, b)
	}
	if r, b := f.do("POST", "/api/proxy/enable", `{}`, nil); r.StatusCode != 400 || !strings.Contains(string(b), "confirmation_required") {
		t.Fatalf("proxy enable without confirm: %d %s", r.StatusCode, b)
	}
}

func TestExportFormatsAndCSVInjection(t *testing.T) {
	f := newFixture(t)
	f.emit(3, func(i int) *events.Event {
		e := txn(i, "x.example.com", 200)
		e.Process.Name = "=cmd|' /C calc'!A0"
		return e
	})
	f.app.Store.Active().Flush()
	_, b := f.do("POST", "/api/export", `{"format":"csv","filter":{"type":"http_transaction"}}`, nil)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[1], "'=cmd") {
		t.Fatalf("csv:\n%s", b)
	}
	_, b = f.do("POST", "/api/export", `{"format":"jsonl","filter":{"type":"http_transaction","method":"GET"}}`, nil)
	if n := strings.Count(strings.TrimSpace(string(b)), "\n") + 1; n != 2 {
		t.Fatalf("jsonl lines %d", n)
	}
	if r, _ := f.do("POST", "/api/export", `{"format":"xml"}`, nil); r.StatusCode != 400 {
		t.Fatalf("bad format: %d", r.StatusCode)
	}
}
