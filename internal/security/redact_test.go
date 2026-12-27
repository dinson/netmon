package security

import (
	"strings"
	"testing"

	"netmon/internal/events"
)

func TestHeadersAndURL(t *testing.T) {
	r := NewRedactor(true, []string{"x-internal-id"})
	h := r.Headers(events.Headers{
		"Authorization": {"Bearer abcdefghijkl"}, "Cookie": {"a=b"}, "Set-Cookie": {"s=1"},
		"X-Api-Key": {"k"}, "X-Internal-Id": {"7"}, "Content-Type": {"application/json"},
		"X-Note": {"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef"},
	})
	for _, k := range []string{"Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Internal-Id"} {
		if h[k][0] != Redacted {
			t.Errorf("%s not redacted: %v", k, h[k])
		}
	}
	if h["Content-Type"][0] != "application/json" {
		t.Error("content-type must be kept")
	}
	if strings.Contains(h["X-Note"][0], "eyJhbGci") {
		t.Errorf("jwt leaked: %v", h["X-Note"])
	}
	u := r.URL("https://bob:hunter2@api.example.com/p?access_token=abc&q=hello&API_KEY=z&total_tokens=5#id_token=zzz")
	for _, leak := range []string{"hunter2", "=abc", "=z&", "zzz"} {
		if strings.Contains(u, leak) {
			t.Errorf("leak %q in %s", leak, u)
		}
	}
	if !strings.Contains(u, "q=hello") || !strings.Contains(u, "total_tokens=5") {
		t.Errorf("over-redacted: %s", u)
	}
}

func TestBodies(t *testing.T) {
	r := NewRedactor(true, nil)
	b, ch := r.Body("application/json", []byte(`{"user":"a","password":"p@ss","nested":{"refresh_token":"rt","n":1},"max_tokens":50}`))
	s := string(b)
	if !ch || strings.Contains(s, "p@ss") || strings.Contains(s, `"rt"`) || !strings.Contains(s, `"max_tokens":50`) || !strings.Contains(s, `"user":"a"`) {
		t.Fatalf("json: %s", s)
	}
	b, _ = r.Body("application/x-www-form-urlencoded", []byte("user=a&password=secret&client_secret=x"))
	if strings.Contains(string(b), "secret&") || strings.Contains(string(b), "=x") || !strings.Contains(string(b), "user=a") {
		t.Fatalf("form: %s", b)
	}
	b, _ = r.Body("application/xml", []byte("<r><password>hunter2</password><n>1</n></r>"))
	if strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "<n>1</n>") {
		t.Fatalf("xml: %s", b)
	}
	mp := "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b--"
	b, _ = r.Body("multipart/form-data; boundary=b", []byte(mp))
	if strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "hello") {
		t.Fatalf("multipart: %q", b)
	}
	// truncated JSON must still be redacted
	b, _ = r.Body("application/json", []byte(`{"token":"abcdef`))
	if strings.Contains(string(b), "abcdef") {
		t.Fatalf("truncated: %s", b)
	}
	bin := []byte{0, 1, 2, 3}
	if out, ch := r.Body("application/octet-stream", bin); ch || string(out) != string(bin) {
		t.Fatal("binary must pass through")
	}
}

func TestDisabledAndEvent(t *testing.T) {
	r := NewRedactor(false, nil)
	if r.URL("http://x/?token=1") != "http://x/?token=1" {
		t.Fatal("disabled redactor must not change anything")
	}
	r.Configure(true, nil)
	e := &events.Event{HTTP: &events.HTTP{URL: "https://x/?password=1", Path: "/?password=1",
		Query:   [][2]string{{"password", "1"}, {"a", "b"}},
		Request: events.HTTPMessage{Headers: events.Headers{"Cookie": {"c"}}}}}
	r.Event(e)
	if strings.Contains(e.HTTP.URL, "=1") || e.HTTP.Query[0][1] != Redacted || e.HTTP.Query[1][1] != "b" || e.HTTP.Request.Headers["Cookie"][0] != Redacted {
		t.Fatalf("%+v", e.HTTP)
	}
}

func TestSafeJoin(t *testing.T) {
	for _, bad := range []string{"../x", "a/../../x", "/etc/passwd", ""} {
		if _, err := SafeJoin("/base", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := SafeJoin("/base", "payloads/a"); err != nil || p != "/base/payloads/a" {
		t.Errorf("%v %v", p, err)
	}
}
