// Package security contains redaction, path-safety and token helpers.
package security

import (
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"

	"netmon/internal/events"
)

const Redacted = "[REDACTED]"

// Redactor removes secrets from events before they are persisted or broadcast.
// Its settings can be swapped atomically while running.
type Redactor struct {
	st atomic.Pointer[redState]
}

type redState struct {
	enabled bool
	extra   []string
	bodyRe  *regexp.Regexp
	xmlRe   *regexp.Regexp
	multiRe *regexp.Regexp
}

var (
	bearerRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{0,}`)
)

var sensitiveSubstr = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey", "authorization", "cookie",
	"session", "credential", "privatekey", "signature", "bearer", "accesskey", "clientsecret",
}
var sensitiveExact = map[string]bool{"key": true, "auth": true, "sid": true, "sig": true, "jwt": true, "code": false}

func normKey(k string) string {
	k = strings.ToLower(k)
	return strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(k)
}

func isSensitive(key string, extra []string) bool {
	n := normKey(key)
	if sensitiveExact[n] {
		return true
	}
	for _, e := range extra {
		if e != "" && strings.Contains(n, normKey(e)) {
			return true
		}
	}
	for _, s := range sensitiveSubstr {
		if strings.Contains(n, s) {
			// "total_tokens", "max_tokens" are usage counters, not secrets
			if s == "token" && strings.HasSuffix(n, "tokens") {
				continue
			}
			return true
		}
	}
	return false
}

func NewRedactor(enabled bool, extraKeys []string) *Redactor {
	r := &Redactor{}
	r.Configure(enabled, extraKeys)
	return r
}

func (r *Redactor) Configure(enabled bool, extraKeys []string) {
	alt := append([]string{}, sensitiveSubstr...)
	alt = append(alt, "api[-_]?key", "access[-_]?token", "refresh[-_]?token", "client[-_]?secret", "id[-_]?token")
	for _, e := range extraKeys {
		if e = strings.TrimSpace(e); e != "" {
			alt = append(alt, regexp.QuoteMeta(e))
		}
	}
	pat := strings.Join(alt, "|")
	// "key": "value"  (string, number, bool, null). Keeps formatting.
	body := regexp.MustCompile(`(?i)("[^"\\]*(?:` + pat + `)[^"\\]*"\s*:\s*)("(?:[^"\\]|\\.)*"?|[0-9.eE+\-]+|true|false|null)`)
	xml := regexp.MustCompile(`(?is)(<([A-Za-z0-9_:\-]*(?:` + pat + `)[A-Za-z0-9_:\-]*)(?:\s[^>]*)?>)([^<]*)(</)`)
	multi := regexp.MustCompile(`(?i)(name="[^"]*(?:` + pat + `)[^"]*"[^\r\n]*\r?\n(?:[A-Za-z-]+:[^\r\n]*\r?\n)*\r?\n)([^\r\n]*)`)
	r.st.Store(&redState{enabled: enabled, extra: append([]string{}, extraKeys...), bodyRe: body, xmlRe: xml, multiRe: multi})
}

func (r *Redactor) Enabled() bool { return r.st.Load().enabled }

func (r *Redactor) IsSensitiveKey(k string) bool {
	s := r.st.Load()
	return s.enabled && isSensitive(k, s.extra)
}

// Headers returns a redacted copy.
func (r *Redactor) Headers(h events.Headers) events.Headers {
	if h == nil {
		return nil
	}
	s := r.st.Load()
	out := make(events.Headers, len(h))
	for k, v := range h {
		if s.enabled && isSensitive(k, s.extra) {
			out[k] = []string{Redacted}
			continue
		}
		cp := make([]string, len(v))
		for i, x := range v {
			cp[i] = x
			if s.enabled {
				cp[i] = redactFreeText(x)
			}
		}
		out[k] = cp
	}
	return out
}

func redactFreeText(s string) string {
	s = bearerRe.ReplaceAllString(s, "$1 "+Redacted)
	return jwtRe.ReplaceAllString(s, Redacted)
}

// URL redacts sensitive query parameter values and userinfo passwords.
func (r *Redactor) URL(raw string) string {
	s := r.st.Load()
	if !s.enabled {
		return raw
	}
	base, frag, hasFrag := strings.Cut(raw, "#")
	base, q, hasQ := strings.Cut(base, "?")
	if i := strings.Index(base, "://"); i >= 0 {
		rest := base[i+3:]
		if at := strings.LastIndex(strings.SplitN(rest, "/", 2)[0], "@"); at >= 0 {
			cred := rest[:at]
			if user, _, ok := strings.Cut(cred, ":"); ok {
				base = base[:i+3] + user + ":" + Redacted + rest[at:]
			}
		}
	}
	if hasQ {
		base += "?" + r.formEncoded(q, s)
	}
	if hasFrag {
		if strings.Contains(frag, "=") {
			frag = r.formEncoded(frag, s)
		}
		base += "#" + frag
	}
	return base
}

// Query redacts parsed key/value pairs.
func (r *Redactor) Query(pairs [][2]string) [][2]string {
	s := r.st.Load()
	out := make([][2]string, len(pairs))
	for i, p := range pairs {
		out[i] = p
		if s.enabled && isSensitive(p[0], s.extra) {
			out[i][1] = Redacted
		}
	}
	return out
}

func (r *Redactor) formEncoded(q string, s *redState) string {
	if q == "" {
		return q
	}
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, _, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		dk, err := url.QueryUnescape(k)
		if err != nil {
			dk = k
		}
		if isSensitive(dk, s.extra) {
			parts[i] = k + "=" + Redacted
		}
	}
	return strings.Join(parts, "&")
}

// Body redacts a textual body according to its content type. The returned
// bool reports whether anything was changed. Binary content is returned as is.
func (r *Redactor) Body(contentType string, data []byte) ([]byte, bool) {
	s := r.st.Load()
	if !s.enabled || len(data) == 0 {
		return data, false
	}
	ct := strings.ToLower(contentType)
	text := string(data)
	orig := text
	switch {
	case strings.Contains(ct, "x-www-form-urlencoded"):
		text = r.formEncoded(strings.TrimSpace(text), s)
	case strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(text), "{") || strings.HasPrefix(strings.TrimSpace(text), "["):
		text = s.bodyRe.ReplaceAllStringFunc(text, func(m string) string {
			sub := s.bodyRe.FindStringSubmatch(m)
			key := sub[1][1:strings.LastIndex(sub[1], `"`)]
			if !isSensitive(key, s.extra) && !s.bodyRe.MatchString(`"`+key+`":0`) {
				return m
			}
			if !isSensitive(key, s.extra) {
				return m // matched only by a loose pattern (e.g. "max_tokens")
			}
			return sub[1] + `"` + Redacted + `"`
		})
	case strings.Contains(ct, "xml") || strings.Contains(ct, "html"):
		text = s.xmlRe.ReplaceAllString(text, `${1}`+Redacted+`${4}`)
	case strings.Contains(ct, "multipart/"):
		text = s.multiRe.ReplaceAllString(text, `${1}`+Redacted)
	case !IsTextual(ct):
		return data, false
	}
	text = redactFreeText(text)
	if text == orig {
		return data, false
	}
	return []byte(text), true
}

// IsTextual reports whether a content type is human readable text.
func IsTextual(ct string) bool {
	ct = strings.ToLower(ct)
	if ct == "" {
		return false
	}
	for _, p := range []string{"text/", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml", "svg", "csv", "event-stream", "x-ndjson"} {
		if strings.Contains(ct, p) {
			return true
		}
	}
	return false
}

// Event redacts the generic parts of an event in place (headers, URLs,
// query). Bodies are redacted at capture time by the producer because only it
// has the raw bytes.
func (r *Redactor) Event(e *events.Event) {
	if !r.Enabled() {
		return
	}
	if h := e.HTTP; h != nil {
		h.URL = r.URL(h.URL)
		h.Request.Headers = r.Headers(h.Request.Headers)
		h.Query = r.Query(h.Query)
		if h.Response != nil {
			h.Response.Headers = r.Headers(h.Response.Headers)
		}
		h.Path = r.URL(h.Path)
	}
	if e.WebSocket != nil {
		e.WebSocket.URL = r.URL(e.WebSocket.URL)
	}
	if f := e.Flow; f != nil {
		f.HTTPPath = r.URL(f.HTTPPath)
	}
}
