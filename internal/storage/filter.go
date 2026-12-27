package storage

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"netmon/internal/events"
)

type statusRange struct{ lo, hi int }

// Filter is the server-side event filter shared by list, stream and export.
type Filter struct {
	Types       map[events.Type]bool
	Sources     map[string]bool
	Apps        []string
	PIDs        map[int]bool
	Domains     []string
	IPs         map[string]bool
	CIDRs       []*net.IPNet
	URLs        []string
	Methods     map[string]bool
	Statuses    []statusRange
	Protocols   map[string]bool
	Ports       map[int]bool
	Ifaces      map[string]bool
	Directions  map[string]bool
	ContentType []string
	From, To    int64 // unix ms, 0 = unbounded
	Payload     *bool
	MinSize     int64
	MaxSize     int64
	Inspections map[string]bool
	Confidence  map[string]bool
	Flow, Conn  string
	Q           string
}

func csv(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func setOf(v string, fold bool) map[string]bool {
	l := csv(v)
	if len(l) == 0 {
		return nil
	}
	m := make(map[string]bool, len(l))
	for _, x := range l {
		if fold {
			x = strings.ToLower(x)
		}
		m[x] = true
	}
	return m
}

func parseTime(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 1e11 { // seconds
			n *= 1000
		}
		return n, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return 0, fmt.Errorf("invalid time %q", v)
	}
	return t.UnixMilli(), nil
}

// ParseFilter builds a Filter from query parameters. Unknown parameters are ignored.
func ParseFilter(q url.Values) (*Filter, error) {
	f := &Filter{}
	get := q.Get
	if v := get("type"); v != "" {
		f.Types = map[events.Type]bool{}
		for _, t := range csv(v) {
			f.Types[events.Type(t)] = true
		}
	}
	f.Sources = setOf(get("source"), false)
	f.Apps = csv(get("app"))
	if v := get("pid"); v != "" {
		f.PIDs = map[int]bool{}
		for _, p := range csv(v) {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("invalid pid %q", p)
			}
			f.PIDs[n] = true
		}
	}
	f.Domains = csv(get("domain"))
	f.IPs = setOf(get("ip"), false)
	for _, c := range csv(get("cidr")) {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q", c)
		}
		f.CIDRs = append(f.CIDRs, n)
	}
	f.URLs = csv(get("url"))
	f.Methods = setOf(get("method"), true)
	for _, s := range csv(get("status")) {
		s = strings.ToLower(s)
		switch {
		case len(s) == 3 && s[1:] == "xx":
			d := int(s[0] - '0')
			if d < 1 || d > 5 {
				return nil, fmt.Errorf("invalid status %q", s)
			}
			f.Statuses = append(f.Statuses, statusRange{d * 100, d*100 + 99})
		case strings.Contains(s, "-"):
			a, b, _ := strings.Cut(s, "-")
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 != nil || e2 != nil || lo > hi {
				return nil, fmt.Errorf("invalid status %q", s)
			}
			f.Statuses = append(f.Statuses, statusRange{lo, hi})
		default:
			n, err := strconv.Atoi(s)
			if err != nil {
				return nil, fmt.Errorf("invalid status %q", s)
			}
			f.Statuses = append(f.Statuses, statusRange{n, n})
		}
	}
	f.Protocols = setOf(get("protocol"), true)
	if v := get("port"); v != "" {
		f.Ports = map[int]bool{}
		for _, p := range csv(v) {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("invalid port %q", p)
			}
			f.Ports[n] = true
		}
	}
	f.Ifaces = setOf(get("iface"), false)
	f.Directions = setOf(get("direction"), true)
	f.ContentType = csv(get("contentType"))
	var err error
	if f.From, err = parseTime(get("from")); err != nil {
		return nil, err
	}
	if f.To, err = parseTime(get("to")); err != nil {
		return nil, err
	}
	if v := get("payload"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid payload %q", v)
		}
		f.Payload = &b
	}
	for name, dst := range map[string]*int64{"minSize": &f.MinSize, "maxSize": &f.MaxSize} {
		if v := get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid %s %q", name, v)
			}
			*dst = n
		}
	}
	f.Inspections = setOf(get("inspection"), true)
	f.Confidence = setOf(get("confidence"), true)
	f.Flow, f.Conn = get("flow"), get("conn")
	f.Q = strings.TrimSpace(get("q"))
	return f, nil
}

// containsFold is an allocation-free ASCII case-insensitive substring test.
func containsFold(s, sub string) bool {
	n, m := len(s), len(sub)
	if m == 0 {
		return true
	}
	if m > n {
		return false
	}
	for i := 0; i <= n-m; i++ {
		j := 0
		for ; j < m; j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				break
			}
		}
		if j == m {
			return true
		}
	}
	return false
}

func anyContains(s string, subs []string) bool {
	for _, x := range subs {
		if containsFold(s, x) {
			return true
		}
	}
	return false
}

// Matches reports whether the summary passes the filter. A nil filter matches
// everything except connection_open (hidden by default).
func (f *Filter) Matches(s *events.Summary) bool {
	if f == nil {
		return s.Type != events.ConnectionOpen
	}
	if f.Types != nil {
		if !f.Types[s.Type] {
			return false
		}
	} else if s.Type == events.ConnectionOpen && f.Flow == "" && f.Conn == "" {
		return false
	}
	if f.Flow != "" && s.FlowID != f.Flow {
		return false
	}
	if f.Conn != "" && s.ConnID != f.Conn {
		return false
	}
	if f.Sources != nil && !f.Sources[string(s.Source)] {
		return false
	}
	if len(f.Apps) > 0 && !anyContains(s.App, f.Apps) {
		return false
	}
	if f.PIDs != nil && !f.PIDs[s.PID] {
		return false
	}
	if len(f.Domains) > 0 {
		ok := false
		for _, d := range f.Domains {
			if containsFold(s.Host, d) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.IPs != nil && !f.IPs[s.DstIP] && !f.IPs[s.SrcIP] {
		return false
	}
	if len(f.CIDRs) > 0 {
		ok := false
		for _, c := range f.CIDRs {
			if ip := net.ParseIP(s.DstIP); ip != nil && c.Contains(ip) {
				ok = true
			} else if ip := net.ParseIP(s.SrcIP); ip != nil && c.Contains(ip) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(f.URLs) > 0 && !anyContains(s.URL, f.URLs) {
		return false
	}
	if f.Methods != nil && !f.Methods[strings.ToLower(s.Method)] {
		return false
	}
	if len(f.Statuses) > 0 {
		ok := false
		for _, r := range f.Statuses {
			if s.Status >= r.lo && s.Status <= r.hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.Protocols != nil && !f.Protocols[strings.ToLower(s.Proto)] && !f.Protocols[strings.ToLower(s.Transport)] {
		return false
	}
	if f.Ports != nil && !f.Ports[s.DstPort] && !f.Ports[s.SrcPort] {
		return false
	}
	if f.Ifaces != nil && !f.Ifaces[s.Iface] {
		return false
	}
	if f.Directions != nil && !f.Directions[strings.ToLower(s.Dir)] {
		return false
	}
	if len(f.ContentType) > 0 && !anyContains(s.ContentType, f.ContentType) {
		return false
	}
	if f.From != 0 && s.TS < f.From {
		return false
	}
	if f.To != 0 && s.TS > f.To {
		return false
	}
	if f.Payload != nil && s.HasPayload != *f.Payload {
		return false
	}
	if f.MinSize > 0 || f.MaxSize > 0 {
		size := s.ReqSize + s.RespSize
		if s.Type != events.HTTPTransaction {
			size = s.BytesSent + s.BytesRecv
		}
		if size < f.MinSize || (f.MaxSize > 0 && size > f.MaxSize) {
			return false
		}
	}
	if f.Inspections != nil && !f.Inspections[s.Inspection] {
		return false
	}
	if f.Confidence != nil && !f.Confidence[s.Confidence] {
		return false
	}
	if f.Q != "" {
		if !(containsFold(s.App, f.Q) || containsFold(s.Host, f.Q) || containsFold(s.URL, f.Q) ||
			containsFold(s.DstIP, f.Q) || containsFold(s.SrcIP, f.Q) || containsFold(s.Method, f.Q) ||
			containsFold(s.Proto, f.Q) || containsFold(s.ContentType, f.Q) ||
			(s.Status != 0 && strconv.Itoa(s.Status) == f.Q) || (s.PID != 0 && strconv.Itoa(s.PID) == f.Q)) {
			return false
		}
	}
	return true
}

func seqCursor(seq uint64) string { return "s" + strconv.FormatUint(seq, 10) }
func parseSeqCursor(c string) (uint64, bool) {
	if len(c) > 1 && c[0] == 's' {
		if n, err := strconv.ParseUint(c[1:], 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}
func offCursor(n int) string { return "o" + strconv.Itoa(n) }
func parseOffCursor(c string) int {
	if len(c) > 1 && c[0] == 'o' {
		if n, err := strconv.Atoi(c[1:]); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// ValidCursor reports whether c is empty or well formed.
func ValidCursor(c string) bool {
	if c == "" {
		return true
	}
	if _, ok := parseSeqCursor(c); ok {
		return true
	}
	return len(c) > 1 && c[0] == 'o' && parseOffCursor(c) > 0 || c == "o0"
}
