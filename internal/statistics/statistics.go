// Package statistics maintains bounded, incrementally updated aggregates over
// the event stream: totals, time series, per application and per destination
// views, and visibility-limitation counters.
package statistics

import (
	"sort"
	"strings"
	"sync"
	"time"

	"netmon/internal/events"
)

const (
	BucketSec   = 10
	numBuckets  = 8640 // 24h
	maxKeys     = 20000
	maxSetItems = 500
)

type Bucket struct {
	T         int64 `json:"t"` // unix ms start
	BytesSent int64 `json:"bytesSent"`
	BytesRecv int64 `json:"bytesRecv"`
	Requests  int64 `json:"requests"`
	Conns     int64 `json:"connections"`
}

type AppStat struct {
	Key         string           `json:"key"`
	Name        string           `json:"name"`
	BundleID    string           `json:"bundleId,omitempty"`
	Path        string           `json:"path,omitempty"`
	PIDs        map[int]int64    `json:"pids"` // pid -> last seen ms
	Requests    int64            `json:"requests"`
	Connections int64            `json:"connections"`
	Active      int64            `json:"activeConnections"`
	BytesSent   int64            `json:"bytesSent"`
	BytesRecv   int64            `json:"bytesReceived"`
	Domains     map[string]bool  `json:"domains"`
	DomainCount int              `json:"domainCount"`
	Protocols   map[string]int64 `json:"protocols"`
	FirstSeen   int64            `json:"firstSeen"`
	LastSeen    int64            `json:"lastSeen"`
	Conf        map[string]int64 `json:"confidence"`
}

type DestStat struct {
	Key         string           `json:"key"`
	Host        string           `json:"host,omitempty"`
	IPs         map[string]bool  `json:"ips"`
	Ports       map[int]bool     `json:"ports"`
	Protocols   map[string]int64 `json:"protocols"`
	Apps        map[string]bool  `json:"apps"`
	FirstSeen   int64            `json:"firstSeen"`
	LastSeen    int64            `json:"lastSeen"`
	Connections int64            `json:"connections"`
	Requests    int64            `json:"requests"`
	BytesSent   int64            `json:"bytesSent"`
	BytesRecv   int64            `json:"bytesReceived"`
}

type counter struct {
	Bytes, Requests, Connections int64
}

type protoStat struct{ Count, Bytes int64 }

type Totals struct {
	Connections       int64   `json:"connections"`
	HTTPRequests      int64   `json:"httpRequests"`
	ActiveConnections int64   `json:"activeConnections"`
	UniqueIPs         int     `json:"uniqueIPs"`
	UniqueDomains     int     `json:"uniqueDomains"`
	BytesSent         int64   `json:"bytesSent"`
	BytesReceived     int64   `json:"bytesReceived"`
	PayloadBytesSent  int64   `json:"payloadBytesSent"`
	PayloadBytesRecv  int64   `json:"payloadBytesReceived"`
	HTTP2xx           int64   `json:"http2xx"`
	HTTP3xx           int64   `json:"http3xx"`
	HTTP4xx           int64   `json:"http4xx"`
	HTTP5xx           int64   `json:"http5xx"`
	HTTPErrorRate     float64 `json:"httpErrorRate"`
	DecryptedConns    int64   `json:"decryptedConnections"`
	EncryptedConns    int64   `json:"encryptedConnections"`
	PlaintextConns    int64   `json:"plaintextConnections"`
	DNSQueries        int64   `json:"dnsQueries"`
	Events            int64   `json:"events"`
}

type TopItem struct {
	Name        string `json:"name"`
	Bytes       int64  `json:"bytes"`
	Requests    int64  `json:"requests"`
	Connections int64  `json:"connections"`
}

type ProtoItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Bytes int64  `json:"bytes"`
}

type Limitation struct {
	Code        string `json:"code"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Count       int64  `json:"count"`
}

type Attribution struct {
	Exact      int64 `json:"attributionExact"`
	Correlated int64 `json:"attributionCorrelated"`
	Unknown    int64 `json:"attributionUnknown"`
}

// State is the persisted form (stats.json).
type State struct {
	Totals   Totals                `json:"totals"`
	Buckets  []Bucket              `json:"buckets"`
	Apps     map[string]*AppStat   `json:"apps"`
	Dests    map[string]*DestStat  `json:"dests"`
	IPs      map[string]*counter   `json:"ips"`
	Protos   map[string]*protoStat `json:"protos"`
	Reasons  map[string]int64      `json:"reasons"`
	Attr     Attribution           `json:"attribution"`
	IPSet    map[string]bool       `json:"ipSet"`
	HostSet  map[string]bool       `json:"hostSet"`
	Overflow int64                 `json:"overflow"`
}

type Aggregator struct {
	mu       sync.Mutex
	s        State
	ring     []Bucket
	seenConn map[string]bool // proxy connections without a wire flow (bounded)
}

func New() *Aggregator {
	a := &Aggregator{ring: make([]Bucket, numBuckets), seenConn: map[string]bool{}}
	a.s = State{Apps: map[string]*AppStat{}, Dests: map[string]*DestStat{}, IPs: map[string]*counter{},
		Protos: map[string]*protoStat{}, Reasons: map[string]int64{}, IPSet: map[string]bool{}, HostSet: map[string]bool{}}
	return a
}

func (a *Aggregator) bucket(t time.Time) *Bucket {
	sec := t.Unix() / BucketSec
	b := &a.ring[sec%numBuckets]
	if b.T != sec*BucketSec*1000 {
		*b = Bucket{T: sec * BucketSec * 1000}
	}
	return b
}

func appKey(p *events.Process) (key, name string) {
	if p == nil || (p.PID == 0 && p.Name == "" && p.AppName == "") {
		return "(unknown)", "(unknown process)"
	}
	switch {
	case p.BundleID != "":
		return p.BundleID, p.DisplayName()
	case p.Path != "":
		return p.Path, p.DisplayName()
	}
	return p.Name, p.DisplayName()
}

func (a *Aggregator) app(key, name string, ts int64) *AppStat {
	x := a.s.Apps[key]
	if x == nil {
		if len(a.s.Apps) >= maxKeys {
			a.s.Overflow++
			return nil
		}
		x = &AppStat{Key: key, Name: name, PIDs: map[int]int64{}, Domains: map[string]bool{}, Protocols: map[string]int64{}, Conf: map[string]int64{}, FirstSeen: ts}
		a.s.Apps[key] = x
	}
	x.LastSeen = ts
	return x
}

func (a *Aggregator) dest(host, ip string, ts int64) *DestStat {
	key := host
	if key == "" {
		key = ip
	}
	if key == "" {
		return nil
	}
	x := a.s.Dests[key]
	if x == nil {
		if len(a.s.Dests) >= maxKeys {
			a.s.Overflow++
			return nil
		}
		x = &DestStat{Key: key, Host: host, IPs: map[string]bool{}, Ports: map[int]bool{}, Protocols: map[string]int64{}, Apps: map[string]bool{}, FirstSeen: ts}
		a.s.Dests[key] = x
	}
	x.LastSeen = ts
	if ip != "" && len(x.IPs) < 50 {
		x.IPs[ip] = true
	}
	return x
}

func addSet(m map[string]bool, k string, max int) {
	if k != "" && len(m) < max {
		m[k] = true
	}
}

func (a *Aggregator) noteEndpoints(host, ip string) {
	if ip != "" && len(a.s.IPSet) < 100000 {
		a.s.IPSet[ip] = true
	}
	if host != "" && len(a.s.HostSet) < 100000 {
		a.s.HostSet[host] = true
	}
}

func (a *Aggregator) ipCounter(ip string) *counter {
	if ip == "" {
		return nil
	}
	c := a.s.IPs[ip]
	if c == nil {
		if len(a.s.IPs) >= maxKeys {
			return nil
		}
		c = &counter{}
		a.s.IPs[ip] = c
	}
	return c
}

func isLoopbackIface(n string) bool { return strings.HasPrefix(n, "lo") }

// AddTraffic accumulates live wire byte deltas.
func (a *Aggregator) AddTraffic(d events.TrafficDelta) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ts := d.Time.UnixMilli()
	if !isLoopbackIface(d.Interface) {
		a.s.Totals.BytesSent += d.Sent
		a.s.Totals.BytesReceived += d.Recv
		b := a.bucket(d.Time)
		b.BytesSent += d.Sent
		b.BytesRecv += d.Recv
	}
	key, name := d.AppKey, d.App
	if key == "" {
		key, name = "(unknown)", "(unknown process)"
	}
	if x := a.app(key, name, ts); x != nil {
		x.BytesSent += d.Sent
		x.BytesRecv += d.Recv
		x.BundleID, x.Path = firstNonEmpty(x.BundleID, d.BundleID), firstNonEmpty(x.Path, d.AppPath)
	}
	if x := a.dest(d.Host, d.IP, ts); x != nil {
		x.BytesSent += d.Sent
		x.BytesRecv += d.Recv
	}
	if c := a.ipCounter(d.IP); c != nil {
		c.Bytes += d.Sent + d.Recv
	}
	if d.Protocol != "" {
		p := a.s.Protos[d.Protocol]
		if p == nil {
			p = &protoStat{}
			a.s.Protos[d.Protocol] = p
		}
		p.Bytes += d.Sent + d.Recv
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Observe updates aggregates from one event. byteLive tells whether wire
// bytes arrive through AddTraffic (true for live sessions).
func (a *Aggregator) Observe(e *events.Event) { a.observe(e, true) }

// ObserveReplay is used when rebuilding from stored events: terminal flow
// events carry the byte counts, because no AddTraffic deltas exist.
func (a *Aggregator) ObserveReplay(e *events.Event) { a.observe(e, false) }

func (a *Aggregator) observe(e *events.Event, live bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := &a.s.Totals
	t.Events++
	ts := e.Timestamp.UnixMilli()
	key, name := appKey(e.Process)
	var host, ip, proto string
	var port int
	var iface string
	viaProxy := false
	if n := e.Network; n != nil {
		host, ip, port, proto, iface, viaProxy = n.Hostname, n.DestinationIP, n.DestinationPort, n.ApplicationProtocol, n.Interface, n.ViaProxy
	}
	if host == "" && e.HTTP != nil {
		host = e.HTTP.Host
	}
	a.noteEndpoints(host, ip)
	linked := e.FlowID != "" && e.CaptureSource != events.SourcePacket

	touchApp := func() *AppStat {
		x := a.app(key, name, ts)
		if x == nil {
			return nil
		}
		if p := e.Process; p != nil {
			if x.BundleID == "" {
				x.BundleID = p.BundleID
			}
			if x.Path == "" {
				x.Path = firstNonEmpty(p.AppPath, p.Path)
			}
			if p.PID > 0 && (len(x.PIDs) < 64 || x.PIDs[p.PID] != 0) {
				x.PIDs[p.PID] = ts
			}
		}
		return x
	}
	conf := events.ConfUnknown
	if e.Process != nil && e.Process.AttributionConfidence != "" {
		conf = e.Process.AttributionConfidence
	}
	countAttr := func() {
		if x := a.s.Apps[key]; x != nil {
			x.Conf[string(conf)]++
		}
		switch conf {
		case events.ConfExact:
			a.s.Attr.Exact++
		case events.ConfCorrelated:
			a.s.Attr.Correlated++
		default:
			a.s.Attr.Unknown++
		}
	}
	countReasons := func() {
		if i := e.Inspection; i != nil {
			if i.Reason != "" {
				a.s.Reasons[i.Reason]++
			}
			for _, l := range i.Limitations {
				a.s.Reasons[l]++
			}
		}
	}

	switch e.EventType {
	case events.ConnectionOpen:
		if viaProxy {
			return
		}
		t.Connections++
		a.bucket(e.Timestamp).Conns++
		t.ActiveConnections++
		if x := touchApp(); x != nil {
			x.Connections++
			x.Active++
		}
		if x := a.dest(host, ip, ts); x != nil {
			x.Connections++
			if port > 0 && len(x.Ports) < 50 {
				x.Ports[port] = true
			}
			addSet(x.Apps, name, maxSetItems)
		}
		if c := a.ipCounter(ip); c != nil {
			c.Connections++
		}
	case events.ConnectionClose, events.NetworkFlow:
		if t.ActiveConnections > 0 && e.EventType == events.ConnectionClose && e.CaptureSource == events.SourcePacket {
			t.ActiveConnections--
		}
		x := touchApp()
		if e.EventType == events.ConnectionClose && x != nil && e.CaptureSource == events.SourcePacket && x.Active > 0 {
			x.Active--
		}
		if viaProxy || linked {
			return
		}
		if e.EventType == events.NetworkFlow || e.CaptureSource != events.SourcePacket {
			// connectionless flows and unlinked proxy tunnels have no "open" event
			t.Connections++
			a.bucket(e.Timestamp).Conns++
			if x != nil {
				x.Connections++
			}
			if d := a.dest(host, ip, ts); d != nil {
				d.Connections++
				if port > 0 && len(d.Ports) < 50 {
					d.Ports[port] = true
				}
				addSet(d.Apps, name, maxSetItems)
			}
		}
		countAttr()
		countReasons()
		switch {
		case e.Inspection != nil && e.Inspection.Decrypted:
			t.DecryptedConns++
		case e.Inspection != nil && e.Inspection.PayloadVisible:
			t.PlaintextConns++
		case e.TLS != nil || proto == "HTTPS" || proto == "TLS" || proto == "QUIC":
			t.EncryptedConns++
		default:
			t.PlaintextConns++
		}
		if proto != "" {
			p := a.s.Protos[proto]
			if p == nil {
				p = &protoStat{}
				a.s.Protos[proto] = p
			}
			p.Count++
			if x != nil {
				x.Protocols[proto]++
			}
			if d := a.dest(host, ip, ts); d != nil {
				d.Protocols[proto]++
			}
		}
		if !live || e.CaptureSource != events.SourcePacket {
			// replay (or unlinked proxy tunnel): bytes are in the terminal event
			if !isLoopbackIface(iface) {
				t.BytesSent += e.BytesSent
				t.BytesReceived += e.BytesReceived
				b := a.bucket(e.Timestamp)
				b.BytesSent += e.BytesSent
				b.BytesRecv += e.BytesReceived
			}
			if x != nil {
				x.BytesSent += e.BytesSent
				x.BytesRecv += e.BytesReceived
			}
			if d := a.dest(host, ip, ts); d != nil {
				d.BytesSent += e.BytesSent
				d.BytesRecv += e.BytesReceived
			}
			if c := a.ipCounter(ip); c != nil {
				c.Bytes += e.BytesSent + e.BytesReceived
			}
		}
	case events.HTTPTransaction:
		t.HTTPRequests++
		a.bucket(e.Timestamp).Requests++
		x := touchApp()
		if x != nil {
			x.Requests++
			addSet(x.Domains, host, maxSetItems)
			x.DomainCount = len(x.Domains)
			if proto != "" {
				x.Protocols[proto]++
			}
		}
		d := a.dest(host, ip, ts)
		if d != nil {
			d.Requests++
			if port > 0 && len(d.Ports) < 50 {
				d.Ports[port] = true
			}
			addSet(d.Apps, name, maxSetItems)
			if proto != "" {
				d.Protocols[proto]++
			}
		}
		if c := a.ipCounter(ip); c != nil {
			c.Requests++
		}
		if h := e.HTTP; h != nil && h.Response != nil {
			switch sc := h.Response.StatusCode; {
			case sc >= 500:
				t.HTTP5xx++
			case sc >= 400:
				t.HTTP4xx++
			case sc >= 300:
				t.HTTP3xx++
			case sc >= 200:
				t.HTTP2xx++
			}
		}
		t.PayloadBytesSent += e.BytesSent
		t.PayloadBytesRecv += e.BytesReceived
		if e.FlowID == "" && e.ConnectionID != "" && !a.seenConn[e.ConnectionID] && len(a.seenConn) < 100000 {
			// no passive capture saw this connection: count it once from the proxy's view
			a.seenConn[e.ConnectionID] = true
			t.Connections++
			a.bucket(e.Timestamp).Conns++
			if x != nil {
				x.Connections++
			}
			if d != nil {
				d.Connections++
			}
			switch {
			case e.Inspection != nil && e.Inspection.Decrypted:
				t.DecryptedConns++
			case e.Inspection != nil && e.Inspection.PayloadVisible:
				t.PlaintextConns++
			default:
				t.EncryptedConns++
			}
		}
		if e.FlowID == "" { // not linked to a wire flow: payload bytes are the only measure
			t.BytesSent += e.BytesSent
			t.BytesReceived += e.BytesReceived
			b := a.bucket(e.Timestamp)
			b.BytesSent += e.BytesSent
			b.BytesRecv += e.BytesReceived
			if x != nil {
				x.BytesSent += e.BytesSent
				x.BytesRecv += e.BytesReceived
			}
			if d != nil {
				d.BytesSent += e.BytesSent
				d.BytesRecv += e.BytesReceived
			}
			if c := a.ipCounter(ip); c != nil {
				c.Bytes += e.BytesSent + e.BytesReceived
			}
		}
		countAttr()
		countReasons()
	case events.DNSQuery:
		t.DNSQueries++
		touchApp()
	case events.TLSHandshake, events.WebSocketMessage:
		touchApp()
	case events.CaptureError:
		a.s.Reasons["capture_error"]++
	}
}

type Snapshot struct {
	Totals      Totals       `json:"totals"`
	BucketSec   int          `json:"bucketSec"`
	Series      []Bucket     `json:"series"`
	Protocols   []ProtoItem  `json:"protocols"`
	TopApps     []TopItem    `json:"topApps"`
	TopDomains  []TopItem    `json:"topDomains"`
	TopIPs      []TopItem    `json:"topIPs"`
	Attribution Attribution  `json:"attribution"`
	Limitations []Limitation `json:"limitations"`
	Overflow    int64        `json:"keyOverflow"`
}

// Snapshot builds the API view. activeConns overrides the active connection
// total with the live flow table size when >= 0.
func (a *Aggregator) Snapshot(activeConns int) Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.s.Totals
	t.UniqueIPs, t.UniqueDomains = len(a.s.IPSet), len(a.s.HostSet)
	if activeConns >= 0 {
		t.ActiveConnections = int64(activeConns)
	}
	if t.HTTPRequests > 0 {
		t.HTTPErrorRate = float64(t.HTTP4xx+t.HTTP5xx) / float64(t.HTTPRequests)
	}
	snap := Snapshot{Totals: t, BucketSec: BucketSec, Attribution: a.s.Attr, Overflow: a.s.Overflow}
	for _, b := range a.ring {
		if b.T != 0 {
			snap.Series = append(snap.Series, b)
		}
	}
	sort.Slice(snap.Series, func(i, j int) bool { return snap.Series[i].T < snap.Series[j].T })
	for n, p := range a.s.Protos {
		snap.Protocols = append(snap.Protocols, ProtoItem{n, p.Count, p.Bytes})
	}
	sort.Slice(snap.Protocols, func(i, j int) bool {
		if snap.Protocols[i].Count == snap.Protocols[j].Count {
			return snap.Protocols[i].Bytes > snap.Protocols[j].Bytes
		}
		return snap.Protocols[i].Count > snap.Protocols[j].Count
	})
	for _, x := range a.s.Apps {
		snap.TopApps = append(snap.TopApps, TopItem{x.Name, x.BytesSent + x.BytesRecv, x.Requests, x.Connections})
	}
	for _, x := range a.s.Dests {
		if x.Host != "" {
			snap.TopDomains = append(snap.TopDomains, TopItem{x.Host, x.BytesSent + x.BytesRecv, x.Requests, x.Connections})
		}
	}
	for ip, c := range a.s.IPs {
		snap.TopIPs = append(snap.TopIPs, TopItem{ip, c.Bytes, c.Requests, c.Connections})
	}
	top := func(l []TopItem) []TopItem {
		sort.Slice(l, func(i, j int) bool {
			if l[i].Bytes == l[j].Bytes {
				return l[i].Requests > l[j].Requests
			}
			return l[i].Bytes > l[j].Bytes
		})
		if len(l) > 10 {
			l = l[:10]
		}
		return l
	}
	snap.TopApps, snap.TopDomains, snap.TopIPs = top(snap.TopApps), top(snap.TopDomains), top(snap.TopIPs)
	snap.Limitations = limitations(a.s.Reasons, a.s.Attr)
	return snap
}

var limitDefs = []Limitation{
	{Code: events.ReasonTLSNotIntercept, Title: "Encrypted connections (metadata only)", Description: "TLS traffic that was not routed through the intercepting proxy. Only SNI, ALPN, addresses and sizes are visible. This includes apps that ignore the system proxy."},
	{Code: events.ReasonPinned, Title: "Certificate-pinned / rejected interception", Description: "The client refused the netmon CA certificate (typically certificate pinning). netmon does not bypass pinning; only metadata is recorded."},
	{Code: events.ReasonExcluded, Title: "Excluded by rule", Description: "Domains or processes in your exclusion list were tunnelled without decryption."},
	{Code: events.ReasonInterceptOff, Title: "HTTPS interception disabled", Description: "CONNECT tunnels passed through because HTTPS interception is off."},
	{Code: events.ReasonCANotAvailable, Title: "No CA available", Description: "HTTPS interception was requested but no local CA exists."},
	{Code: events.ReasonQUIC, Title: "QUIC / HTTP/3", Description: "QUIC is encrypted end-to-end and cannot be intercepted by an HTTP proxy. Only UDP metadata is visible. netmon does not block QUIC to force a fallback."},
	{Code: events.ReasonECH, Title: "Encrypted Client Hello", Description: "The real server name is encrypted; only the outer (public) name is visible."},
	{Code: events.ReasonDoT, Title: "Encrypted DNS (DoT)", Description: "DNS over TLS on port 853: queries are not observable."},
	{Code: events.ReasonDoH, Title: "Encrypted DNS (DoH suspected)", Description: "Connections to well-known DNS-over-HTTPS resolvers; queries are not observable."},
	{Code: events.ReasonVPN, Title: "VPN / tunnel interfaces", Description: "Traffic on tunnel interfaces. The same data may also appear encrypted on the physical interface, and visibility is limited."},
	{Code: events.ReasonUnknownProto, Title: "Unrecognised encrypted protocol", Description: "Opaque traffic that is neither plain HTTP nor recognisable TLS/QUIC."},
	{Code: events.ReasonUpstreamError, Title: "Upstream errors", Description: "The proxy could not reach or verify the upstream server (upstream certificate verification is never disabled)."},
	{Code: events.ReasonWSCompressed, Title: "Compressed WebSocket frames", Description: "permessage-deflate frames are recorded as metadata only."},
	{Code: events.ReasonTruncated, Title: "Truncated bodies", Description: "Bodies larger than the configured capture limit were truncated."},
	{Code: "capture_error", Title: "Capture errors", Description: "Errors reported by the capture components."},
}

func limitations(reasons map[string]int64, attr Attribution) []Limitation {
	var out []Limitation
	for _, d := range limitDefs {
		d.Count = reasons[d.Code]
		out = append(out, d)
	}
	out = append(out, Limitation{Code: "unknown_process", Title: "Unknown process attribution",
		Description: "Short-lived sockets, other users' processes (without root) and connections that closed before they could be matched. netmon never guesses an owner.", Count: attr.Unknown})
	return out
}

func (a *Aggregator) Applications() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]map[string]any, 0, len(a.s.Apps))
	for _, x := range a.s.Apps {
		pids := make([]int, 0, len(x.PIDs))
		for p := range x.PIDs {
			pids = append(pids, p)
		}
		sort.Ints(pids)
		doms := make([]string, 0, len(x.Domains))
		for d := range x.Domains {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		dc := len(doms)
		if len(doms) > 20 {
			doms = doms[:20]
		}
		out = append(out, map[string]any{
			"key": x.Key, "name": x.Name, "bundleId": x.BundleID, "path": x.Path, "pids": pids,
			"requests": x.Requests, "connections": x.Connections, "activeConnections": x.Active,
			"bytesSent": x.BytesSent, "bytesReceived": x.BytesRecv, "domains": doms, "domainCount": dc,
			"protocols": x.Protocols, "firstSeen": x.FirstSeen, "lastSeen": x.LastSeen,
			"confidence": map[string]int64{"exact": x.Conf["exact"], "correlated": x.Conf["correlated"], "unknown": x.Conf["unknown"]},
		})
	}
	sort.Slice(out, func(i, j int) bool {
		bi := out[i]["bytesSent"].(int64) + out[i]["bytesReceived"].(int64)
		bj := out[j]["bytesSent"].(int64) + out[j]["bytesReceived"].(int64)
		if bi == bj {
			return out[i]["requests"].(int64) > out[j]["requests"].(int64)
		}
		return bi > bj
	})
	return out
}

func (a *Aggregator) Destinations() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]map[string]any, 0, len(a.s.Dests))
	for _, x := range a.s.Dests {
		ips := keys(x.IPs)
		apps := keys(x.Apps)
		ports := make([]int, 0, len(x.Ports))
		for p := range x.Ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		out = append(out, map[string]any{
			"key": x.Key, "host": x.Host, "ips": ips, "ports": ports, "protocols": x.Protocols, "apps": apps,
			"firstSeen": x.FirstSeen, "lastSeen": x.LastSeen, "connections": x.Connections, "requests": x.Requests,
			"bytesSent": x.BytesSent, "bytesReceived": x.BytesRecv,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["lastSeen"].(int64) > out[j]["lastSeen"].(int64)
	})
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Save returns a copy of the state for persistence.
func (a *Aggregator) Save() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.s
	st.Buckets = nil
	for _, b := range a.ring {
		if b.T != 0 {
			st.Buckets = append(st.Buckets, b)
		}
	}
	return st
}

// Restore loads persisted state.
func (a *Aggregator) Restore(st State) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st.Apps == nil {
		st.Apps = map[string]*AppStat{}
	}
	if st.Dests == nil {
		st.Dests = map[string]*DestStat{}
	}
	if st.IPs == nil {
		st.IPs = map[string]*counter{}
	}
	if st.Protos == nil {
		st.Protos = map[string]*protoStat{}
	}
	if st.Reasons == nil {
		st.Reasons = map[string]int64{}
	}
	if st.IPSet == nil {
		st.IPSet = map[string]bool{}
	}
	if st.HostSet == nil {
		st.HostSet = map[string]bool{}
	}
	for _, x := range st.Apps {
		if x.PIDs == nil {
			x.PIDs = map[int]int64{}
		}
		if x.Domains == nil {
			x.Domains = map[string]bool{}
		}
		if x.Protocols == nil {
			x.Protocols = map[string]int64{}
		}
		if x.Conf == nil {
			x.Conf = map[string]int64{}
		}
	}
	a.s = st
	for _, b := range st.Buckets {
		a.ring[(b.T/1000/BucketSec)%numBuckets] = b
	}
	a.s.Buckets = nil
}
