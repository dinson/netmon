package proxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"netmon/internal/events"
)

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func headerSize(h http.Header) int64 {
	var n int64
	for k, v := range h {
		for _, x := range v {
			n += int64(len(k) + len(x) + 4)
		}
	}
	return n
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func upstreamTLS(cs *tls.ConnectionState) *events.TLS {
	t := &events.TLS{Version: tlsVersionName(cs.Version), ServerName: cs.ServerName, NegotiatedALPN: cs.NegotiatedProtocol,
		CipherSuite: tls.CipherSuiteName(cs.CipherSuite)}
	for i, c := range cs.PeerCertificates {
		if i >= 4 {
			break
		}
		sum := sha256.Sum256(c.Raw)
		t.Certificates = append(t.Certificates, certInfo(c, strings.ToUpper(hex.EncodeToString(sum[:]))))
	}
	return t
}

func certInfo(c *x509.Certificate, sha string) events.CertInfo {
	ci := events.CertInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: sha, DNSNames: c.DNSNames}
	if len(ci.DNSNames) > 10 {
		ci.DNSNames = ci.DNSNames[:10]
	}
	return ci
}

func normProto(p string) string {
	switch p {
	case "HTTP/2.0":
		return "HTTP/2"
	}
	return p
}

func isWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// txn gathers everything needed for one http_transaction event.
type txn struct {
	start, respAt time.Time
	local, remote netip.AddrPort
	tlsState      *tls.ConnectionState
	reused        bool
}

// forward relays one request upstream, streaming the response back while
// recording bounded copies of both bodies.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, scheme, authority string, ci *connInfo, decrypted bool) {
	cfg := s.d.Config()
	proc := s.process(ci)
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		host, portStr = authority, map[string]string{"https": "443"}[scheme]
		if scheme != "https" {
			portStr = "80"
		}
		authority = net.JoinHostPort(strings.Trim(host, "[]"), portStr)
	}
	if authority == s.addr {
		http.Error(w, "proxy loop", http.StatusBadRequest)
		return
	}
	record := !s.excludedProcess(cfg, proc) && !(scheme == "http" && s.excludedDomain(cfg, host))
	if isWebSocket(r) && r.ProtoMajor == 1 {
		s.websocket(w, r, scheme, authority, host, ci, proc, decrypted, record, cfg)
		return
	}

	u := *r.URL
	u.Scheme, u.Host = scheme, authority
	if (scheme == "https" && portStr == "443") || (scheme == "http" && portStr == "80") {
		u.Host = hostForURL(host)
	}
	out := r.Clone(r.Context())
	out.URL, out.RequestURI, out.Host = &u, "", r.Host
	if out.Host == "" || r.ProtoMajor == 2 && out.Host == "" {
		out.Host = u.Host
	}
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	maxReq, maxResp := cfg.Payload.MaxRequestBodyKB<<10, cfg.Payload.MaxResponseBodyKB<<10
	reqCap := &capBuf{max: maxReq}
	if r.Body != nil && r.Body != http.NoBody {
		out.Body = &teeReadCloser{r: r.Body, c: reqCap}
	}

	t := &txn{start: time.Now()}
	trace := &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			t.reused = i.Reused
			if la, ok := i.Conn.LocalAddr().(*net.TCPAddr); ok {
				if ra, ok := i.Conn.RemoteAddr().(*net.TCPAddr); ok {
					t.local, t.remote = ap(la), ap(ra)
					if s.d.Linker != nil {
						s.link(t.local, t.remote, host, proc, decrypted, ci, nil)
					}
				}
			}
			if tc, ok := i.Conn.(*tls.Conn); ok {
				st := tc.ConnectionState()
				t.tlsState = &st
			}
		},
		GotFirstResponseByte: func() { t.respAt = time.Now() },
	}
	out = out.WithContext(httptrace.WithClientTrace(out.Context(), trace))

	resp, err := s.getTransport(cfg).RoundTrip(out)
	if err != nil {
		s.Failed.Add(1)
		msg := "netmon proxy: upstream request failed: " + err.Error()
		http.Error(w, msg, http.StatusBadGateway)
		if record {
			s.emitTxn(cfg, r, scheme, authority, host, ci, proc, decrypted, t, reqCap, nil, nil, 0, err)
		}
		return
	}
	defer resp.Body.Close()
	if t.respAt.IsZero() {
		t.respAt = time.Now()
	}
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	wh := w.Header()
	for k, v := range resp.Header {
		wh[k] = v
	}
	w.WriteHeader(resp.StatusCode)

	respCap := &capBuf{max: maxResp}
	streaming := resp.ContentLength < 0 || strings.Contains(resp.Header.Get("Content-Type"), "event-stream")
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	var copyErr error
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			_, _ = respCap.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				copyErr = werr
				break
			}
			if streaming {
				_ = rc.Flush()
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				copyErr = rerr
			}
			break
		}
	}
	if record {
		s.emitTxn(cfg, r, scheme, authority, host, ci, proc, decrypted, t, reqCap, resp, respCap, 0, copyErr)
	}
}

func hostForURL(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func ap(a *net.TCPAddr) netip.AddrPort {
	x := a.AddrPort()
	return netip.AddrPortFrom(x.Addr().Unmap(), x.Port())
}

func (s *Server) emitTxn(cfg configT, r *http.Request, scheme, authority, host string, ci *connInfo, proc *events.Process,
	decrypted bool, t *txn, reqCap *capBuf, resp *http.Response, respCap *capBuf, _ int, ioErr error) {
	s.Txns.Add(1)
	id := events.NewIDAt(t.start)
	src := events.SourceHTTP
	if scheme == "https" {
		src = events.SourceHTTPS
	}
	port, _ := strconv.Atoi(portOf(authority))
	fullURL := scheme + "://" + authority + r.URL.RequestURI()
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		fullURL = scheme + "://" + hostForURL(host) + r.URL.RequestURI()
	}
	var query [][2]string
	if q := r.URL.Query(); len(q) > 0 {
		for _, kv := range strings.Split(r.URL.RawQuery, "&") {
			k, v, _ := strings.Cut(kv, "=")
			ku, _ := url.QueryUnescape(k)
			vu, _ := url.QueryUnescape(v)
			query = append(query, [2]string{ku, vu})
		}
	}
	reqCT := r.Header.Get("Content-Type")
	reqEnc := r.Header.Get("Content-Encoding")
	reqBody := s.makeBody(reqCap.buf.Bytes(), reqCap.total, reqCap.truncated(), reqCT, reqEnc, id+"-req.bin")
	h := &events.HTTP{
		Method: r.Method, URL: fullURL, Scheme: scheme, Host: host, Port: port, Path: r.URL.Path, Query: query,
		ProtocolVersion: normProto(r.Proto),
		Request: events.HTTPMessage{Headers: events.Headers(r.Header.Clone()), Body: reqBody, Size: reqCap.total,
			ContentTyp: reqCT, Timestamp: t.start.UTC()},
	}
	if r.Host != "" && r.Host != authority && !strings.EqualFold(stripPort(r.Host), host) {
		h.Request.Headers["Host"] = []string{r.Host}
	} else if _, ok := h.Request.Headers["Host"]; !ok && r.Host != "" {
		h.Request.Headers["Host"] = []string{r.Host}
	}
	ev := &events.Event{ID: id, Timestamp: t.start.UTC(), EventType: events.HTTPTransaction, CaptureSource: src,
		ConnectionID: ci.id, Process: proc, HTTP: h, ByteBasis: events.BasisPayload,
		DurationMs: float64(time.Since(t.start).Microseconds()) / 1000}
	ev.Network = &events.Network{Direction: "outbound", Hostname: host, HostnameSource: "proxy", DestinationPort: port,
		TransportProtocol: "TCP", ApplicationProtocol: map[bool]string{true: "HTTPS", false: "HTTP"}[scheme == "https"]}
	if t.remote.IsValid() {
		ev.Network.SourceIP, ev.Network.SourcePort = t.local.Addr().String(), int(t.local.Port())
		ev.Network.DestinationIP, ev.Network.DestinationPort = t.remote.Addr().String(), int(t.remote.Port())
		ev.Network.IPVersion = map[bool]int{true: 4, false: 6}[t.remote.Addr().Is4()]
		if s.d.Flows != nil {
			if fid, ok := s.d.Flows.FlowID(corrTuple(t.local, t.remote)); ok {
				ev.FlowID = fid
			}
		}
	}
	ev.Network.ViaProxy = false
	in := &events.Inspect{PayloadVisible: true, Decrypted: scheme == "https" && decrypted}
	if reqBody != nil && reqBody.Truncated {
		in.Truncated = true
	}
	ev.BytesSent = headerSize(r.Header) + reqCap.total
	if t.tlsState != nil {
		ev.TLS = upstreamTLS(t.tlsState)
	}
	if resp != nil {
		respCT := resp.Header.Get("Content-Type")
		rb := s.makeBody(respCap.buf.Bytes(), respCap.total, respCap.truncated(), respCT, resp.Header.Get("Content-Encoding"), id+"-resp.bin")
		h.Response = &events.HTTPMessage{Headers: events.Headers(resp.Header.Clone()), Body: rb, Size: respCap.total,
			StatusCode: resp.StatusCode, Status: resp.Status, ContentTyp: respCT, Timestamp: t.respAt.UTC()}
		if rb != nil && rb.Truncated {
			in.Truncated = true
		}
		ev.BytesReceived = headerSize(resp.Header) + respCap.total
		h.Streaming = strings.Contains(respCT, "event-stream") || resp.ContentLength < 0
		if resp.ProtoMajor != 0 {
			h.ProtocolVersion = normProto(resp.Proto)
		}
	}
	if ioErr != nil {
		ev.Error = &events.ErrorInfo{Component: "proxy", Message: ioErr.Error()}
		if resp == nil {
			in.PayloadVisible = reqBody != nil
			in.Reason = events.ReasonUpstreamError
			s.Failed.Add(1)
		}
	}
	if in.Truncated && in.Reason == "" {
		in.Limitations = append(in.Limitations, events.ReasonTruncated)
	}
	ev.Inspection = in
	// redaction of generic fields happens in the pipeline; bodies already redacted.
	s.d.Sink.Emit(ev)
}

type configT = cfgAlias

func portOf(authority string) string {
	_, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "0"
	}
	return p
}

var _ = bufio.NewReader
var _ context.Context
