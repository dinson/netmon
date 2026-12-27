package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"netmon/internal/events"
)

// singleConnListener hands one connection to an http.Server and unblocks Accept
// with an error once that connection is closed.
type singleConnListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

type notifyConn struct {
	net.Conn
	l *singleConnListener
}

func (c *notifyConn) Close() error { c.l.once.Do(func() { close(c.l.done) }); return c.Conn.Close() }

func newSingle(c net.Conn) *singleConnListener {
	l := &singleConnListener{ch: make(chan net.Conn, 1), done: make(chan struct{})}
	l.ch <- &notifyConn{Conn: c, l: l}
	return l
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, io.EOF
	}
}
func (l *singleConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *singleConnListener) Addr() net.Addr { return &net.TCPAddr{} }

func isCertRejection(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToLower(err.Error())
	for _, p := range []string{"bad certificate", "unknown certificate", "certificate unknown", "unknown ca", "certificate required", "remote error: tls", "eof", "connection reset"} {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}

// mitm terminates the client's TLS with a CA-signed leaf certificate and serves
// the decrypted requests through forward().
func (s *Server) mitm(conn net.Conn, host, port, hostport string, ci *connInfo, proc *events.Process) {
	ca := s.d.CA()
	start := time.Now()
	var sni string
	tc := tls.Server(conn, &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni = h.ServerName
			name := h.ServerName
			if name == "" {
				name = host
			}
			return ca.Leaf(name)
		},
		MinVersion: tls.VersionTLS12,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		ev := s.tunnelEvent(host, port, ci, proc, start)
		ev.Inspection = &events.Inspect{Reason: events.ReasonPinned}
		if !isCertRejection(err) {
			ev.Inspection.Reason = events.ReasonUpstreamError
		}
		ev.Error = &events.ErrorInfo{Component: "proxy-tls", Message: "client TLS handshake failed (the client probably does not trust the netmon CA or pins certificates): " + err.Error()}
		if sni != "" {
			ev.TLS = &events.TLS{ServerName: sni}
		}
		ev.DurationMs = float64(time.Since(start).Microseconds()) / 1000
		s.Failed.Add(1)
		s.d.Sink.Emit(ev)
		return
	}
	state := tc.ConnectionState()
	h := &mitmHandler{s: s, host: hostport, ci: ci}
	if state.NegotiatedProtocol == "h2" {
		(&http2.Server{MaxConcurrentStreams: 100, IdleTimeout: 2 * time.Minute}).ServeConn(tc, &http2.ServeConnOpts{Handler: h})
		return
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second,
		ConnContext: func(c context.Context, _ net.Conn) context.Context { return context.WithValue(c, connKey, ci) }}
	_ = srv.Serve(newSingle(tc))
}

type mitmHandler struct {
	s    *Server
	host string // authority from CONNECT
	ci   *connInfo
}

func (m *mitmHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	if authority == "" {
		authority = m.host
	}
	// Requests must stay on the tunnel's destination host:port; a mismatching
	// Host header (domain fronting) is routed to what was CONNECTed to.
	if !strings.EqualFold(stripPort(authority), stripPort(m.host)) {
		authority = m.host
	}
	if !strings.Contains(authority, ":") || strings.HasSuffix(authority, "]") {
		authority = m.host
	}
	r = r.WithContext(context.WithValue(r.Context(), connKey, m.ci))
	m.s.forward(w, r, "https", authority, m.ci, true)
}

func stripPort(h string) string {
	if hh, _, err := net.SplitHostPort(h); err == nil {
		return hh
	}
	return h
}

var errNotHijack = errors.New("response writer cannot hijack")
