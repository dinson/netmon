// Package proxy implements the local HTTP/HTTPS forward proxy: plain HTTP,
// CONNECT tunnelling, TLS interception with the local CA (HTTP/1.1 and h2),
// WebSocket capture and streaming-safe body recording. Upstream TLS
// certificates are always verified.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netmon/internal/certificates"
	"netmon/internal/config"
	"netmon/internal/correlation"
	"netmon/internal/events"
	"netmon/internal/process"
	"netmon/internal/protocol"
	"netmon/internal/security"
)

// PayloadStore persists large bodies for the active session.
type PayloadStore interface {
	WritePayload(name string, data []byte) (string, error)
}

type Deps struct {
	Config   func() config.Config
	CA       func() *certificates.Authority
	Sink     events.Sink
	Resolver *process.Resolver
	Linker   *correlation.Linker
	Flows    correlation.FlowLookup
	Red      *security.Redactor
	Payloads func() PayloadStore
	Log      *slog.Logger
	// UpstreamRoots overrides the system roots for upstream verification (tests
	// and corporate roots). Verification is never disabled.
	UpstreamRoots *x509.CertPool
}

type Server struct {
	d    Deps
	log  *slog.Logger
	srv  *http.Server
	ln   net.Listener
	addr string

	tmu       sync.Mutex
	transport *http.Transport
	upKey     string

	active  atomic.Int64
	Txns    atomic.Int64
	Tunnels atomic.Int64
	Failed  atomic.Int64
}

func New(d Deps) *Server {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	return &Server{d: d, log: d.Log}
}

func (s *Server) Addr() string    { return s.addr }
func (s *Server) Listening() bool { return s.ln != nil }
func (s *Server) Active() int64   { return s.active.Load() }
func (s *Server) Port() int {
	if _, p, err := net.SplitHostPort(s.addr); err == nil {
		var n int
		fmt.Sscanf(p, "%d", &n)
		return n
	}
	return 0
}

type ctxKey int

const connKey ctxKey = 1

// connInfo is per client connection state.
type connInfo struct {
	id     string
	client netip.AddrPort
	proxy  netip.AddrPort
	once   sync.Once
	proc   *events.Process
}

func (s *Server) process(ci *connInfo) *events.Process {
	ci.once.Do(func() {
		if s.d.Resolver == nil || !ci.client.IsValid() {
			ci.proc = &events.Process{AttributionConfidence: events.ConfUnknown}
			return
		}
		q := process.Query{Proto: "tcp", LocalIP: ci.client.Addr(), LocalPort: ci.client.Port(),
			RemoteIP: ci.proxy.Addr(), RemotePort: ci.proxy.Port(), When: time.Now()}
		m := s.d.Resolver.LookupWithin(q, 15*time.Millisecond)
		for i := 0; i < 3 && m.Confidence == events.ConfUnknown; i++ { // the client is alive right now; give the kernel table a moment
			time.Sleep(30 * time.Millisecond)
			m = s.d.Resolver.LookupWithin(q, 10*time.Millisecond)
		}
		ci.proc = s.d.Resolver.Describe(m)
	})
	return ci.proc
}

type semListener struct {
	net.Listener
	sem chan struct{}
}

type semConn struct {
	net.Conn
	once sync.Once
	rel  func()
}

func (c *semConn) Close() error { c.once.Do(c.rel); return c.Conn.Close() }

func (l *semListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &semConn{Conn: c, rel: func() { <-l.sem }}, nil
}

// Start listens on the configured loopback address.
func (s *Server) Start(ctx context.Context) error {
	cfg := s.d.Config()
	ln, err := net.Listen("tcp", cfg.Proxy.Listen)
	if err != nil {
		return err
	}
	s.ln = &semListener{Listener: ln, sem: make(chan struct{}, cfg.Proxy.MaxConnections)}
	s.addr = ln.Addr().String()
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.serve),
		ReadHeaderTimeout: 30 * time.Second,
		ConnContext: func(c context.Context, conn net.Conn) context.Context {
			ci := &connInfo{id: events.NewID()}
			if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				ci.client = ta.AddrPort()
				ci.client = netip.AddrPortFrom(ci.client.Addr().Unmap(), ci.client.Port())
			}
			if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok {
				ci.proxy = ta.AddrPort()
				ci.proxy = netip.AddrPortFrom(ci.proxy.Addr().Unmap(), ci.proxy.Port())
			}
			return context.WithValue(c, connKey, ci)
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				s.active.Add(1)
			case http.StateClosed, http.StateHijacked:
				s.active.Add(-1)
			}
		},
	}
	go func() {
		if err := s.srv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("proxy server", "err", err)
		}
	}()
	go func() { <-ctx.Done(); s.Stop() }()
	s.log.Info("proxy listening", "addr", s.addr)
	return nil
}

func (s *Server) Stop() {
	if s.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
	_ = s.srv.Close()
	s.srv, s.ln = nil, nil
	s.tmu.Lock()
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	s.tmu.Unlock()
}

func connOf(r *http.Request) *connInfo {
	ci, _ := r.Context().Value(connKey).(*connInfo)
	if ci == nil {
		ci = &connInfo{id: events.NewID()}
	}
	return ci
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.handleConnect(w, r)
	case r.URL.IsAbs():
		s.forward(w, r, r.URL.Scheme, r.URL.Host, connOf(r), false)
	default:
		s.landing(w, r)
	}
}

func (s *Server) landing(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/ca.pem" {
		if ca := s.d.CA(); ca != nil {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", `attachment; filename="netmon-ca.pem"`)
			_, _ = w.Write(ca.PEM())
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "netmon local inspection proxy. Configure this address as an HTTP/HTTPS proxy.")
}

// ---------- configuration helpers ----------

func matchDomain(host, pat string) bool {
	host, pat = strings.ToLower(strings.TrimSuffix(host, ".")), strings.ToLower(strings.TrimSpace(pat))
	if pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		return strings.HasSuffix(host, pat[1:])
	}
	return host == pat || strings.HasSuffix(host, "."+pat)
}

func (s *Server) excludedDomain(cfg config.Config, host string) bool {
	for _, p := range cfg.Proxy.ExcludeDomains {
		if matchDomain(host, p) {
			return true
		}
	}
	return false
}

func (s *Server) excludedProcess(cfg config.Config, p *events.Process) bool {
	if p == nil || p.PID == 0 {
		return false
	}
	for _, x := range cfg.Proxy.ExcludeProcesses {
		x = strings.ToLower(strings.TrimSpace(x))
		if x == "" {
			continue
		}
		for _, c := range []string{p.Name, p.AppName, p.BundleID} {
			if c != "" && strings.ToLower(c) == x {
				return true
			}
		}
	}
	return false
}

func (s *Server) getTransport(cfg config.Config) *http.Transport {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	if s.transport != nil && s.upKey == cfg.Proxy.UpstreamProxy {
		return s.transport
	}
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	t := &http.Transport{
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // pass bodies through byte-for-byte
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 0,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	if s.d.UpstreamRoots != nil {
		t.TLSClientConfig = &tls.Config{RootCAs: s.d.UpstreamRoots}
	}
	if cfg.Proxy.UpstreamProxy != "" {
		if u, err := url.Parse(cfg.Proxy.UpstreamProxy); err == nil {
			t.Proxy = http.ProxyURL(u)
		}
	}
	s.transport, s.upKey = t, cfg.Proxy.UpstreamProxy
	return t
}

// dialTunnel opens a TCP connection to hostport, through the upstream proxy
// when one is configured.
func (s *Server) dialTunnel(ctx context.Context, cfg config.Config, hostport string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	if cfg.Proxy.UpstreamProxy == "" {
		return d.DialContext(ctx, "tcp", hostport)
	}
	u, err := url.Parse(cfg.Proxy.UpstreamProxy)
	if err != nil {
		return nil, err
	}
	pa := u.Host
	if u.Port() == "" {
		pa = net.JoinHostPort(u.Hostname(), map[string]string{"https": "443"}[u.Scheme])
		if u.Scheme != "https" {
			pa = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	c, err := d.DialContext(ctx, "tcp", pa)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "https" {
		tc := tls.Client(c, &tls.Config{ServerName: u.Hostname()})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		c = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: hostport}, Host: hostport, Header: http.Header{}}
	if u.User != nil {
		pw, _ := u.User.Password()
		req.SetBasicAuth(u.User.Username(), pw)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, fmt.Errorf("upstream proxy refused CONNECT: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufConn{Conn: c, r: br}, nil
	}
	return c, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// ---------- CONNECT ----------

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	cfg := s.d.Config()
	ci := connOf(r)
	hostport := r.Host
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port, hostport = hostport, "443", net.JoinHostPort(hostport, "443")
	}
	if hostport == s.addr {
		http.Error(w, "proxy loop", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	s.Tunnels.Add(1)

	proc := s.process(ci)
	br := bufio.NewReaderSize(client, 16<<10)
	_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, err := br.Peek(1)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	isTLS := first[0] == 0x16
	ca := s.d.CA()
	var reason string
	switch {
	case s.excludedDomain(cfg, host) || s.excludedProcess(cfg, proc):
		reason = events.ReasonExcluded
	case !isTLS:
		reason = "" // plain protocol inside CONNECT: tunnel it
	case !cfg.Proxy.InterceptHTTPS:
		reason = events.ReasonInterceptOff
	case ca == nil:
		reason = events.ReasonCANotAvailable
	}
	if isTLS && reason == "" {
		s.mitm(&peekConn{Conn: client, r: br}, host, port, hostport, ci, proc)
		return
	}
	s.passthrough(client, br, hostport, host, port, isTLS, reason, ci, proc, cfg)
}

func (s *Server) passthrough(client net.Conn, br *bufio.Reader, hostport, host, port string, isTLS bool, reason string, ci *connInfo, proc *events.Process, cfg config.Config) {
	start := time.Now()
	ev := s.tunnelEvent(host, port, ci, proc, start)
	var ch *protocol.ClientHello
	if isTLS {
		if hdr, err := br.Peek(5); err == nil {
			n := int(hdr[3])<<8 | int(hdr[4])
			if n > 16<<10 {
				n = 16 << 10
			}
			_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
			if b, err := br.Peek(5 + n); err == nil {
				ch, _ = protocol.ParseClientHello(b)
			}
			_ = client.SetReadDeadline(time.Time{})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := s.dialTunnel(ctx, cfg, hostport)
	cancel()
	if err != nil {
		ev.Inspection = &events.Inspect{Reason: events.ReasonUpstreamError}
		ev.Error = &events.ErrorInfo{Component: "proxy", Message: err.Error()}
		s.Failed.Add(1)
		s.d.Sink.Emit(ev)
		return
	}
	defer up.Close()
	if la, ok := up.LocalAddr().(*net.TCPAddr); ok {
		ra := up.RemoteAddr().(*net.TCPAddr)
		ev.Network.SourceIP, ev.Network.SourcePort = la.IP.String(), la.Port
		ev.Network.DestinationIP, ev.Network.DestinationPort = ra.IP.String(), ra.Port
		s.link(la.AddrPort(), ra.AddrPort(), host, proc, false, ci, ev)
	}
	var sent, recv int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(up, br)
		sent = n
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, up)
		recv = n
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	ev.BytesSent, ev.BytesReceived, ev.ByteBasis = sent, recv, events.BasisPayload
	ev.DurationMs = float64(time.Since(start).Microseconds()) / 1000
	in := &events.Inspect{Reason: reason}
	if reason == "" {
		in.Reason = events.ReasonUnknownProto
		if isTLS {
			in.Reason = events.ReasonTLSNotIntercept
		}
	}
	ev.Inspection = in
	if ch != nil {
		ev.TLS = &events.TLS{Version: ch.Version, ServerName: ch.ServerName, ALPN: ch.ALPN, ECH: ch.ECH}
		if ch.ECH {
			in.Limitations = append(in.Limitations, events.ReasonECH)
		}
	}
	s.d.Sink.Emit(ev)
}

func (s *Server) tunnelEvent(host, port string, ci *connInfo, proc *events.Process, ts time.Time) *events.Event {
	var p int
	fmt.Sscanf(port, "%d", &p)
	ev := &events.Event{Timestamp: ts.UTC(), EventType: events.ConnectionClose, CaptureSource: events.SourceHTTPS,
		ConnectionID: ci.id, Process: proc,
		Network: &events.Network{Direction: "outbound", Hostname: host, HostnameSource: "connect", DestinationPort: p,
			TransportProtocol: "TCP", ApplicationProtocol: "HTTPS"}}
	if ip, err := netip.ParseAddr(host); err == nil {
		ev.Network.DestinationIP, ev.Network.Hostname, ev.Network.HostnameSource = ip.String(), "", ""
	}
	return ev
}

// link correlates the upstream socket with passive capture.
func (s *Server) link(local, remote netip.AddrPort, host string, proc *events.Process, decrypted bool, ci *connInfo, ev *events.Event) {
	t := correlation.NewTuple("tcp", local, remote)
	if s.d.Linker != nil {
		s.d.Linker.Note(t, correlation.Link{Process: proc, Host: host, Decrypted: decrypted, ConnID: ci.id})
	}
	if s.d.Flows != nil && ev != nil {
		if id, ok := s.d.Flows.FlowID(t); ok {
			ev.FlowID = id
		}
	}
}
