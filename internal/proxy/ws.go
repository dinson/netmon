package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"netmon/internal/events"
	"netmon/internal/protocol"
)

const maxWSEvents = 20000

// websocket tunnels an HTTP/1.1 upgrade and records handshake + frames.
func (s *Server) websocket(w http.ResponseWriter, r *http.Request, scheme, authority, host string, ci *connInfo,
	proc *events.Process, decrypted, record bool, cfg cfgAlias) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, errNotHijack.Error(), http.StatusInternalServerError)
		return
	}
	t := &txn{start: time.Now()}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	up, err := s.dialTunnel(ctx, cfg, authority)
	cancel()
	if err != nil {
		http.Error(w, "netmon proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	if la, ok := up.LocalAddr().(*net.TCPAddr); ok {
		t.local, t.remote = ap(la), ap(up.RemoteAddr().(*net.TCPAddr))
		s.link(t.local, t.remote, host, proc, decrypted, ci, nil)
	}
	if scheme == "https" { // verified TLS, http/1.1 only for the upgrade
		tc := tls.Client(up, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}, RootCAs: s.d.UpstreamRoots})
		if err := tc.Handshake(); err != nil {
			http.Error(w, "netmon proxy: upstream TLS: "+err.Error(), http.StatusBadGateway)
			return
		}
		st := tc.ConnectionState()
		t.tlsState = &st
		up = tc
	}
	out := r.Clone(context.Background())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host = scheme, authority
	if err := out.Write(up); err != nil {
		http.Error(w, "netmon proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	ubr := bufio.NewReader(up)
	resp, err := http.ReadResponse(ubr, out)
	if err != nil {
		http.Error(w, "netmon proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	t.respAt = time.Now()
	client, cbuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if err := resp.Write(client); err != nil {
		return
	}
	reqCap := &capBuf{max: 0}
	respCap := &capBuf{max: 0}
	if record {
		s.emitTxn(cfg, r, scheme, authority, host, ci, proc, decrypted, t, reqCap, resp, respCap, 0, nil)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}
	compressed := strings.Contains(strings.ToLower(resp.Header.Get("Sec-WebSocket-Extensions")), "permessage-deflate")
	wsURL := scheme + "://" + authority + r.URL.RequestURI()
	if scheme == "https" {
		wsURL = "wss" + wsURL[len("https"):]
	} else {
		wsURL = "ws" + wsURL[len("http"):]
	}
	var count atomic.Int64
	emit := func(dir string, f protocol.WSFrame) {
		if !record || count.Add(1) > maxWSEvents {
			return
		}
		s.emitWS(cfg, dir, f, compressed, wsURL, host, authority, ci, proc, t, decrypted)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	limit := 64 << 10
	go func() { // client -> server
		defer wg.Done()
		p := &protocol.WSParser{Limit: limit}
		pipeWS(up, cbuf.Reader, func(b []byte) {
			for _, f := range p.Feed(b) {
				emit("client_to_server", f)
			}
		})
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() { // server -> client
		defer wg.Done()
		p := &protocol.WSParser{Limit: limit}
		pipeWS(client, ubr, func(b []byte) {
			for _, f := range p.Feed(b) {
				emit("server_to_client", f)
			}
		})
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func pipeWS(dst io.Writer, src io.Reader, tap func([]byte)) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			tap(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) emitWS(cfg cfgAlias, dir string, f protocol.WSFrame, compressed bool, wsURL, host, authority string,
	ci *connInfo, proc *events.Process, t *txn, decrypted bool) {
	id := events.NewID()
	ws := &events.WebSocket{Direction: dir, Opcode: protocol.OpcodeName(f.Opcode), Size: int64(f.Length), Truncated: f.Trunc, URL: wsURL}
	in := &events.Inspect{PayloadVisible: true, Decrypted: decrypted, Truncated: f.Trunc}
	switch {
	case f.RSV1 && compressed:
		ws.Compressed = true
		in.PayloadVisible = false
		in.Reason = events.ReasonWSCompressed
	case f.Opcode == 1 || (f.Opcode == 8 || f.Opcode == 9 || f.Opcode == 10) && utf8.Valid(f.Payload):
		body, _ := s.d.Red.Body("text/plain", f.Payload)
		if red, _ := s.d.Red.Body("application/json", body); len(red) > 0 {
			body = red
		}
		if len(body) <= cfg.Storage.InlineBodyMaxKB<<10 {
			ws.Text = string(body)
		} else if st := s.d.Payloads(); st != nil {
			ws.PayloadRef, _ = st.WritePayload(id+"-ws.bin", body)
		}
	default:
		ws.Binary = true
		if len(f.Payload) > 0 {
			if st := s.d.Payloads(); st != nil {
				ws.PayloadRef, _ = st.WritePayload(id+"-ws.bin", f.Payload)
			}
		}
	}
	src := events.SourceHTTP
	if strings.HasPrefix(wsURL, "wss") {
		src = events.SourceHTTPS
	}
	ev := &events.Event{ID: id, Timestamp: time.Now().UTC(), EventType: events.WebSocketMessage, CaptureSource: src,
		ConnectionID: ci.id, Process: proc, WebSocket: ws, Inspection: in, ByteBasis: events.BasisPayload}
	ev.Network = &events.Network{Direction: "outbound", Hostname: host, HostnameSource: "proxy", TransportProtocol: "TCP", ApplicationProtocol: "WebSocket"}
	if t.remote.IsValid() {
		ev.Network.SourceIP, ev.Network.SourcePort = t.local.Addr().String(), int(t.local.Port())
		ev.Network.DestinationIP, ev.Network.DestinationPort = t.remote.Addr().String(), int(t.remote.Port())
		if s.d.Flows != nil {
			if fid, ok := s.d.Flows.FlowID(corrTuple(t.local, t.remote)); ok {
				ev.FlowID = fid
			}
		}
	}
	if dir == "client_to_server" {
		ev.BytesSent = int64(f.Length)
	} else {
		ev.BytesReceived = int64(f.Length)
	}
	s.d.Sink.Emit(ev)
}
