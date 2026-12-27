package capture

import (
	"net/netip"
	"time"

	"netmon/internal/events"
	"netmon/internal/process"
	"netmon/internal/protocol"
)

type flowKey struct {
	iface string
	proto uint8
	a, b  netip.AddrPort
}

func makeKey(iface string, proto uint8, s, d netip.AddrPort) flowKey {
	if d.Addr().Compare(s.Addr()) < 0 || (s.Addr() == d.Addr() && d.Port() < s.Port()) {
		s, d = d, s
	}
	return flowKey{iface, proto, s, d}
}

// reasm is a minimal in-order TCP reassembler that keeps only the first
// `limit` bytes of one direction: enough for TLS handshakes and HTTP heads.
type reasm struct {
	started bool
	next    uint32
	buf     []byte
	ooo     map[uint32][]byte
	limit   int
	done    bool
}

func (r *reasm) syn(seq uint32) {
	r.started, r.next = true, seq+1
}

// add returns true if the contiguous buffer grew.
func (r *reasm) add(seq uint32, data []byte) bool {
	if r.done || len(data) == 0 {
		return false
	}
	if !r.started {
		r.started, r.next = true, seq
	}
	diff := int32(seq - r.next)
	switch {
	case diff == 0:
		r.append(data)
	case diff < 0:
		skip := int(-diff)
		if skip >= len(data) {
			return false
		}
		r.append(data[skip:])
	default:
		if r.ooo == nil {
			r.ooo = map[uint32][]byte{}
		}
		if len(r.ooo) < 16 {
			r.ooo[seq] = append([]byte(nil), data...)
		}
		return false
	}
	for len(r.ooo) > 0 {
		moved := false
		for s, d := range r.ooo {
			df := int32(s - r.next)
			if df <= 0 {
				delete(r.ooo, s)
				if int(-df) < len(d) {
					r.append(d[-df:])
				}
				moved = true
			}
		}
		if !moved {
			break
		}
	}
	return true
}

func (r *reasm) append(d []byte) {
	room := r.limit - len(r.buf)
	if room <= 0 {
		r.done = true
		return
	}
	n := len(d)
	if n > room {
		n = room
	}
	r.buf = append(r.buf, d[:n]...)
	r.next += uint32(len(d))
	if len(r.buf) >= r.limit {
		r.done = true
	}
}

type dirStat struct {
	packets, bytes, payload int64
}

// Flow is one bidirectional conversation on one interface.
type Flow struct {
	id            string
	key           flowKey
	iface         string
	ipVer         int
	proto         uint8
	init, resp    netip.AddrPort
	local, remote netip.AddrPort
	localSide     int // 0 = initiator is local, 1 = responder is local
	direction     string
	first, last   time.Time
	closedAt      time.Time
	closed        bool
	closeReason   string
	state         string
	fin           [2]bool
	midstream     bool

	d  [2]dirStat
	rs [2]*reasm

	appProto      string
	host, hostSrc string
	viaProxy      bool

	clientHello *protocol.ClientHello
	serverHello *protocol.ServerHello
	tlsDone     bool
	tlsEmitted  bool
	notTLS      bool
	httpReq     *protocol.HTTPRequestHead
	httpResp    *protocol.HTTPResponseHead
	httpDone    [2]bool
	ws          bool
	quic        *protocol.QUICInfo
	quicCrypto  *protocol.QUICCrypto
	quicPkts    int

	proc      *events.Process
	procTries int
	procAt    time.Time
	linked    bool
	decrypted bool

	repSent, repRecv int64 // already reported as traffic deltas
	opened           bool
}

func (f *Flow) sentDir() int { return f.localSide } // dir index of local->remote

func (f *Flow) sent() (bytes, payload, pkts int64) {
	d := f.d[f.sentDir()]
	return d.bytes, d.payload, d.packets
}
func (f *Flow) recv() (bytes, payload, pkts int64) {
	d := f.d[1-f.sentDir()]
	return d.bytes, d.payload, d.packets
}

var portNames = map[uint16]string{
	22: "SSH", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
	443: "HTTPS", 465: "SMTPS", 587: "SMTP", 853: "DoT", 993: "IMAPS", 995: "POP3S", 1900: "SSDP",
	5353: "mDNS", 5222: "XMPP", 5228: "FCM", 3478: "STUN",
}

var dohHosts = map[string]bool{
	"cloudflare-dns.com": true, "mozilla.cloudflare-dns.com": true, "dns.google": true, "dns.quad9.net": true,
	"doh.opendns.com": true, "dns.nextdns.io": true, "doh.dns.apple.com": true, "dns.adguard.com": true,
	"dns64.dns.google": true, "one.one.one.one": true,
}

// appProtocol names the best-known application protocol.
func (f *Flow) appProtocol() string {
	switch {
	case f.ws:
		return "WebSocket"
	case f.quic != nil:
		return "QUIC"
	case f.clientHello != nil || f.serverHello != nil:
		if f.remote.Port() == 853 {
			return "DoT"
		}
		if f.remote.Port() == 443 || hasALPN(f.clientHello, "h2", "http/1.1", "h3") {
			return "HTTPS"
		}
		return "TLS"
	case f.httpReq != nil:
		return "HTTP"
	}
	if f.proto == ProtoICMP || f.proto == ProtoICMPv6 {
		return protoName(f.proto)
	}
	if n, ok := portNames[f.remote.Port()]; ok && !f.notTLSPortGuess() {
		return n
	}
	return protoName(f.proto)
}

// notTLSPortGuess avoids labelling raw TCP on port 443 as HTTPS when we saw
// payload that is demonstrably not TLS.
func (f *Flow) notTLSPortGuess() bool {
	return f.notTLS && f.proto == ProtoTCP && f.remote.Port() == 443
}

func hasALPN(ch *protocol.ClientHello, want ...string) bool {
	if ch == nil {
		return false
	}
	for _, a := range ch.ALPN {
		for _, w := range want {
			if a == w {
				return true
			}
		}
	}
	return false
}

func (f *Flow) tlsInfo() *events.TLS {
	if f.clientHello == nil && f.serverHello == nil {
		return nil
	}
	t := &events.TLS{}
	if ch := f.clientHello; ch != nil {
		t.Version, t.ServerName, t.ALPN, t.ECH = ch.Version, ch.ServerName, ch.ALPN, ch.ECH
	}
	if sh := f.serverHello; sh != nil {
		if sh.Version != "" {
			t.Version = sh.Version
		}
		t.CipherSuite, t.NegotiatedALPN, t.Certificates, t.CertNote = sh.CipherSuite, sh.ALPN, sh.Certs, sh.CertNote
	}
	return t
}

func (e *Engine) queryFor(f *Flow) (process.Query, bool) {
	if f.proto != ProtoTCP && f.proto != ProtoUDP {
		return process.Query{}, false
	}
	pr := "tcp"
	if f.proto == ProtoUDP {
		pr = "udp"
	}
	if !e.isLocal(f.local.Addr()) {
		return process.Query{}, false
	}
	return process.Query{Proto: pr, LocalIP: f.local.Addr(), LocalPort: f.local.Port(), RemoteIP: f.remote.Addr(), RemotePort: f.remote.Port(), When: f.first}, true
}
