package capture

import (
	"bytes"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netmon/internal/certificates"
	"netmon/internal/config"
	"netmon/internal/events"
)

type collect struct {
	mu sync.Mutex
	ev []*events.Event
}

func (c *collect) Emit(e *events.Event) { c.mu.Lock(); c.ev = append(c.ev, e); c.mu.Unlock() }
func (c *collect) of(t events.Type) []*events.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*events.Event
	for _, e := range c.ev {
		if e.EventType == t {
			out = append(out, e)
		}
	}
	return out
}

var (
	me     = net.ParseIP("192.168.1.10")
	server = net.ParseIP("203.0.113.10")
	dnsSrv = net.ParseIP("192.168.1.1")
)

func eth(t testing.TB, ip4 *layers.IPv4, l4 gopacket.SerializableLayer, payload []byte) []byte {
	t.Helper()
	e := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	switch x := l4.(type) {
	case *layers.TCP:
		x.SetNetworkLayerForChecksum(ip4)
	case *layers.UDP:
		x.SetNetworkLayerForChecksum(ip4)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, e, ip4, l4, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tcpPkt(t testing.TB, from, to net.IP, sp, dp uint16, flags string, seq uint32, payload []byte) *RawPacket {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: from, DstIP: to}
	tc := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: seq, Window: 65535}
	for _, c := range flags {
		switch c {
		case 'S':
			tc.SYN = true
		case 'A':
			tc.ACK = true
		case 'F':
			tc.FIN = true
		case 'R':
			tc.RST = true
		case 'P':
			tc.PSH = true
		}
	}
	d := eth(t, ip, tc, payload)
	return &RawPacket{TS: time.Now(), Iface: "en0", LinkType: layers.LinkTypeEthernet, OrigLen: len(d), Data: d}
}

func udpPkt(t testing.TB, from, to net.IP, sp, dp uint16, payload []byte) *RawPacket {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: from, DstIP: to}
	d := eth(t, ip, &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}, payload)
	return &RawPacket{TS: time.Now(), Iface: "en0", LinkType: layers.LinkTypeEthernet, OrigLen: len(d), Data: d}
}

func newTestEngine(sink events.Sink) *Engine {
	e := NewEngine(func() config.Config { return config.Default() }, Deps{Sink: sink})
	e.local = map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}
	return e
}

func feed(e *Engine, ps ...*RawPacket) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range ps {
		e.handle(p)
	}
}

func clientHelloBytes(t *testing.T) []byte {
	ca, _ := certificates.Generate(t.TempDir(), false)
	c, s := net.Pipe()
	var wr bytes.Buffer
	rc := &recorder{Conn: c, wr: &wr}
	go func() { _ = tls.Server(s, &tls.Config{}).Handshake(); s.Close() }()
	_ = tls.Client(rc, &tls.Config{ServerName: "api.example.com", RootCAs: ca.Pool(), NextProtos: []string{"h2"}}).Handshake()
	c.Close()
	return wr.Bytes()
}

type recorder struct {
	net.Conn
	wr *bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) { r.wr.Write(p); return r.Conn.Write(p) }

func TestTCPFlowTLSAggregation(t *testing.T) {
	sink := &collect{}
	e := newTestEngine(sink)
	ch := clientHelloBytes(t)
	// split the ClientHello over two segments, deliver them out of order
	cut := len(ch) / 2
	feed(e,
		tcpPkt(t, me, server, 50000, 443, "S", 1000, nil),
		tcpPkt(t, server, me, 443, 50000, "SA", 5000, nil),
		tcpPkt(t, me, server, 50000, 443, "A", 1001, nil),
		tcpPkt(t, me, server, 50000, 443, "PA", 1001+uint32(cut), ch[cut:]),
		tcpPkt(t, me, server, 50000, 443, "PA", 1001, ch[:cut]),
		tcpPkt(t, server, me, 443, 50000, "PA", 5001, make([]byte, 100)),
		tcpPkt(t, me, server, 50000, 443, "FA", 1001+uint32(len(ch)), nil),
		tcpPkt(t, server, me, 443, 50000, "FA", 5101, nil),
	)
	opens, closes := sink.of(events.ConnectionOpen), sink.of(events.ConnectionClose)
	if len(opens) != 1 || len(closes) != 1 {
		t.Fatalf("opens=%d closes=%d", len(opens), len(closes))
	}
	c := closes[0]
	if c.Network.Hostname != "api.example.com" || c.Network.HostnameSource != "sni" {
		t.Fatalf("hostname: %+v", c.Network)
	}
	if c.Network.ApplicationProtocol != "HTTPS" || c.Network.Direction != "outbound" || c.Network.DestinationPort != 443 || c.Network.SourcePort != 50000 {
		t.Fatalf("network: %+v", c.Network)
	}
	if c.TLS == nil || len(c.TLS.ALPN) != 1 || c.TLS.ALPN[0] != "h2" {
		t.Fatalf("tls: %+v", c.TLS)
	}
	if c.BytesSent <= int64(len(ch)) || c.BytesReceived < 100 || c.ByteBasis != events.BasisWire {
		t.Fatalf("bytes: sent=%d recv=%d", c.BytesSent, c.BytesReceived)
	}
	if c.Inspection.Reason != events.ReasonTLSNotIntercept || c.Inspection.Decrypted {
		t.Fatalf("inspection: %+v", c.Inspection)
	}
	if c.Flow.CloseReason != "fin" || c.FlowID != opens[0].FlowID {
		t.Fatalf("flow: %+v", c.Flow)
	}
	if len(sink.of(events.TLSHandshake)) != 1 {
		t.Fatalf("tls_handshake events: %d", len(sink.of(events.TLSHandshake)))
	}
}

func TestPlainHTTPHintAndMidstream(t *testing.T) {
	sink := &collect{}
	e := newTestEngine(sink)
	req := []byte("GET /hello?x=1 HTTP/1.1\r\nHost: example.org\r\nUser-Agent: curl/8\r\n\r\n")
	feed(e,
		tcpPkt(t, me, server, 50001, 80, "PA", 10, req),
		tcpPkt(t, server, me, 80, 50001, "PA", 90, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
		tcpPkt(t, me, server, 50001, 80, "R", 10+uint32(len(req)), nil),
	)
	cl := sink.of(events.ConnectionClose)
	if len(cl) != 1 {
		t.Fatalf("closes %d", len(cl))
	}
	f := cl[0].Flow
	if f.HTTPMethod != "GET" || f.HTTPHost != "example.org" || f.HTTPStatus != 200 || f.CloseReason != "rst" {
		t.Fatalf("%+v", f)
	}
	if cl[0].Network.ApplicationProtocol != "HTTP" || cl[0].Inspection.Reason != events.ReasonPlainHTTP {
		t.Fatalf("%+v %+v", cl[0].Network, cl[0].Inspection)
	}
}

func TestDNSCorrelationAndHostnameFallback(t *testing.T) {
	sink := &collect{}
	e := newTestEngine(sink)
	q := &layers.DNS{ID: 77, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("www.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	serialize := func(d *layers.DNS) []byte {
		b := gopacket.NewSerializeBuffer()
		if err := d.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	resp := &layers.DNS{ID: 77, QR: true, RD: true, RA: true, Questions: q.Questions, ANCount: 1,
		Answers: []layers.DNSResourceRecord{{Name: []byte("www.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: server.To4()}}}
	feed(e, udpPkt(t, me, dnsSrv, 53000, 53, serialize(q)))
	time.Sleep(20 * time.Millisecond)
	feed(e, udpPkt(t, dnsSrv, me, 53, 53000, serialize(resp)))
	dq, dr := sink.of(events.DNSQuery), sink.of(events.DNSResponse)
	if len(dq) != 1 || len(dr) != 1 {
		t.Fatalf("dns events q=%d r=%d", len(dq), len(dr))
	}
	d := dr[0].DNS
	if d.QueryName != "www.example.com" || len(d.Answers) != 1 || d.Answers[0].Data != "203.0.113.10" || d.LatencyMs <= 0 {
		t.Fatalf("%+v", d)
	}
	// a later connection without SNI gets its hostname from the DNS cache
	feed(e, tcpPkt(t, me, server, 50002, 8080, "S", 1, nil), tcpPkt(t, me, server, 50002, 8080, "R", 2, nil))
	c := sink.of(events.ConnectionClose)[0]
	if c.Network.Hostname != "www.example.com" || c.Network.HostnameSource != "dns" {
		t.Fatalf("dns fallback: %+v", c.Network)
	}
}

func TestUDPFlowAndICMPDoNotDoubleCount(t *testing.T) {
	sink := &collect{}
	e := newTestEngine(sink)
	feed(e, udpPkt(t, me, server, 40000, 9999, make([]byte, 200)), udpPkt(t, server, me, 9999, 40000, make([]byte, 50)))
	e.mu.Lock()
	e.tick(time.Now().Add(2 * time.Minute))
	e.mu.Unlock()
	fl := sink.of(events.NetworkFlow)
	if len(fl) != 1 {
		t.Fatalf("flows=%d", len(fl))
	}
	if fl[0].Flow.PacketsSent != 1 || fl[0].Flow.PacketsRecv != 1 || fl[0].Flow.PayloadSent != 200 || fl[0].Flow.PayloadRecv != 50 {
		t.Fatalf("%+v", fl[0].Flow)
	}
	if fl[0].BytesSent != 200+28 { // payload + IPv4(20) + UDP(8): wire (L3) bytes != payload bytes
		t.Fatalf("wire bytes sent=%d", fl[0].BytesSent)
	}
}

func TestReassemblerOverlapAndGap(t *testing.T) {
	r := &reasm{limit: 100}
	r.syn(99)
	r.add(100, []byte("hello "))
	r.add(111, []byte("rld"))             // gap: buffered
	r.add(103, []byte("lo world, again")) // retransmission overlap fills the gap
	if string(r.buf) != "hello world, again" {
		t.Fatalf("%q", r.buf)
	}
}

func BenchmarkPacketProcessing(b *testing.B) {
	sink := &collect{}
	e := newTestEngine(sink)
	pkts := []*RawPacket{
		tcpPkt(b, me, server, 50000, 8080, "S", 1000, nil),
		tcpPkt(b, server, me, 8080, 50000, "SA", 5000, nil),
	}
	data := make([]byte, 1200)
	for i := 0; i < 64; i++ {
		pkts = append(pkts, tcpPkt(b, server, me, 8080, 50000, "A", 5001+uint32(i*1200), data))
	}
	b.ResetTimer()
	e.mu.Lock()
	for i := 0; i < b.N; i++ {
		e.handle(pkts[i%len(pkts)])
	}
	e.mu.Unlock()
}
