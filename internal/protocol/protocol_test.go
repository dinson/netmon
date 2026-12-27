package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"netmon/internal/certificates"
)

type recConn struct {
	net.Conn
	rd, wr *bytes.Buffer
}

func (r *recConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.rd.Write(p[:n])
	return n, err
}
func (r *recConn) Write(p []byte) (int, error) { r.wr.Write(p); return r.Conn.Write(p) }

func handshake(t *testing.T, max uint16) (clientBytes, serverBytes []byte) {
	t.Helper()
	ca, err := certificates.Generate(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := ca.Leaf("api.example.com")
	c, s := net.Pipe()
	rc := &recConn{Conn: c, rd: &bytes.Buffer{}, wr: &bytes.Buffer{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv := tls.Server(s, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"h2", "http/1.1"}, MaxVersion: max})
		_ = srv.Handshake()
		s.Close()
	}()
	cli := tls.Client(rc, &tls.Config{ServerName: "api.example.com", RootCAs: ca.Pool(), NextProtos: []string{"h2", "http/1.1"}, MaxVersion: max})
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	<-done
	return rc.wr.Bytes(), rc.rd.Bytes()
}

func TestTLS13ClientAndServer(t *testing.T) {
	cb, sb := handshake(t, tls.VersionTLS13)
	ch, st := ParseClientHello(cb)
	if st != Done || ch.ServerName != "api.example.com" || ch.Version != "TLS 1.3" {
		t.Fatalf("client hello: %v %+v", st, ch)
	}
	if len(ch.ALPN) != 2 || ch.ALPN[0] != "h2" {
		t.Fatalf("alpn %v", ch.ALPN)
	}
	// partial data must ask for more, never mis-parse
	if _, st := ParseClientHello(cb[:40]); st != NeedMore {
		t.Fatalf("partial => %v", st)
	}
	sh, st := ParseServerFlight(sb)
	if st != Done || sh.Version != "TLS 1.3" || sh.CipherSuite == "" {
		t.Fatalf("server hello: %v %+v", st, sh)
	}
}

func TestTLS12Certificates(t *testing.T) {
	_, sb := handshake(t, tls.VersionTLS12)
	sh, st := ParseServerFlight(sb)
	if st != Done || sh.Version != "TLS 1.2" || len(sh.Certs) == 0 {
		t.Fatalf("tls1.2: %v %+v", st, sh)
	}
	if sh.Certs[0].DNSNames[0] != "api.example.com" || sh.ALPN != "h2" {
		t.Fatalf("cert/alpn: %+v alpn=%q", sh.Certs[0], sh.ALPN)
	}
}

func TestNotTLS(t *testing.T) {
	if _, st := ParseClientHello([]byte("GET / HTTP/1.1\r\n")); st != NotThis {
		t.Fatal("http is not tls")
	}
}

func TestHTTPHeads(t *testing.T) {
	req := []byte("GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\nUpgrade: websocket\r\n\r\n")
	h, st := ParseHTTPRequestHead(req)
	if st != Done || h.Method != "GET" || h.Host != "example.com" || !h.WebSocket || h.Path != "/a?b=1" {
		t.Fatalf("%v %+v", st, h)
	}
	if _, st := ParseHTTPRequestHead(req[:10]); st != NeedMore {
		t.Fatalf("partial: %v", st)
	}
	if _, st := ParseHTTPRequestHead([]byte("\x16\x03\x01")); st != NotThis {
		t.Fatal("tls is not http")
	}
	r, st := ParseHTTPResponseHead([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"))
	if st != Done || r.Status != 101 || r.Upgrade != "websocket" {
		t.Fatalf("%v %+v", st, r)
	}
}

// RFC 9001 Appendix A.1 test vectors.
func TestQUICInitialKeysRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k := ClientInitialKeys(dcid)
	if hex.EncodeToString(k.Key) != "1f369613dd76d5467730efcbe3b1a22d" ||
		hex.EncodeToString(k.IV) != "fa044b2f42a3fd3b46fb255c" ||
		hex.EncodeToString(k.HP) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("keys mismatch: %x %x %x", k.Key, k.IV, k.HP)
	}
}

// buildInitial creates a protected client Initial carrying hello in a CRYPTO frame.
func buildInitial(t *testing.T, dcid []byte, pn uint32, off uint64, hello []byte) []byte {
	t.Helper()
	keys := ClientInitialKeys(dcid)
	var frame []byte
	frame = append(frame, 0x06)
	frame = append(frame, byte(0x40|off>>8), byte(off)) // 2-byte varint offset
	frame = append(frame, byte(0x40|len(hello)>>8), byte(len(hello)))
	frame = append(frame, hello...)
	for len(frame) < 1100 {
		frame = append(frame, 0)
	}
	hdr := []byte{0xc3, 0, 0, 0, 1, byte(len(dcid))}
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // scid len
	hdr = append(hdr, 0) // token len
	plen := 4 + len(frame) + 16
	hdr = append(hdr, byte(0x40|plen>>8), byte(plen))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	nonce := append([]byte(nil), keys.IV...)
	for i := 0; i < 4; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	b, _ := aes.NewCipher(keys.Key)
	gcm, _ := cipher.NewGCM(b)
	ct := gcm.Seal(nil, nonce, frame, hdr)
	pkt := append(append([]byte(nil), hdr...), ct...)
	hp, _ := aes.NewCipher(keys.HP)
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

func TestQUICInitialSNI(t *testing.T) {
	_, sb := handshake(t, tls.VersionTLS13) // reuse: need a ClientHello
	_ = sb
	cb, _ := handshake(t, tls.VersionTLS13)
	// strip the 5 byte TLS record header: QUIC carries the bare handshake message
	hello := cb[5:]
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// split across two packets to exercise CRYPTO reassembly
	cut := len(hello) / 2
	p1 := buildInitial(t, dcid, 0, 0, hello[:cut])
	p2 := buildInitial(t, dcid, 1, uint64(cut), hello[cut:])
	if info, ok := DetectQUIC(p1); !ok || info.VersionName != "v1" {
		t.Fatalf("detect: %+v %v", info, ok)
	}
	var q QUICCrypto
	if !q.AddInitial(p2) { // out of order on purpose
		t.Fatal("p2 failed to open")
	}
	if _, st := q.ClientHello(); st == Done {
		t.Fatal("must not be complete with a gap")
	}
	if !q.AddInitial(p1) {
		t.Fatal("p1 failed to open")
	}
	ch, st := q.ClientHello()
	if st != Done || ch.ServerName != "api.example.com" || ch.ALPN[0] != "h2" {
		t.Fatalf("quic hello: %v %+v", st, ch)
	}
	if _, ok := DetectQUIC([]byte("not quic at all......")); ok {
		t.Fatal("false positive")
	}
}

func TestWebSocketFrames(t *testing.T) {
	// masked client text frame "hello"
	mask := []byte{1, 2, 3, 4}
	payload := []byte("hello")
	f := []byte{0x81, 0x80 | 5}
	f = append(f, mask...)
	for i, c := range payload {
		f = append(f, c^mask[i%4])
	}
	var p WSParser
	var got []WSFrame
	for _, b := range f { // byte-at-a-time to test incremental parsing
		got = append(got, p.Feed([]byte{b})...)
	}
	if len(got) != 1 || string(got[0].Payload) != "hello" || got[0].Opcode != 1 || !got[0].Masked {
		t.Fatalf("%+v", got)
	}
	// 70000 byte unmasked binary frame with a 100 byte capture limit
	big := make([]byte, 70000)
	hdr := []byte{0x82, 127}
	hdr = binary.BigEndian.AppendUint64(hdr, uint64(len(big)))
	p = WSParser{Limit: 100}
	fr := p.Feed(append(hdr, big...))
	if len(fr) != 1 || fr[0].Length != 70000 || len(fr[0].Payload) != 100 || !fr[0].Trunc {
		t.Fatalf("big frame: %+v", fr)
	}
}
