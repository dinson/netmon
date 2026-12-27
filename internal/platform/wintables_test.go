package platform

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func dw(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }
func netPort(p uint16) uint32      { return uint32(p>>8 | p&0xff<<8) } // stored network order in low 16 bits

func TestParseTCPTable4(t *testing.T) {
	b := dw(nil, 2)
	// row: state, laddr, lport, raddr, rport, pid
	for _, r := range []struct {
		st  uint32
		l   [4]byte
		lp  uint16
		r   [4]byte
		rp  uint16
		pid uint32
	}{{5, [4]byte{192, 168, 1, 5}, 51234, [4]byte{93, 184, 216, 34}, 443, 4321}, {2, [4]byte{0, 0, 0, 0}, 80, [4]byte{}, 0, 0 /* pid 0 is skipped */}} {
		b = dw(b, r.st)
		b = append(b, r.l[:]...)
		b = dw(b, netPort(r.lp))
		b = append(b, r.r[:]...)
		b = dw(b, netPort(r.rp))
		b = dw(b, r.pid)
	}
	got := parseTCPTable(nil, b, false)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	s := got[0]
	if s.PID != 4321 || s.Proto != "tcp" || s.LocalIP != netip.MustParseAddr("192.168.1.5") || s.LocalPort != 51234 ||
		s.RemoteIP != netip.MustParseAddr("93.184.216.34") || s.RemotePort != 443 || s.TCPState != 4 {
		t.Fatalf("%+v", s)
	}
}

func TestParseTCPTable6AndUDP(t *testing.T) {
	l, r := netip.MustParseAddr("2001:db8::1").As16(), netip.MustParseAddr("2001:db8::2").As16()
	b := dw(nil, 1)
	b = append(b, l[:]...)
	b = dw(b, 0) // scope
	b = dw(b, netPort(40000))
	b = append(b, r[:]...)
	b = dw(b, 0)
	b = dw(b, netPort(8443))
	b = dw(b, 5)
	b = dw(b, 77)
	got := parseTCPTable(nil, b, true)
	if len(got) != 1 || got[0].PID != 77 || got[0].LocalPort != 40000 || got[0].RemotePort != 8443 || got[0].RemoteIP != netip.MustParseAddr("2001:db8::2") || got[0].TCPState != 4 {
		t.Fatalf("%+v", got)
	}

	u := dw(nil, 1)
	u = append(u, 10, 0, 0, 9)
	u = dw(u, netPort(5353))
	u = dw(u, 900)
	gu := parseUDPTable(nil, u, false)
	if len(gu) != 1 || gu[0].Proto != "udp" || gu[0].LocalPort != 5353 || gu[0].PID != 900 || gu[0].RemoteIP.IsValid() == false || !gu[0].RemoteIP.IsUnspecified() {
		t.Fatalf("%+v", gu)
	}
	// truncated tables must not panic
	if len(parseTCPTable(nil, b[:20], true)) != 0 || len(parseUDPTable(nil, []byte{9, 0, 0, 0, 1}, false)) != 0 {
		t.Fatal("truncated table parsed")
	}
}

func TestWinTCPState(t *testing.T) {
	for in, want := range map[uint32]int{2: 1, 5: 4, 8: 5, 11: 10, 1: 0, 12: 0} {
		if got := winTCPState(in); got != want {
			t.Errorf("%d -> %d want %d", in, got, want)
		}
	}
}
