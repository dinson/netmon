//go:build darwin && cgo

package platform

import (
	"net"
	"os"
	"testing"
)

func TestScanFindsOwnSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	socks, err := ScanSockets()
	if err != nil {
		t.Fatal(err)
	}
	lp := uint16(c.LocalAddr().(*net.TCPAddr).Port)
	rp := uint16(c.RemoteAddr().(*net.TCPAddr).Port)
	found := false
	for _, s := range socks {
		if s.PID == os.Getpid() && s.Proto == "tcp" && s.LocalPort == lp && s.RemotePort == rp {
			found = true
			if s.RemoteIP.String() != "127.0.0.1" {
				t.Fatalf("remote ip %v", s.RemoteIP)
			}
		}
	}
	if !found {
		t.Fatalf("own connection not found among %d sockets", len(socks))
	}
	p, err := ProcInfo(os.Getpid())
	if err != nil || p.PPID == 0 || p.Path == "" {
		t.Fatalf("procinfo: %+v %v", p, err)
	}
}
