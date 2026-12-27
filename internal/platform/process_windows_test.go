//go:build windows

package platform

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanFindsOwnSocketsWindows(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lport := uint16(ln.Addr().(*net.TCPAddr).Port)
	cport := uint16(c.LocalAddr().(*net.TCPAddr).Port)

	socks, err := ScanSockets()
	if err != nil {
		t.Fatal(err)
	}
	var listen, client bool
	for _, s := range socks {
		if s.PID != os.Getpid() || s.Proto != "tcp" {
			continue
		}
		if s.LocalPort == lport && s.TCPState == 1 {
			listen = true
		}
		if s.LocalPort == cport && s.RemotePort == lport {
			client = true
		}
	}
	if !listen || !client {
		t.Fatalf("own sockets missing (listen=%v client=%v of %d rows)", listen, client, len(socks))
	}
}

func TestProcInfoSelfWindows(t *testing.T) {
	p, err := ProcInfo(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	if !strings.EqualFold(p.Path, exe) || p.Name == "" || p.PPID <= 0 || p.StartSec == 0 {
		t.Fatalf("%+v (exe %s)", p, exe)
	}
	if bi := BundleOf(exe); bi.AppName == "" || filepath.Ext(bi.AppPath) != ".exe" {
		t.Fatalf("%+v", bi)
	}
	if !ProcessAlive(os.Getpid()) || ProcessAlive(0x7ffffff0) {
		t.Fatal("ProcessAlive")
	}
	if v := OSVersion(); !strings.HasPrefix(v, "10.") {
		t.Fatalf("version %q", v)
	}
}
