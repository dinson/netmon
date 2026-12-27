package process

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"netmon/internal/events"
	"netmon/internal/platform"
)

type fakeSrc struct {
	mu    sync.Mutex
	socks []platform.Socket
}

func (f *fakeSrc) set(s ...platform.Socket) { f.mu.Lock(); f.socks = s; f.mu.Unlock() }
func (f *fakeSrc) Scan() ([]platform.Socket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]platform.Socket(nil), f.socks...), nil
}
func (f *fakeSrc) Proc(pid int) (platform.Proc, error) {
	return platform.Proc{PID: pid, PPID: 1, UID: 501, Name: "testproc", Path: "/usr/bin/testproc"}, nil
}

var (
	lo  = netip.MustParseAddr("192.168.1.10")
	srv = netip.MustParseAddr("203.0.113.9")
)

func TestExactCorrelatedUnknown(t *testing.T) {
	f := &fakeSrc{}
	f.set(platform.Socket{PID: 100, Proto: "tcp", LocalIP: lo, LocalPort: 50000, RemoteIP: srv, RemotePort: 443})
	r := NewWithSource(f, time.Hour)
	r.Refresh()

	m := r.Lookup(Query{Proto: "tcp", LocalIP: lo, LocalPort: 50000, RemoteIP: srv, RemotePort: 443})
	if m.PID != 100 || m.Confidence != events.ConfExact {
		t.Fatalf("want exact pid 100, got %+v", m)
	}

	// socket disappears: remains resolvable from history, but only as "correlated"
	f.set()
	r.Refresh()
	m = r.Lookup(Query{Proto: "tcp", LocalIP: lo, LocalPort: 50000, RemoteIP: srv, RemotePort: 443, When: time.Now()})
	if m.PID != 100 || m.Confidence != events.ConfCorrelated {
		t.Fatalf("want correlated, got %+v", m)
	}

	// never seen: unknown, never fabricated
	m = r.Lookup(Query{Proto: "tcp", LocalIP: lo, LocalPort: 50001, RemoteIP: srv, RemotePort: 443})
	if m.Confidence != events.ConfUnknown || m.PID != 0 {
		t.Fatalf("want unknown, got %+v", m)
	}
	p := r.Describe(m)
	if p.AttributionConfidence != events.ConfUnknown || p.PID != 0 {
		t.Fatalf("describe unknown: %+v", p)
	}
}

func TestUDPLocalPortAndAmbiguity(t *testing.T) {
	f := &fakeSrc{}
	any4 := netip.IPv4Unspecified()
	f.set(platform.Socket{PID: 7, Proto: "udp", LocalIP: any4, LocalPort: 5353, RemoteIP: any4})
	r := NewWithSource(f, time.Hour)
	r.Refresh()
	m := r.Lookup(Query{Proto: "udp", LocalIP: lo, LocalPort: 5353, RemoteIP: srv, RemotePort: 5353})
	if m.PID != 7 || m.Confidence != events.ConfCorrelated {
		t.Fatalf("udp local port: %+v", m)
	}
	// two different owners of the same unconnected port => ambiguous => unknown
	f.set(platform.Socket{PID: 7, Proto: "udp", LocalIP: any4, LocalPort: 5353, RemoteIP: any4},
		platform.Socket{PID: 8, Proto: "udp", LocalIP: lo, LocalPort: 5353, RemoteIP: any4})
	r.Refresh()
	m = r.Lookup(Query{Proto: "udp", LocalIP: lo, LocalPort: 5353, RemoteIP: srv, RemotePort: 5353})
	if m.Confidence != events.ConfUnknown {
		t.Fatalf("ambiguous owners must be unknown, got %+v", m)
	}
}

func TestOnDemandRefreshFindsNewSocket(t *testing.T) {
	f := &fakeSrc{}
	r := NewWithSource(f, time.Hour)
	r.Refresh()
	time.Sleep(200 * time.Millisecond)
	f.set(platform.Socket{PID: 55, Proto: "tcp", LocalIP: lo, LocalPort: 40000, RemoteIP: srv, RemotePort: 80})
	m := r.Lookup(Query{Proto: "tcp", LocalIP: lo, LocalPort: 40000, RemoteIP: srv, RemotePort: 80})
	if m.PID != 55 || m.Confidence != events.ConfExact {
		t.Fatalf("on-demand refresh failed: %+v", m)
	}
}
