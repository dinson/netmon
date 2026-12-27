// Package correlation links events from different capture mechanisms: proxy
// upstream sockets are matched to passively observed wire flows by 4-tuple, so
// that bytes are not counted twice and wire flows inherit the true client
// process of the proxied request.
package correlation

import (
	"net/netip"
	"sync"
	"time"

	"netmon/internal/events"
)

// Tuple is a direction-independent transport 4-tuple.
type Tuple struct {
	Proto string // tcp|udp
	A, B  netip.AddrPort
}

// NewTuple normalises endpoint order so both directions map to the same key.
func NewTuple(proto string, x, y netip.AddrPort) Tuple {
	x = netip.AddrPortFrom(canon(x.Addr()), x.Port())
	y = netip.AddrPortFrom(canon(y.Addr()), y.Port())
	if less(y, x) {
		x, y = y, x
	}
	return Tuple{proto, x, y}
}

func canon(a netip.Addr) netip.Addr {
	a = a.Unmap()
	return a.WithZone("")
}

func less(x, y netip.AddrPort) bool {
	if c := x.Addr().Compare(y.Addr()); c != 0 {
		return c < 0
	}
	return x.Port() < y.Port()
}

// Link is what the proxy knows about a socket it opened on behalf of a client.
type Link struct {
	Process   *events.Process
	Host      string
	Decrypted bool
	ConnID    string
	At        time.Time
}

type Linker struct {
	mu  sync.Mutex
	m   map[Tuple]Link
	max int
	ttl time.Duration
}

func NewLinker(max int, ttl time.Duration) *Linker {
	return &Linker{m: make(map[Tuple]Link), max: max, ttl: ttl}
}

func (l *Linker) Note(t Tuple, link Link) {
	link.At = time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) >= l.max {
		now := time.Now()
		for k, v := range l.m {
			if now.Sub(v.At) > l.ttl {
				delete(l.m, k)
			}
		}
		for k := range l.m { // still full: drop arbitrary entries
			if len(l.m) < l.max*9/10 {
				break
			}
			delete(l.m, k)
		}
	}
	l.m[t] = link
}

func (l *Linker) Get(t Tuple) (Link, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v, ok := l.m[t]
	if ok && time.Since(v.At) > l.ttl {
		delete(l.m, t)
		return Link{}, false
	}
	return v, ok
}

// FlowLookup resolves a tuple to the ID of a passively captured flow.
type FlowLookup interface {
	FlowID(Tuple) (string, bool)
}
