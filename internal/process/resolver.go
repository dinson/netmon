// Package process attributes network connections to the local processes that
// own them, with an explicit confidence level. It never guesses.
package process

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netmon/internal/events"
	"netmon/internal/platform"
)

// Source abstracts the kernel socket table for testing.
type Source interface {
	Scan() ([]platform.Socket, error)
	Proc(pid int) (platform.Proc, error)
}

type libprocSource struct{}

func (libprocSource) Scan() ([]platform.Socket, error)    { return platform.ScanSockets() }
func (libprocSource) Proc(pid int) (platform.Proc, error) { return platform.ProcInfo(pid) }

type Query struct {
	Proto      string // tcp|udp
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	When       time.Time
}

type key struct {
	proto        string
	lip, rip     netip.Addr
	lport, rport uint16
}

type entry struct {
	pid   int
	first time.Time
	last  time.Time // last time seen in the kernel table
	state int
}

type procEntry struct {
	info    *events.Process
	started int64
	at      time.Time
}

type Resolver struct {
	src      Source
	interval time.Duration
	history  time.Duration

	mu       sync.RWMutex
	table    map[key]*entry
	byLocal  map[portKey][]keyed // local port index for wildcard matches
	lastScan time.Time
	scanMu   sync.Mutex // serialises scans

	procMu   sync.Mutex
	procs    map[int]*procEntry
	bundles  sync.Map // exe path -> platform.BundleInfo
	sigs     sync.Map // path -> *events.CodeSigning (nil while pending)
	sigQueue chan string
	selfPID  int

	Scans    atomic.Int64
	ScanErrs atomic.Int64
	Hits     atomic.Int64
	Misses   atomic.Int64
}

type keyed struct {
	k key
	e *entry
}

type portKey struct {
	proto string
	port  uint16
}

func NewResolver(interval time.Duration) *Resolver { return newResolver(libprocSource{}, interval) }

func newResolver(src Source, interval time.Duration) *Resolver {
	if interval <= 0 {
		interval = 750 * time.Millisecond
	}
	return &Resolver{src: src, interval: interval, history: 2 * time.Minute,
		table: map[key]*entry{}, byLocal: map[portKey][]keyed{}, procs: map[int]*procEntry{},
		sigQueue: make(chan string, 256), selfPID: os.Getpid()}
}

// NewWithSource is for tests.
func NewWithSource(src Source, interval time.Duration) *Resolver { return newResolver(src, interval) }

// Run refreshes the socket table until ctx is cancelled.
func (r *Resolver) Run(ctx context.Context) {
	go r.signLoop(ctx)
	t := time.NewTicker(r.interval)
	defer t.Stop()
	r.Refresh()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Refresh()
		}
	}
}

// Refresh rescans the kernel socket table now.
func (r *Resolver) Refresh() {
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	socks, err := r.src.Scan()
	r.Scans.Add(1)
	if err != nil {
		r.ScanErrs.Add(1)
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastScan = now
	for _, s := range socks {
		k := key{s.Proto, s.LocalIP, s.RemoteIP, s.LocalPort, s.RemotePort}
		if e, ok := r.table[k]; ok && e.pid == s.PID {
			e.last, e.state = now, s.TCPState
			continue
		}
		e := &entry{pid: s.PID, first: now, last: now, state: s.TCPState}
		r.table[k] = e
	}
	// expire history and rebuild port index
	r.byLocal = make(map[portKey][]keyed, len(r.table))
	for k, e := range r.table {
		if now.Sub(e.last) > r.history {
			delete(r.table, k)
			continue
		}
		pk := portKey{k.proto, k.lport}
		r.byLocal[pk] = append(r.byLocal[pk], keyed{k, e})
	}
}

// ForceRefresh rescans unless a scan happened within min.
func (r *Resolver) ForceRefresh(min time.Duration) {
	r.mu.RLock()
	recent := time.Since(r.lastScan) < min
	r.mu.RUnlock()
	if !recent {
		r.Refresh()
	}
}

func canon(a netip.Addr) netip.Addr {
	if a.Is4In6() {
		return a.Unmap()
	}
	return a
}

type Match struct {
	PID        int
	Confidence events.Confidence
	Method     string
}

// Lookup finds the owner of a socket. exact = the full 4-tuple was live in the
// kernel table at lookup time; correlated = matched via history (socket already
// gone) or by local port only (unconnected UDP / wildcard); unknown otherwise.
func (r *Resolver) Lookup(q Query) Match { return r.LookupWithin(q, 150*time.Millisecond) }

// LookupWithin is Lookup with a custom minimum interval between forced scans.
// The proxy uses a small interval because it knows the client socket exists now.
func (r *Resolver) LookupWithin(q Query, minScan time.Duration) Match {
	m := r.lookup(q)
	if m.Confidence == events.ConfUnknown {
		r.ForceRefresh(minScan)
		m = r.lookup(q)
	}
	if m.Confidence == events.ConfUnknown {
		r.Misses.Add(1)
	} else {
		r.Hits.Add(1)
	}
	return m
}

func (r *Resolver) lookup(q Query) Match {
	lip, rip := canon(q.LocalIP), canon(q.RemoteIP)
	r.mu.RLock()
	defer r.mu.RUnlock()
	last := r.lastScan
	if e, ok := r.table[key{q.Proto, lip, rip, q.LocalPort, q.RemotePort}]; ok {
		if !e.last.Before(last) { // present in the latest scan
			return Match{e.pid, events.ConfExact, "libproc_socket_table"}
		}
		if q.When.IsZero() || !q.When.Before(e.first.Add(-r.interval)) {
			return Match{e.pid, events.ConfCorrelated, "libproc_history"}
		}
	}
	// unconnected UDP or listener-style socket: match by local port (and address if bound)
	var cand *entry
	cnt := 0
	for _, ke := range r.byLocal[portKey{q.Proto, q.LocalPort}] {
		k, e := ke.k, ke.e
		if k.rport != 0 && k.rip.IsValid() && !k.rip.IsUnspecified() {
			continue // connected socket for another peer
		}
		if !k.lip.IsUnspecified() && k.lip != lip {
			continue
		}
		if cand == nil || e.pid != cand.pid {
			cnt++
		}
		cand = e
	}
	if cand != nil && cnt == 1 {
		return Match{cand.pid, events.ConfCorrelated, "libproc_local_port"}
	}
	return Match{Confidence: events.ConfUnknown}
}

// Describe converts a match into event process info (enriched, cached).
func (r *Resolver) Describe(m Match) *events.Process {
	if m.Confidence == events.ConfUnknown || m.PID <= 0 {
		return &events.Process{AttributionConfidence: events.ConfUnknown}
	}
	r.procMu.Lock()
	pe := r.procs[m.PID]
	if pe != nil && time.Since(pe.at) > 60*time.Second {
		pe = nil // refresh occasionally (pid reuse)
	}
	if pe == nil {
		pi, err := r.src.Proc(m.PID)
		if err != nil {
			r.procMu.Unlock()
			return &events.Process{PID: m.PID, AttributionConfidence: m.Confidence, AttributionMethod: m.Method, Name: "(exited)"}
		}
		p := &events.Process{PID: pi.PID, PPID: pi.PPID, UID: pi.UID, Name: pi.Name, Path: pi.Path}
		if b, ok := r.bundles.Load(pi.Path); ok {
			applyBundle(p, b.(platform.BundleInfo))
		} else if strings.Contains(pi.Path, ".app/") || runtime.GOOS == "windows" {
			bi := platform.BundleOf(pi.Path)
			r.bundles.Store(pi.Path, bi)
			applyBundle(p, bi)
		}
		pe = &procEntry{info: p, started: pi.StartSec, at: time.Now()}
		r.procs[m.PID] = pe
		if len(r.procs) > 4096 {
			for k := range r.procs {
				delete(r.procs, k)
				break
			}
		}
		if pi.Path != "" {
			r.queueSign(pi.Path)
		}
	}
	cp := *pe.info
	r.procMu.Unlock()
	if s, ok := r.sigs.Load(cp.Path); ok && s != nil {
		cp.CodeSigning = s.(*events.CodeSigning)
	}
	cp.AttributionConfidence, cp.AttributionMethod = m.Confidence, m.Method
	return &cp
}

func applyBundle(p *events.Process, b platform.BundleInfo) {
	p.AppName, p.AppPath, p.BundleID = b.AppName, b.AppPath, b.BundleID
}

func (r *Resolver) queueSign(path string) {
	if _, loaded := r.sigs.LoadOrStore(path, (*events.CodeSigning)(nil)); loaded {
		return
	}
	select {
	case r.sigQueue <- path:
	default:
		r.sigs.Delete(path)
	}
}

// signLoop resolves code signatures in the background so that attribution is
// never delayed by `codesign`. Events emitted before completion simply omit it.
func (r *Resolver) signLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-r.sigQueue:
			s := platform.CodeSign(p)
			r.sigs.Store(p, &events.CodeSigning{Signed: s.Signed, Identifier: s.Identifier, TeamID: s.TeamID, Authority: s.Authority, Platform: s.Platform})
		}
	}
}

// Self returns this process as an exact match (used for netmon's own sockets).
func (r *Resolver) SelfPID() int { return r.selfPID }

// TableSize is exposed for diagnostics.
func (r *Resolver) TableSize() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.table)
}

// LookupCached never triggers a scan (safe on hot paths).
func (r *Resolver) LookupCached(q Query) Match { return r.lookup(q) }
