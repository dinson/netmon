package storage

import (
	"sort"
	"sync"

	"netmon/internal/events"
)

// Index is a bounded, in-memory list of event summaries with file offsets.
// It is the only thing queries touch; full events are read from JSONL on
// demand. Oldest entries are evicted once the cap is exceeded.
type Index struct {
	mu        sync.RWMutex
	cap       int
	entries   []events.Summary // ascending by Seq
	byID      map[string]uint64
	truncated bool
	total     int64 // events ever added (including evicted)
	interner  *interner
}

func NewIndex(capacity int) *Index {
	if capacity < 1000 {
		capacity = 1000
	}
	return &Index{cap: capacity, byID: make(map[string]uint64, capacity/4), interner: newInterner(50000)}
}

type interner struct {
	m   map[string]string
	max int
}

func newInterner(max int) *interner { return &interner{m: make(map[string]string, 1024), max: max} }
func (in *interner) s(v string) string {
	if v == "" || len(v) > 64 {
		return v
	}
	if x, ok := in.m[v]; ok {
		return x
	}
	if len(in.m) >= in.max {
		in.m = make(map[string]string, 1024)
	}
	in.m[v] = v
	return v
}

func (ix *Index) Add(s events.Summary) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	in := ix.interner
	s.App, s.BundleID, s.Host, s.SrcIP, s.DstIP = in.s(s.App), in.s(s.BundleID), in.s(s.Host), in.s(s.SrcIP), in.s(s.DstIP)
	s.Method, s.Proto, s.Transport, s.Iface, s.Dir = in.s(s.Method), in.s(s.Proto), in.s(s.Transport), in.s(s.Iface), in.s(s.Dir)
	s.ContentType, s.Confidence, s.Reason, s.Inspection = in.s(s.ContentType), in.s(s.Confidence), in.s(s.Reason), in.s(s.Inspection)
	ix.entries = append(ix.entries, s)
	ix.byID[s.ID] = s.Seq
	ix.total++
	if len(ix.entries) > ix.cap+ix.cap/4 {
		drop := len(ix.entries) - ix.cap
		for _, e := range ix.entries[:drop] {
			delete(ix.byID, e.ID)
		}
		ne := make([]events.Summary, ix.cap, ix.cap+ix.cap/4+16)
		copy(ne, ix.entries[drop:])
		ix.entries = ne
		ix.truncated = true
	}
}

func (ix *Index) Len() int { ix.mu.RLock(); defer ix.mu.RUnlock(); return len(ix.entries) }
func (ix *Index) Total() int64 {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.total
}
func (ix *Index) Truncated() bool { ix.mu.RLock(); defer ix.mu.RUnlock(); return ix.truncated }

func (ix *Index) Lookup(id string) (events.Summary, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	seq, ok := ix.byID[id]
	if !ok {
		return events.Summary{}, false
	}
	i := sort.Search(len(ix.entries), func(i int) bool { return ix.entries[i].Seq >= seq })
	if i < len(ix.entries) && ix.entries[i].Seq == seq {
		return ix.entries[i], true
	}
	return events.Summary{}, false
}

// DropFilesUpTo removes entries stored in files numbered <= n and returns the
// last event ID that was dropped.
func (ix *Index) DropFilesUpTo(n int) (lastID string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	kept := ix.entries[:0:0]
	for _, e := range ix.entries {
		if e.File <= n {
			delete(ix.ByIDRef(), e.ID)
			lastID = e.ID
			continue
		}
		kept = append(kept, e)
	}
	ix.entries = kept
	return lastID
}

func (ix *Index) ByIDRef() map[string]uint64 { return ix.byID }

// After returns up to max summaries with Seq > seq matching f (for SSE replay).
func (ix *Index) After(seq uint64, f *Filter, max int) (out []events.Summary, complete bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	i := sort.Search(len(ix.entries), func(i int) bool { return ix.entries[i].Seq > seq })
	complete = len(ix.entries) == 0 || ix.entries[0].Seq <= seq+1
	for ; i < len(ix.entries) && len(out) < max; i++ {
		if f == nil || f.Matches(&ix.entries[i]) {
			out = append(out, ix.entries[i])
		}
	}
	return
}

type Page struct {
	Limit   int
	Cursor  string
	Asc     bool
	Sort    string
	SortAsc bool
}

type Result struct {
	Items      []events.Summary
	NextCursor string
	Total      int
	Truncated  bool
}

// Query filters, sorts and pages the index.
func (ix *Index) Query(f *Filter, p Page) Result {
	if p.Limit <= 0 || p.Limit > 1000 {
		p.Limit = 200
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	res := Result{Truncated: ix.truncated}
	n := len(ix.entries)

	// default ordering == seq order: cursor is the last seq returned.
	if p.Sort == "" || p.Sort == "ts" || p.Sort == "seq" {
		asc := p.Asc
		if p.Sort != "" {
			asc = p.SortAsc
		}
		cur, hasCur := parseSeqCursor(p.Cursor)
		matched := 0
		if asc {
			start := 0
			if hasCur {
				start = sort.Search(n, func(i int) bool { return ix.entries[i].Seq > cur })
			}
			for i := 0; i < n; i++ {
				e := &ix.entries[i]
				if !f.Matches(e) {
					continue
				}
				matched++
				if i >= start && len(res.Items) < p.Limit {
					res.Items = append(res.Items, *e)
				} else if i >= start && res.NextCursor == "" {
					res.NextCursor = seqCursor(res.Items[len(res.Items)-1].Seq)
				}
			}
		} else {
			end := n
			if hasCur {
				end = sort.Search(n, func(i int) bool { return ix.entries[i].Seq >= cur })
			}
			for i := n - 1; i >= 0; i-- {
				e := &ix.entries[i]
				if !f.Matches(e) {
					continue
				}
				matched++
				if i < end && len(res.Items) < p.Limit {
					res.Items = append(res.Items, *e)
				} else if i < end && res.NextCursor == "" {
					res.NextCursor = seqCursor(res.Items[len(res.Items)-1].Seq)
				}
			}
		}
		res.Total = matched
		return res
	}

	// arbitrary sort: positions sorted by key, offset cursor.
	pos := make([]int32, 0, 1024)
	for i := 0; i < n; i++ {
		if f.Matches(&ix.entries[i]) {
			pos = append(pos, int32(i))
		}
	}
	res.Total = len(pos)
	less := sortLess(p.Sort)
	sort.SliceStable(pos, func(a, b int) bool {
		x, y := &ix.entries[pos[a]], &ix.entries[pos[b]]
		if p.SortAsc {
			return less(x, y)
		}
		return less(y, x)
	})
	off := parseOffCursor(p.Cursor)
	for i := off; i < len(pos) && len(res.Items) < p.Limit; i++ {
		res.Items = append(res.Items, ix.entries[pos[i]])
	}
	if off+len(res.Items) < len(pos) {
		res.NextCursor = offCursor(off + len(res.Items))
	}
	return res
}

func sortLess(field string) func(a, b *events.Summary) bool {
	switch field {
	case "bytesSent":
		return func(a, b *events.Summary) bool { return a.BytesSent < b.BytesSent }
	case "bytesRecv":
		return func(a, b *events.Summary) bool { return a.BytesRecv < b.BytesRecv }
	case "durMs":
		return func(a, b *events.Summary) bool { return a.DurMs < b.DurMs }
	case "status":
		return func(a, b *events.Summary) bool { return a.Status < b.Status }
	case "app":
		return func(a, b *events.Summary) bool { return a.App < b.App }
	case "host":
		return func(a, b *events.Summary) bool { return a.Host < b.Host }
	case "dstPort":
		return func(a, b *events.Summary) bool { return a.DstPort < b.DstPort }
	case "reqSize":
		return func(a, b *events.Summary) bool { return a.ReqSize < b.ReqSize }
	case "respSize":
		return func(a, b *events.Summary) bool { return a.RespSize < b.RespSize }
	case "pid":
		return func(a, b *events.Summary) bool { return a.PID < b.PID }
	case "method":
		return func(a, b *events.Summary) bool { return a.Method < b.Method }
	case "proto":
		return func(a, b *events.Summary) bool { return a.Proto < b.Proto }
	case "dstIP":
		return func(a, b *events.Summary) bool { return a.DstIP < b.DstIP }
	}
	return func(a, b *events.Summary) bool { return a.Seq < b.Seq }
}

// ValidSort reports whether field is a supported sort key.
func ValidSort(field string) bool {
	switch field {
	case "", "ts", "seq", "bytesSent", "bytesRecv", "durMs", "status", "app", "host", "dstPort", "reqSize", "respSize", "pid", "method", "proto", "dstIP":
		return true
	}
	return false
}
