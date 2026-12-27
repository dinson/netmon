package storage

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"netmon/internal/events"
)

func mkEvent(seq uint64, host string, status int) *events.Event {
	return &events.Event{
		ID: events.NewID(), Seq: seq, SchemaVersion: 1, SessionID: "s", Timestamp: time.Now(),
		EventType: events.HTTPTransaction, CaptureSource: events.SourceHTTPS,
		Process: &events.Process{PID: 42, Name: "curl", AttributionConfidence: events.ConfExact},
		Network: &events.Network{Hostname: host, DestinationIP: "203.0.113.10", DestinationPort: 443, Direction: "outbound"},
		HTTP: &events.HTTP{Method: "GET", URL: "https://" + host + "/x", Host: host,
			Request:  events.HTTPMessage{Size: 10},
			Response: &events.HTTPMessage{StatusCode: status, Size: 99, ContentTyp: "application/json"}},
		Inspection: &events.Inspect{Decrypted: true, PayloadVisible: true},
		BytesSent:  10, BytesReceived: 99,
	}
}

func newMgr(t *testing.T, o Options) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), func() Options { return o }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAppendQueryGet(t *testing.T) {
	m := newMgr(t, Options{MaxFileBytes: 1 << 20, IndexCap: 5000})
	s, err := m.Start("t", nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i <= 100; i++ {
		st := 200
		if i%10 == 0 {
			st = 500
		}
		e := mkEvent(uint64(i), fmt.Sprintf("h%d.example.com", i%3), st)
		ids = append(ids, e.ID)
		if err := s.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	q, _ := url.ParseQuery("status=5xx")
	f, err := ParseFilter(q)
	if err != nil {
		t.Fatal(err)
	}
	r := s.Index().Query(f, Page{Limit: 3})
	if r.Total != 10 || len(r.Items) != 3 || r.NextCursor == "" {
		t.Fatalf("unexpected: total=%d items=%d next=%q", r.Total, len(r.Items), r.NextCursor)
	}
	if r.Items[0].Seq != 100 {
		t.Fatalf("want newest first, got %d", r.Items[0].Seq)
	}
	r2 := s.Index().Query(f, Page{Limit: 3, Cursor: r.NextCursor})
	if r2.Items[0].Seq != 70 {
		t.Fatalf("cursor paging wrong: %d", r2.Items[0].Seq)
	}
	got, err := s.Get(ids[41])
	if err != nil || got.Seq != 42 {
		t.Fatalf("get: %v %+v", err, got)
	}
	// sorted query uses offset cursor
	rs := s.Index().Query(nil, Page{Limit: 5, Sort: "status", SortAsc: false})
	if rs.Items[0].Status != 500 || rs.NextCursor != "o5" {
		t.Fatalf("sort: %+v %q", rs.Items[0], rs.NextCursor)
	}
	if err := m.StopActive(); err != nil {
		t.Fatal(err)
	}
}

func TestRotationCompressionAndHistoricalOpen(t *testing.T) {
	m := newMgr(t, Options{MaxFileBytes: 4096, Compress: true, IndexCap: 5000})
	s, _ := m.Start("rot", nil)
	var first string
	for i := 1; i <= 200; i++ {
		e := mkEvent(uint64(i), "rot.example.com", 200)
		if i == 1 {
			first = e.ID
		}
		if err := s.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	id := s.ID()
	if err := m.StopActive(); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(s.Dir(), "events-*.jsonl.gz"))
	if len(matches) < 2 {
		t.Fatalf("expected rotated+gzipped files, got %v", matches)
	}
	if plain, _ := filepath.Glob(filepath.Join(s.Dir(), "events-*.jsonl")); len(plain) != 0 {
		t.Fatalf("plain files should be gone: %v", plain)
	}
	h, err := m.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.WaitIndex(); err != nil {
		t.Fatal(err)
	}
	if h.Index().Len() != 200 {
		t.Fatalf("index len %d", h.Index().Len())
	}
	e, err := h.Get(first)
	if err != nil || e.Seq != 1 {
		t.Fatalf("get from gz: %v", err)
	}
	n := 0
	if err := h.Scan(context.Background(), func(*events.Event) bool { n++; return true }); err != nil || n != 200 {
		t.Fatalf("scan n=%d err=%v", n, err)
	}
}

func TestRecoverPartialTail(t *testing.T) {
	dir := t.TempDir()
	m, _ := NewManager(dir, func() Options { return Options{IndexCap: 1000} }, nil)
	s, _ := m.Start("crash", nil)
	for i := 1; i <= 5; i++ {
		_ = s.Append(mkEvent(uint64(i), "a.example.com", 200))
	}
	s.Flush()
	path := filepath.Join(s.Dir(), "events-0001.jsonl")
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"id":"partial","seq":6,"eventTyp`) // torn write
	f.Close()
	id := s.ID()
	// simulate crash: the owner pid is gone
	meta, _ := readMeta(s.Dir())
	meta.OwnerPID = 999999
	_ = s.saveMetaWith(meta)

	m2, err := NewManager(dir, func() Options { return Options{IndexCap: 1000} }, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := m2.Get(id)
	if err != nil || info.Status != StatusInterrupted {
		t.Fatalf("status=%v err=%v", info.Status, err)
	}
	h, _ := m2.Open(id)
	_ = h.WaitIndex()
	if h.Index().Len() != 5 {
		t.Fatalf("recovered %d events", h.Index().Len())
	}
	b, _ := os.ReadFile(path)
	if len(b) == 0 || b[len(b)-1] != '\n' {
		t.Fatal("tail not truncated")
	}
}

func (s *Session) saveMetaWith(m Meta) error {
	s.mu.Lock()
	s.meta = m
	s.mu.Unlock()
	return s.saveMeta()
}

func TestConcurrentAppend(t *testing.T) {
	m := newMgr(t, Options{MaxFileBytes: 64 << 10, IndexCap: 20000, QueueSize: 64})
	s, _ := m.Start("c", nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var seq uint64
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				mu.Lock() // pipeline serialises seq assignment + append
				seq++
				e := mkEvent(seq, "c.example.com", 200)
				_ = s.Append(e)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := m.StopActive(); err != nil {
		t.Fatal(err)
	}
	h, _ := m.Open(s.ID())
	_ = h.WaitIndex()
	if h.Index().Len() != 4000 {
		t.Fatalf("got %d want 4000", h.Index().Len())
	}
}

func TestIndexBoundedAndRetention(t *testing.T) {
	ix := NewIndex(1000)
	for i := 1; i <= 5000; i++ {
		ix.Add(events.Summary{ID: fmt.Sprint(i), Seq: uint64(i), Type: events.HTTPTransaction})
	}
	if ix.Len() > 1250 || !ix.Truncated() || ix.Total() != 5000 {
		t.Fatalf("len=%d trunc=%v total=%d", ix.Len(), ix.Truncated(), ix.Total())
	}
	if _, ok := ix.Lookup("1"); ok {
		t.Fatal("evicted id still resolvable")
	}
	m := newMgr(t, Options{IndexCap: 1000})
	s, _ := m.Start("old", nil)
	_ = s.Append(mkEvent(1, "x", 200))
	id := s.ID()
	_ = m.StopActive()
	meta, _ := readMeta(s.Dir())
	meta.EndedAt = time.Now().Add(-48 * time.Hour)
	b, _ := jsonIndent(meta)
	_ = atomicWrite(filepath.Join(s.Dir(), "metadata.json"), b)
	rs, _ := m.Enforce(Limits{RetentionDays: 1})
	if rs != 1 {
		t.Fatalf("retention removed %d", rs)
	}
	if _, err := m.Get(id); err == nil {
		t.Fatal("session should be gone")
	}
}

func TestPayloadPathTraversal(t *testing.T) {
	m := newMgr(t, Options{IndexCap: 1000})
	s, _ := m.Start("p", nil)
	ref, err := s.WritePayload("abc-req.bin", []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if f, err := s.OpenPayload(ref); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	for _, bad := range []string{"payloads/../metadata.json", "../x", "/etc/passwd", "payloads/a/b", "metadata.json"} {
		if _, err := s.OpenPayload(bad); err == nil {
			t.Fatalf("%q should be rejected", bad)
		}
	}
	if _, err := s.WritePayload("../evil", nil); err == nil {
		t.Fatal("bad payload name accepted")
	}
}

func BenchmarkAppend(b *testing.B) {
	m, _ := NewManager(b.TempDir(), func() Options { return Options{IndexCap: 100000, MaxFileBytes: 64 << 20} }, nil)
	s, _ := m.Start("b", nil)
	e := mkEvent(0, "bench.example.com", 200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Seq = uint64(i + 1)
		e.ID = events.NewID()
		_ = s.Append(e)
	}
	b.StopTimer()
	_ = m.StopActive()
}

func BenchmarkQuery(b *testing.B) {
	ix := NewIndex(100000)
	for i := 1; i <= 100000; i++ {
		ix.Add(events.Summary{ID: fmt.Sprint(i), Seq: uint64(i), Type: events.HTTPTransaction, Host: fmt.Sprintf("h%d.example.com", i%50), Status: 200 + (i%5)*100})
	}
	q, _ := url.ParseQuery("q=h7.example&status=4xx")
	f, _ := ParseFilter(q)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ix.Query(f, Page{Limit: 200})
	}
}
