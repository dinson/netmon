package pipeline

import (
	"context"
	"sync"
	"testing"
	"time"

	"netmon/internal/events"
	"netmon/internal/security"
	"netmon/internal/statistics"
	"netmon/internal/storage"
	"netmon/internal/stream"
)

func setup(t *testing.T, queue int) (*Pipeline, *storage.Session, *stream.Hub, context.CancelFunc) {
	m, err := storage.NewManager(t.TempDir(), func() storage.Options { return storage.Options{IndexCap: 10000} }, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := m.Start("p", nil)
	hub := stream.NewHub(64, 4)
	p := New(queue, security.NewRedactor(true, nil), hub, nil)
	p.SetTarget(&Target{Session: s, Stats: statistics.New()})
	ctx, cancel := context.WithCancel(context.Background())
	go p.Run(ctx)
	return p, s, hub, cancel
}

func TestRedactsBeforePersistAndBroadcast(t *testing.T) {
	p, s, hub, cancel := setup(t, 100)
	defer cancel()
	sub := hub.Subscribe(nil)
	p.Emit(&events.Event{EventType: events.HTTPTransaction, HTTP: &events.HTTP{URL: "https://x/?access_token=LEAKME",
		Request: events.HTTPMessage{Headers: events.Headers{"Cookie": {"session=LEAKME"}}}}})
	select {
	case sum := <-sub.C:
		if sum.URL == "" || contains(sum.URL, "LEAKME") {
			t.Fatalf("broadcast leaked: %s", sum.URL)
		}
		ev, err := s.Get(sum.ID)
		if err != nil {
			t.Fatal(err)
		}
		if ev.HTTP.Request.Headers["Cookie"][0] != security.Redacted || contains(ev.HTTP.URL, "LEAKME") || ev.Seq != 1 || ev.SessionID != s.ID() {
			t.Fatalf("persisted: %+v", ev.HTTP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestEmitNeverBlocksAndCountsDrops(t *testing.T) {
	p := New(10, security.NewRedactor(true, nil), nil, nil) // worker not running: queue fills
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			p.Emit(&events.Event{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Emit blocked")
	}
	if p.Dropped.Load() != 990 {
		t.Fatalf("dropped %d", p.Dropped.Load())
	}
}

func TestConcurrentProducersAndSlowSubscriber(t *testing.T) {
	p, s, hub, cancel := setup(t, 4096)
	sub := hub.Subscribe(nil) // never drained: must drop, not stall ingestion
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 250; i++ {
				p.Emit(&events.Event{EventType: events.NetworkFlow})
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 200 && s.Meta().EventCount < 2000; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if got := s.Meta().EventCount; got != 2000 {
		t.Fatalf("stored %d of 2000 (dropped=%d)", got, p.Dropped.Load())
	}
	if sub.TakeDropped() == 0 {
		t.Fatal("slow subscriber should have dropped events")
	}
	seen := map[uint64]bool{}
	_ = s.Scan(context.Background(), func(e *events.Event) bool {
		if seen[e.Seq] {
			t.Fatalf("duplicate seq %d", e.Seq)
		}
		seen[e.Seq] = true
		return true
	})
}

func BenchmarkPipeline(b *testing.B) {
	m, _ := storage.NewManager(b.TempDir(), func() storage.Options { return storage.Options{IndexCap: 100000, MaxFileBytes: 64 << 20} }, nil)
	s, _ := m.Start("b", nil)
	p := New(1<<16, security.NewRedactor(true, nil), stream.NewHub(1024, 4), nil)
	p.SetTarget(&Target{Session: s, Stats: statistics.New()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)
	e := &events.Event{EventType: events.NetworkFlow, Network: &events.Network{Hostname: "a.example.com"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cp := *e
		for p.QueueLen() > 60000 {
			time.Sleep(time.Millisecond)
		}
		p.Emit(&cp)
	}
}
