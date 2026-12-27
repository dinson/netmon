// Package stream fans live event summaries out to SSE subscribers with
// bounded per-subscriber buffers (slow consumers drop, never block ingest).
package stream

import (
	"sync"
	"sync/atomic"

	"netmon/internal/events"
	"netmon/internal/storage"
)

type Sub struct {
	C       chan events.Summary
	filter  *storage.Filter
	dropped atomic.Int64
}

// TakeDropped returns and resets the number of summaries dropped for this subscriber.
func (s *Sub) TakeDropped() int64 { return s.dropped.Swap(0) }

type Hub struct {
	mu      sync.RWMutex
	subs    map[*Sub]struct{}
	bufSize int
	Dropped atomic.Int64
	max     int
}

func NewHub(bufSize, maxSubs int) *Hub {
	if bufSize <= 0 {
		bufSize = 1024
	}
	return &Hub{subs: map[*Sub]struct{}{}, bufSize: bufSize, max: maxSubs}
}

// Subscribe returns nil if the subscriber limit is reached.
func (h *Hub) Subscribe(f *storage.Filter) *Sub {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.max > 0 && len(h.subs) >= h.max {
		return nil
	}
	s := &Sub{C: make(chan events.Summary, h.bufSize), filter: f}
	h.subs[s] = struct{}{}
	return s
}

func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

// Publish never blocks.
func (h *Hub) Publish(sum events.Summary) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for s := range h.subs {
		if !s.filter.Matches(&sum) {
			continue
		}
		select {
		case s.C <- sum:
		default:
			s.dropped.Add(1)
			h.Dropped.Add(1)
		}
	}
}
