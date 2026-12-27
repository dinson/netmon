// Package pipeline is the single ingestion path: every capture mechanism
// emits into a bounded queue; one worker redacts, sequences, stores, counts
// and broadcasts each event.
package pipeline

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"netmon/internal/events"
	"netmon/internal/security"
	"netmon/internal/statistics"
	"netmon/internal/storage"
	"netmon/internal/stream"
)

// Target is the active recording destination.
type Target struct {
	Session *storage.Session
	Stats   *statistics.Aggregator
}

type Pipeline struct {
	in      chan *events.Event
	traffic chan events.TrafficDelta
	red     *security.Redactor
	hub     *stream.Hub
	log     *slog.Logger
	cap     int

	mu     sync.RWMutex
	target *Target
	seq    uint64 // guarded by worker goroutine (reset under mu)

	Dropped       atomic.Int64 // queue full
	DroppedNoSess atomic.Int64 // no active session
	Processed     atomic.Int64
	StorageErrors atomic.Int64
	OnEvent       func(*events.Event) // optional tap, called from worker after storage
}

func New(queue int, red *security.Redactor, hub *stream.Hub, log *slog.Logger) *Pipeline {
	if log == nil {
		log = slog.Default()
	}
	return &Pipeline{in: make(chan *events.Event, queue), traffic: make(chan events.TrafficDelta, queue), red: red, hub: hub, log: log, cap: queue}
}

// Emit implements events.Sink. It never blocks the caller.
func (p *Pipeline) Emit(e *events.Event) {
	select {
	case p.in <- e:
	default:
		p.Dropped.Add(1)
	}
}

// AddTraffic implements events.TrafficSink.
func (p *Pipeline) AddTraffic(d events.TrafficDelta) {
	select {
	case p.traffic <- d:
	default:
		p.Dropped.Add(1)
	}
}

func (p *Pipeline) QueueLen() int { return len(p.in) }
func (p *Pipeline) QueueCap() int { return p.cap }

// SetTarget switches the recording destination (nil stops recording).
func (p *Pipeline) SetTarget(t *Target) {
	p.mu.Lock()
	p.target = t
	p.seq = 0
	p.mu.Unlock()
}

func (p *Pipeline) Target() *Target {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.target
}

// Run processes events until ctx is cancelled, then drains the queue.
func (p *Pipeline) Run(ctx context.Context) {
	for {
		select {
		case e := <-p.in:
			p.handle(e)
		case d := <-p.traffic:
			if t := p.Target(); t != nil {
				t.Stats.AddTraffic(d)
			}
		case <-ctx.Done():
			for {
				select {
				case e := <-p.in:
					p.handle(e)
				default:
					return
				}
			}
		}
	}
}

func (p *Pipeline) handle(e *events.Event) {
	p.mu.Lock()
	t := p.target
	if t == nil {
		p.mu.Unlock()
		p.DroppedNoSess.Add(1)
		return
	}
	p.seq++
	e.Seq = p.seq
	p.mu.Unlock()

	if e.ID == "" {
		e.ID = events.NewID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	e.SchemaVersion = events.SchemaVersion
	e.SessionID = t.Session.ID()
	p.red.Event(e) // redact before persisting or broadcasting
	t.Stats.Observe(e)
	if err := t.Session.Append(e); err != nil {
		p.StorageErrors.Add(1)
		p.log.Error("append failed", "err", err)
	}
	p.Processed.Add(1)
	if p.hub != nil {
		p.hub.Publish(events.Summarize(e))
	}
	if p.OnEvent != nil {
		p.OnEvent(e)
	}
}
