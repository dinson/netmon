//go:build cgo && !windows

package capture

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/pcap"
)

// PermissionHint tells the user how to obtain capture access.
const PermissionHint = "Packet capture needs access to /dev/bpf*. Run `sudo netmon capture-agent` in another terminal (keeps the dashboard unprivileged), or install ChmodBPF. See README."

// CaptureBackend names the capture library for diagnostics.
func CaptureBackend() string { return pcap.Version() }

// CanCaptureDirectly reports whether this process can open /dev/bpf devices.
func CanCaptureDirectly() bool {
	for i := 0; i < 8; i++ {
		f, err := os.OpenFile(fmt.Sprintf("/dev/bpf%d", i), os.O_RDONLY, 0)
		if err == nil {
			f.Close()
			return true
		}
		if !os.IsPermission(err) && !strings.Contains(err.Error(), "busy") {
			continue
		}
	}
	return false
}

// LocalSource captures with libpcap directly (requires BPF access).
type LocalSource struct {
	opts    SourceOptions
	mu      sync.Mutex
	handles []*pcap.Handle
	names   []string
	wg      sync.WaitGroup
	pool    sync.Pool

	received     atomic.Uint64
	queueDropped atomic.Uint64
	OnError      func(iface string, err error)
}

func NewLocalSource(o SourceOptions) *LocalSource {
	if o.Snaplen <= 0 {
		o.Snaplen = 2048
	}
	s := &LocalSource{opts: o}
	s.pool.New = func() any { b := make([]byte, 0, o.Snaplen); return &b }
	return s
}

func (s *LocalSource) Mode() string         { return "local" }
func (s *LocalSource) Interfaces() []string { return s.names }

func (s *LocalSource) Start(ctx context.Context, out chan<- *RawPacket) error {
	var firstErr error
	for _, name := range s.opts.Interfaces {
		ih, err := pcap.NewInactiveHandle(name)
		if err != nil {
			firstErr = err
			continue
		}
		_ = ih.SetSnapLen(s.opts.Snaplen)
		_ = ih.SetPromisc(s.opts.Promisc)
		_ = ih.SetTimeout(200 * time.Millisecond)
		_ = ih.SetImmediateMode(true)
		_ = ih.SetBufferSize(4 << 20)
		h, err := ih.Activate()
		ih.CleanUp()
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "permission") || strings.Contains(err.Error(), "/dev/bpf") {
				firstErr = ErrPermission
			} else {
				firstErr = fmt.Errorf("%s: %w", name, err)
			}
			if s.OnError != nil {
				s.OnError(name, firstErr)
			}
			continue
		}
		if s.opts.BPF != "" {
			if err := h.SetBPFFilter(s.opts.BPF); err != nil {
				h.Close()
				return fmt.Errorf("bpf filter: %w", err)
			}
		}
		s.mu.Lock()
		s.handles = append(s.handles, h)
		s.names = append(s.names, name)
		s.mu.Unlock()
		s.wg.Add(1)
		go s.read(ctx, name, h, out)
	}
	if len(s.handles) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no interfaces to capture on")
		}
		return firstErr
	}
	return nil
}

func (s *LocalSource) read(ctx context.Context, name string, h *pcap.Handle, out chan<- *RawPacket) {
	defer s.wg.Done()
	lt := h.LinkType()
	for ctx.Err() == nil {
		data, ci, err := h.ZeroCopyReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			if ctx.Err() == nil && s.OnError != nil {
				s.OnError(name, err)
			}
			return
		}
		s.received.Add(1)
		buf := make([]byte, len(data))
		copy(buf, data)
		rp := &RawPacket{TS: ci.Timestamp, Iface: name, LinkType: lt, OrigLen: ci.Length, Data: buf}
		select {
		case out <- rp:
		default:
			s.queueDropped.Add(1)
		}
	}
}

func (s *LocalSource) Stats() SourceStats {
	st := SourceStats{Received: s.received.Load(), QueueDropped: s.queueDropped.Load()}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.handles {
		if ps, err := h.Stats(); err == nil {
			st.KernelDropped += uint64(ps.PacketsDropped + ps.PacketsIfDropped)
		}
	}
	return st
}

func (s *LocalSource) Close() {
	s.mu.Lock()
	hs := s.handles
	s.handles = nil
	s.mu.Unlock()
	for _, h := range hs {
		h.Close()
	}
	s.wg.Wait()
}
