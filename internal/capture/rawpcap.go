package capture

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// RawRecorder writes packets to rotating PCAPNG files (one file can hold
// several interfaces with different link types, unlike classic PCAP).
type RawRecorder struct {
	dir      string
	maxBytes int64
	maxFiles int
	log      *slog.Logger
	in       chan *RawPacket
	done     chan struct{}
	Dropped  atomic.Uint64
	Written  atomic.Uint64
}

func NewRawRecorder(dir string, maxFileMB, maxFiles int, log *slog.Logger) (*RawRecorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	r := &RawRecorder{dir: dir, maxBytes: int64(maxFileMB) << 20, maxFiles: maxFiles, log: log,
		in: make(chan *RawPacket, 4096), done: make(chan struct{})}
	go r.run()
	return r, nil
}

// Write queues a packet; it copies nothing (ownership of rp.Data stays
// shared, the engine never mutates it) and never blocks.
func (r *RawRecorder) Write(rp *RawPacket) {
	select {
	case r.in <- rp:
	default:
		r.Dropped.Add(1)
	}
}

func (r *RawRecorder) Close() { close(r.in); <-r.done }

type countW struct {
	w *bufio.Writer
	n int64
}

func (c *countW) Write(p []byte) (int, error) { n, err := c.w.Write(p); c.n += int64(n); return n, err }

func (r *RawRecorder) run() {
	defer close(r.done)
	var (
		f    *os.File
		cw   *countW
		ng   *pcapgo.NgWriter
		idx  map[string]int
		file int
	)
	closeFile := func() {
		if ng != nil {
			_ = ng.Flush()
			_ = cw.w.Flush()
			_ = f.Close()
			ng, f = nil, nil
		}
	}
	defer closeFile()
	for rp := range r.in {
		if ng != nil && cw.n > r.maxBytes {
			closeFile()
		}
		if ng == nil {
			file = r.nextIndex()
			path := filepath.Join(r.dir, fmt.Sprintf("capture-%04d.pcapng", file))
			var err error
			if f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
				r.log.Error("pcap open", "err", err)
				continue
			}
			cw = &countW{w: bufio.NewWriterSize(f, 1<<20)}
			ng, err = pcapgo.NewNgWriterInterface(cw, pcapgo.NgInterface{Name: rp.Iface, LinkType: rp.LinkType, SnapLength: 65535}, pcapgo.DefaultNgWriterOptions)
			if err != nil {
				r.log.Error("pcapng", "err", err)
				f.Close()
				ng = nil
				continue
			}
			idx = map[string]int{rp.Iface: 0}
			r.prune()
		}
		i, ok := idx[rp.Iface]
		if !ok {
			var err error
			if i, err = ng.AddInterface(pcapgo.NgInterface{Name: rp.Iface, LinkType: rp.LinkType, SnapLength: 65535}); err != nil {
				continue
			}
			idx[rp.Iface] = i
		}
		ci := gopacket.CaptureInfo{Timestamp: rp.TS, CaptureLength: len(rp.Data), Length: rp.OrigLen, InterfaceIndex: i}
		if err := ng.WritePacket(ci, rp.Data); err == nil {
			r.Written.Add(1)
		}
	}
}

// nextIndex returns the number after the highest existing file.
func (r *RawRecorder) nextIndex() int {
	files, _ := filepath.Glob(filepath.Join(r.dir, "capture-*.pcapng"))
	max := 0
	for _, f := range files {
		var n int
		if _, err := fmt.Sscanf(filepath.Base(f), "capture-%d.pcapng", &n); err == nil && n > max {
			max = n
		}
	}
	return max + 1
}

func (r *RawRecorder) prune() {
	files, _ := filepath.Glob(filepath.Join(r.dir, "capture-*.pcapng"))
	sort.Strings(files)
	for len(files) > r.maxFiles {
		_ = os.Remove(files[0])
		files = files[1:]
	}
}

var _ = layers.LinkTypeEthernet
