package capture

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/layers"

	"netmon/internal/platform"
)

// The capture agent is the only component that needs root. It does nothing
// but open the capture device and forward raw frames over a unix socket that is
// owned by the invoking user (macOS: mode 0600 + peer uid check; Windows: a
// random token stored in a file only the user can read). All parsing happens unprivileged.

const (
	frPacket byte = 1
	frStats  byte = 2
	frError  byte = 3
	frReady  byte = 4
)

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	var h [5]byte
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(len(payload)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > 1<<20 {
		return 0, nil, errors.New("frame too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return h[0], b, nil
}

func encodePacket(p *RawPacket) []byte {
	b := make([]byte, 0, 20+len(p.Iface)+len(p.Data))
	b = append(b, byte(len(p.Iface)))
	b = append(b, p.Iface...)
	b = binary.BigEndian.AppendUint64(b, uint64(p.TS.UnixNano()))
	b = append(b, byte(p.LinkType))
	b = binary.BigEndian.AppendUint32(b, uint32(p.OrigLen))
	return append(b, p.Data...)
}

func decodePacket(b []byte) (*RawPacket, error) {
	if len(b) < 1 {
		return nil, errors.New("short packet frame")
	}
	n := int(b[0])
	if len(b) < 1+n+13 {
		return nil, errors.New("short packet frame")
	}
	name := string(b[1 : 1+n])
	b = b[1+n:]
	ts := int64(binary.BigEndian.Uint64(b))
	lt := layers.LinkType(b[8])
	orig := int(binary.BigEndian.Uint32(b[9:13]))
	return &RawPacket{TS: time.Unix(0, ts), Iface: name, LinkType: lt, OrigLen: orig, Data: b[13:]}, nil
}

// RunAgent serves packet capture on socketPath until ctx ends. ownerUID is the
// uid that may connect (the socket is chowned to it).
func RunAgent(ctx context.Context, socketPath string, ownerUID int, log *slog.Logger) error {
	if !platform.IsElevated() {
		return errors.New(AgentElevationMessage)
	}
	_ = os.Remove(socketPath)
	token, err := prepareAgentAuth(socketPath)
	if err != nil {
		return err
	}
	old := platform.Umask(0o177)
	ln, err := net.Listen("unix", socketPath)
	platform.Umask(old)
	if err != nil {
		return err
	}
	defer os.Remove(socketPath)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(socketPath, 0o600); err != nil {
			return err
		}
	}
	if ownerUID > 0 && runtime.GOOS != "windows" {
		if err := os.Chown(socketPath, ownerUID, -1); err != nil {
			return err
		}
	}
	go func() { <-ctx.Done(); ln.Close() }()
	log.Info("capture agent listening", "socket", socketPath, "ownerUid", ownerUID)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !peerUIDAllowed(c, ownerUID) {
			log.Warn("rejected connection from unexpected uid")
			c.Close()
			continue
		}
		serveClient(ctx, c, log, token)
	}
}

func serveClient(ctx context.Context, c net.Conn, log *slog.Logger, token string) {
	defer c.Close()
	var opts SourceOptions
	if err := json.NewDecoder(io.LimitReader(bufio.NewReader(c), 1<<16)).Decode(&opts); err != nil {
		log.Warn("bad hello", "err", err)
		return
	}
	if token != "" && subtle.ConstantTimeCompare([]byte(opts.Token), []byte(token)) != 1 {
		log.Warn("rejected connection with a wrong agent token")
		return
	}
	opts.Token = ""
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wmu sync.Mutex
	send := func(t byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return writeFrame(c, t, p)
	}
	src := NewLocalSource(opts)
	src.OnError = func(iface string, err error) { _ = send(frError, []byte(iface+": "+err.Error())) }
	out := make(chan *RawPacket, 8192)
	if err := src.Start(cctx, out); err != nil {
		_ = send(frError, []byte(err.Error()))
		return
	}
	defer src.Close()
	b, _ := json.Marshal(src.Interfaces())
	_ = send(frReady, b)
	log.Info("client attached", "interfaces", src.Interfaces())
	go func() { // detect disconnect
		_, _ = io.Copy(io.Discard, c)
		cancel()
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-cctx.Done():
			return
		case p := <-out:
			if err := send(frPacket, encodePacket(p)); err != nil {
				return
			}
		case <-tick.C:
			b, _ := json.Marshal(src.Stats())
			if send(frStats, b) != nil {
				return
			}
		}
	}
}

// AgentSource reads frames from a capture agent.
type AgentSource struct {
	socket string
	opts   SourceOptions

	conn    net.Conn
	names   atomic.Value
	stats   atomic.Value // SourceStats (agent side)
	local   atomic.Uint64
	drops   atomic.Uint64
	wg      sync.WaitGroup
	OnError func(error)
}

func NewAgentSource(socket string, o SourceOptions) *AgentSource {
	return &AgentSource{socket: socket, opts: o}
}

func (a *AgentSource) Mode() string { return "agent" }
func (a *AgentSource) Interfaces() []string {
	v, _ := a.names.Load().([]string)
	return v
}

func (a *AgentSource) Start(ctx context.Context, out chan<- *RawPacket) error {
	c, err := net.DialTimeout("unix", a.socket, 2*time.Second)
	if err != nil {
		return fmt.Errorf("capture agent not reachable at %s: %w", a.socket, err)
	}
	a.conn = c
	hello := a.opts
	hello.Token = readAgentToken(a.socket)
	if err := json.NewEncoder(c).Encode(hello); err != nil {
		c.Close()
		return err
	}
	br := bufio.NewReaderSize(c, 1<<20)
	// wait for ready/error
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		t, p, err := readFrame(br)
		if err != nil {
			c.Close()
			return fmt.Errorf("agent handshake: %w", err)
		}
		if t == frError {
			c.Close()
			return errors.New("agent: " + string(p))
		}
		if t == frReady {
			var n []string
			_ = json.Unmarshal(p, &n)
			a.names.Store(n)
			break
		}
	}
	_ = c.SetReadDeadline(time.Time{})
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		for ctx.Err() == nil {
			t, p, err := readFrame(br)
			if err != nil {
				if ctx.Err() == nil && a.OnError != nil {
					a.OnError(fmt.Errorf("capture agent disconnected: %w", err))
				}
				return
			}
			switch t {
			case frPacket:
				rp, err := decodePacket(p)
				if err != nil {
					continue
				}
				a.local.Add(1)
				select {
				case out <- rp:
				default:
					a.drops.Add(1)
				}
			case frStats:
				var s SourceStats
				if json.Unmarshal(p, &s) == nil {
					a.stats.Store(s)
				}
			case frError:
				if a.OnError != nil {
					a.OnError(errors.New("agent: " + string(p)))
				}
			}
		}
	}()
	return nil
}

func (a *AgentSource) Stats() SourceStats {
	s, _ := a.stats.Load().(SourceStats)
	s.QueueDropped += a.drops.Load()
	if s.Received == 0 {
		s.Received = a.local.Load()
	}
	return s
}

func (a *AgentSource) Close() {
	if a.conn != nil {
		a.conn.Close()
	}
	a.wg.Wait()
}

// DefaultAgentSocket is the per-user socket path.
func DefaultAgentSocket(dataDir string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(dataDir, "agent.sock")
	}
	return dataDir + "/agent-" + strconv.Itoa(os.Getuid()) + ".sock"
}
