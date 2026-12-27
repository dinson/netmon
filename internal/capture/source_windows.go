//go:build windows

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/windows"

	"netmon/internal/platform"
)

// Windows capture backend: pure Go, no Npcap/WinPcap and no cgo. It opens one
// IPv4 raw socket per selected interface and enables SIO_RCVALL, which makes the
// network stack hand every IP datagram seen on that interface (both directions,
// TCP/UDP/ICMP) to the socket. This needs an elevated (Administrator) process.
//
// Known limits compared to a pcap capture, all surfaced in the docs:
//   - IPv4 only. Windows does not deliver full IPv6 headers to raw sockets.
//   - No Ethernet header (frames are delivered as link type RAW); no MAC addresses.
//   - Loopback traffic is not delivered by the OS (netmon's proxy still records
//     everything that goes through it).
//   - Packets dropped by the Windows firewall or the NIC are not seen; there are
//     no kernel drop counters; large-send offload can yield segments above the MTU.
//   - No BPF filter.

const (
	sioRcvAll = 0x98000001
	rcvAllOn  = 1
)

// PermissionHint tells the user how to obtain capture access.
const PermissionHint = "Packet capture on Windows needs an elevated process. Open PowerShell with \"Run as administrator\" and run `netmon capture-agent` (keeps the dashboard unprivileged), or start netmon itself from an elevated shell. See README."

// CaptureBackend names the capture mechanism for diagnostics.
func CaptureBackend() string { return "Windows raw sockets (SIO_RCVALL, IPv4)" }

// CanCaptureDirectly reports whether this process may open raw sockets.
func CanCaptureDirectly() bool { return platform.IsElevated() }

// LocalSource captures with raw sockets.
type LocalSource struct {
	opts SourceOptions

	mu    sync.Mutex
	socks []windows.Handle
	names []string
	wg    sync.WaitGroup

	received     atomic.Uint64
	queueDropped atomic.Uint64
	closed       atomic.Bool
	OnError      func(iface string, err error)
}

func NewLocalSource(o SourceOptions) *LocalSource {
	if o.Snaplen <= 0 {
		o.Snaplen = 2048
	}
	return &LocalSource{opts: o}
}

func (s *LocalSource) Mode() string { return "local" }
func (s *LocalSource) Interfaces() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func firstIPv4(ifc *net.Interface) (net.IP, bool) {
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4, true
			}
		}
	}
	return nil, false
}

func (s *LocalSource) Start(ctx context.Context, out chan<- *RawPacket) error {
	if s.opts.BPF != "" {
		return errors.New("the BPF filter is not supported by the Windows raw-socket capture backend; clear capture.bpfFilter")
	}
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x202, &wsa); err != nil {
		return fmt.Errorf("WSAStartup: %w", err)
	}
	var firstErr error
	for _, name := range s.opts.Interfaces {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			firstErr = err
			continue
		}
		ip, ok := firstIPv4(ifc)
		if !ok {
			continue // IPv6-only or loopback: nothing the raw socket can capture
		}
		h, err := openRaw(ip)
		if err != nil {
			if errors.Is(err, windows.WSAEACCES) {
				err = ErrPermission
			} else {
				err = fmt.Errorf("%s: %w", name, err)
			}
			firstErr = err
			if s.OnError != nil {
				s.OnError(name, err)
			}
			continue
		}
		s.mu.Lock()
		s.socks = append(s.socks, h)
		s.names = append(s.names, name)
		s.mu.Unlock()
		s.wg.Add(1)
		go s.read(ctx, name, h, out)
	}
	s.mu.Lock()
	n := len(s.socks)
	s.mu.Unlock()
	if n == 0 {
		if firstErr == nil {
			firstErr = errors.New("no interface with an IPv4 address to capture on")
		}
		return firstErr
	}
	return nil
}

func openRaw(ip net.IP) (windows.Handle, error) {
	h, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		return 0, err
	}
	fail := func(err error) (windows.Handle, error) { _ = windows.Closesocket(h); return 0, err }
	_ = windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_RCVBUF, 8<<20)
	var a [4]byte
	copy(a[:], ip.To4())
	if err := windows.Bind(h, &windows.SockaddrInet4{Addr: a}); err != nil {
		return fail(err)
	}
	on := uint32(rcvAllOn)
	var ret uint32
	if err := windows.WSAIoctl(h, sioRcvAll, (*byte)(unsafe.Pointer(&on)), 4, nil, 0, &ret, nil, 0); err != nil {
		return fail(err)
	}
	return h, nil
}

func (s *LocalSource) read(ctx context.Context, name string, h windows.Handle, out chan<- *RawPacket) {
	defer s.wg.Done()
	buf := make([]byte, 65536+64)
	for ctx.Err() == nil {
		n, _, err := windows.Recvfrom(h, buf, 0)
		if err != nil {
			if ctx.Err() == nil && !s.closed.Load() && s.OnError != nil {
				s.OnError(name, err)
			}
			return
		}
		if n < 20 {
			continue
		}
		s.received.Add(1)
		data := make([]byte, n)
		copy(data, buf[:n])
		rp := &RawPacket{TS: time.Now(), Iface: name, LinkType: layers.LinkTypeRaw, OrigLen: n, Data: data}
		select {
		case out <- rp:
		default:
			s.queueDropped.Add(1)
		}
	}
}

func (s *LocalSource) Stats() SourceStats {
	return SourceStats{Received: s.received.Load(), QueueDropped: s.queueDropped.Load()}
}

func (s *LocalSource) Close() {
	s.closed.Store(true)
	s.mu.Lock()
	hs := s.socks
	s.socks = nil
	s.mu.Unlock()
	for _, h := range hs {
		_ = windows.Closesocket(h) // unblocks Recvfrom
	}
	s.wg.Wait()
}
