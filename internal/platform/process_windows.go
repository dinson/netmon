//go:build windows

package platform

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	afInet                = 2
	afInet6               = 23
	tcpTableOwnerPIDAll   = 5
	udpTableOwnerPID      = 1
	errInsufficientBuffer = 122
)

// ScanSockets returns every TCP and UDP socket with its owning pid, using
// GetExtendedTcpTable/GetExtendedUdpTable. No elevation is needed; the table
// covers all users' sockets (process details of protected processes may be missing).
func ScanSockets() ([]Socket, error) {
	var out []Socket
	for _, fam := range []uint32{afInet, afInet6} {
		tcp, err := table(procGetTCPTable, fam, tcpTableOwnerPIDAll)
		if err != nil {
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", err)
		}
		out = parseTCPTable(out, tcp, fam == afInet6)
		udp, err := table(procGetUDPTable, fam, udpTableOwnerPID)
		if err != nil {
			return nil, fmt.Errorf("GetExtendedUdpTable: %w", err)
		}
		out = parseUDPTable(out, udp, fam == afInet6)
	}
	return out, nil
}

func table(proc *windows.LazyProc, family, class uint32) ([]byte, error) {
	size := uint32(64 << 10)
	for i := 0; i < 8; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		switch syscall.Errno(r) {
		case 0:
			return buf[:size], nil
		case errInsufficientBuffer:
			size += size / 4 // the table may grow between calls
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("socket table kept growing")
}

// ProcInfo describes a process: image path, name, parent and start time.
func ProcInfo(pid int) (Proc, error) {
	p := Proc{PID: pid, UID: -1}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err == nil {
		defer windows.CloseHandle(h)
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			p.Path = windows.UTF16ToString(buf[:n])
			p.Name = strings.TrimSuffix(filepath.Base(p.Path), filepath.Ext(p.Path))
		}
		var c, e, k, u windows.Filetime
		if windows.GetProcessTimes(h, &c, &e, &k, &u) == nil {
			p.StartSec = c.Nanoseconds() / 1e9
		}
	}
	// parent pid (and a name for protected processes) from a toolhelp snapshot
	if snap, serr := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); serr == nil {
		defer windows.CloseHandle(snap)
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for e := windows.Process32First(snap, &pe); e == nil; e = windows.Process32Next(snap, &pe) {
			if int(pe.ProcessID) == pid {
				p.PPID = int(pe.ParentProcessID)
				if p.Name == "" {
					p.Name = strings.TrimSuffix(windows.UTF16ToString(pe.ExeFile[:]), ".exe")
				}
				break
			}
		}
	}
	if p.Name == "" {
		if err != nil {
			return p, err
		}
		return p, errors.New("process not found")
	}
	return p, nil
}
