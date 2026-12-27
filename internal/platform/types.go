package platform

import "net/netip"

// Socket is one kernel socket table row.
type Socket struct {
	PID        int
	Proto      string // tcp|udp
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	TCPState   int // BSD numbering (TCPS_*): 1 LISTEN ... 4 ESTABLISHED; 0 closed/unknown
}

// Proc is process information. UID is -1 where the OS has no numeric uid (Windows).
type Proc struct {
	PID, PPID, UID int
	Name, Path     string
	StartSec       int64
}

// BundleInfo describes the application a process belongs to
// (macOS .app bundle; Windows: version resource of the executable).
type BundleInfo struct {
	AppPath  string
	AppName  string
	BundleID string
}

// Signature is the code-signing identity of an executable.
type Signature struct {
	Signed     bool
	Identifier string
	TeamID     string
	Authority  string
	Platform   bool
}
