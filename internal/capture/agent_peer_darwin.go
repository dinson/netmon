//go:build darwin

package capture

import (
	"net"
	"syscall"
	"unsafe"
)

// peerUIDAllowed verifies the connecting uid via LOCAL_PEERCRED.
func peerUIDAllowed(c net.Conn, owner int) bool {
	if owner <= 0 {
		return true
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	_ = raw.Control(func(fd uintptr) {
		// struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }
		var buf [4 + 4 + 2 + 2 + 64]byte
		l := uint32(len(buf))
		const solLocal, localPeerCred = 0, 1
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0)
		if e != 0 {
			return
		}
		uid := *(*uint32)(unsafe.Pointer(&buf[4]))
		allowed = int(uid) == owner || uid == 0
	})
	return allowed
}
