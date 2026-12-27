//go:build !darwin

package capture

import "net"

// peerUIDAllowed: only macOS has a kernel-verified peer uid here. Elsewhere the
// agent relies on the socket file permissions and, on Windows, the token.
func peerUIDAllowed(c net.Conn, owner int) bool { return true }
