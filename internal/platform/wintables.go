package platform

// Parsers for the Windows IP Helper socket tables. They are plain byte-slice
// functions without build tags so they are unit-tested on every OS.

import (
	"encoding/binary"
	"net/netip"
)

// winPort converts the network-order port stored in the low 16 bits of a DWORD.
func winPort(v uint32) uint16 { return uint16(v>>8&0xff | v&0xff<<8) }

// winTCPState maps MIB_TCP_STATE to BSD TCPS_* numbering used by Socket.TCPState.
func winTCPState(s uint32) int {
	switch s {
	case 2:
		return 1 // LISTEN
	case 3:
		return 2 // SYN_SENT
	case 4:
		return 3 // SYN_RECEIVED
	case 5:
		return 4 // ESTABLISHED
	case 8:
		return 5 // CLOSE_WAIT
	case 6:
		return 6 // FIN_WAIT_1
	case 10:
		return 9 // LAST_ACK
	case 9:
		return 8 // CLOSING
	case 7:
		return 7 // FIN_WAIT_2
	case 11:
		return 10 // TIME_WAIT
	}
	return 0
}

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b[:4])) }
func addr6(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])) }

func parseTCPTable(dst []Socket, b []byte, v6 bool) []Socket {
	if len(b) < 4 {
		return dst
	}
	n := int(binary.LittleEndian.Uint32(b))
	rowLen := 24 // MIB_TCPROW_OWNER_PID
	if v6 {
		rowLen = 56 // MIB_TCP6ROW_OWNER_PID
	}
	b = b[4:]
	for i := 0; i < n && (i+1)*rowLen <= len(b); i++ {
		r := b[i*rowLen:]
		le := binary.LittleEndian
		var s Socket
		s.Proto = "tcp"
		if v6 {
			s.LocalIP, s.LocalPort = addr6(r[0:16]), winPort(le.Uint32(r[20:24]))
			s.RemoteIP, s.RemotePort = addr6(r[24:40]), winPort(le.Uint32(r[44:48]))
			s.TCPState, s.PID = winTCPState(le.Uint32(r[48:52])), int(le.Uint32(r[52:56]))
		} else {
			s.TCPState = winTCPState(le.Uint32(r[0:4]))
			s.LocalIP, s.LocalPort = addr4(r[4:8]), winPort(le.Uint32(r[8:12]))
			s.RemoteIP, s.RemotePort = addr4(r[12:16]), winPort(le.Uint32(r[16:20]))
			s.PID = int(le.Uint32(r[20:24]))
		}
		if s.PID > 0 {
			dst = append(dst, s)
		}
	}
	return dst
}

func parseUDPTable(dst []Socket, b []byte, v6 bool) []Socket {
	if len(b) < 4 {
		return dst
	}
	n := int(binary.LittleEndian.Uint32(b))
	rowLen := 12 // MIB_UDPROW_OWNER_PID
	if v6 {
		rowLen = 28 // MIB_UDP6ROW_OWNER_PID
	}
	b = b[4:]
	for i := 0; i < n && (i+1)*rowLen <= len(b); i++ {
		r := b[i*rowLen:]
		le := binary.LittleEndian
		s := Socket{Proto: "udp"}
		if v6 {
			s.LocalIP, s.LocalPort, s.PID = addr6(r[0:16]), winPort(le.Uint32(r[20:24])), int(le.Uint32(r[24:28]))
			s.RemoteIP = netip.IPv6Unspecified()
		} else {
			s.LocalIP, s.LocalPort, s.PID = addr4(r[0:4]), winPort(le.Uint32(r[4:8])), int(le.Uint32(r[8:12]))
			s.RemoteIP = netip.IPv4Unspecified()
		}
		if s.PID > 0 {
			dst = append(dst, s)
		}
	}
	return dst
}
