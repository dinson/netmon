// Package capture implements passive packet capture: packet sources (local
// libpcap or the privileged agent), decoding, flow aggregation and protocol
// detection.
package capture

import (
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// RawPacket is a captured frame. Data is owned by the receiver.
type RawPacket struct {
	TS       time.Time
	Iface    string
	LinkType layers.LinkType
	OrigLen  int
	Data     []byte
}

const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagPSH = 0x08
	FlagACK = 0x10
)

const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// Packet is the decoded, transport-level view of a frame.
type Packet struct {
	TS       time.Time
	Iface    string
	IPVer    int
	Src, Dst netip.Addr
	Proto    uint8
	SPort    uint16
	DPort    uint16
	Flags    uint8
	Seq, Ack uint32
	Payload  []byte
	L3Len    int
	ICMPType uint8
}

// Decoder decodes frames without allocating per packet. Not goroutine safe.
type Decoder struct {
	eth     layers.Ethernet
	dot1q   layers.Dot1Q
	ip4     layers.IPv4
	ip6     layers.IPv6
	tcp     layers.TCP
	udp     layers.UDP
	icmp4   layers.ICMPv4
	icmp6   layers.ICMPv6
	pay     gopacket.Payload
	ethP    *gopacket.DecodingLayerParser
	ip4P    *gopacket.DecodingLayerParser
	ip6P    *gopacket.DecodingLayerParser
	decoded []gopacket.LayerType
}

func NewDecoder() *Decoder {
	d := &Decoder{decoded: make([]gopacket.LayerType, 0, 8)}
	mk := func(first gopacket.LayerType) *gopacket.DecodingLayerParser {
		p := gopacket.NewDecodingLayerParser(first, &d.eth, &d.dot1q, &d.ip4, &d.ip6,
			&d.tcp, &d.udp, &d.icmp4, &d.icmp6, &d.pay)
		p.IgnoreUnsupported = true
		return p
	}
	d.ethP, d.ip4P, d.ip6P = mk(layers.LayerTypeEthernet), mk(layers.LayerTypeIPv4), mk(layers.LayerTypeIPv6)
	return d
}

// Decode returns false for non-IP frames and frames without a usable
// transport header (e.g. non-first fragments).
func (d *Decoder) Decode(rp *RawPacket, out *Packet) bool {
	data := rp.Data
	var parser *gopacket.DecodingLayerParser
	switch rp.LinkType {
	case layers.LinkTypeEthernet:
		parser = d.ethP
	case layers.LinkTypeNull, layers.LinkTypeLoop: // 4-byte address family header (utun, lo0)
		if len(data) < 5 {
			return false
		}
		data = data[4:]
		fallthrough
	case layers.LinkTypeRaw:
		if len(data) == 0 {
			return false
		}
		switch data[0] >> 4 {
		case 4:
			parser = d.ip4P
		case 6:
			parser = d.ip6P
		default:
			return false
		}
	default:
		return false
	}
	d.decoded = d.decoded[:0]
	_ = parser.DecodeLayers(data, &d.decoded)
	*out = Packet{TS: rp.TS, Iface: rp.Iface}
	haveL3, haveL4 := false, false
	for _, lt := range d.decoded {
		switch lt {
		case layers.LayerTypeIPv4:
			out.IPVer, haveL3 = 4, true
			out.Src, _ = netip.AddrFromSlice(d.ip4.SrcIP)
			out.Dst, _ = netip.AddrFromSlice(d.ip4.DstIP)
			out.Src, out.Dst = out.Src.Unmap(), out.Dst.Unmap()
			out.Proto = uint8(d.ip4.Protocol)
			out.L3Len = int(d.ip4.Length)
			if d.ip4.FragOffset != 0 {
				return false
			}
		case layers.LayerTypeIPv6:
			out.IPVer, haveL3 = 6, true
			out.Src, _ = netip.AddrFromSlice(d.ip6.SrcIP)
			out.Dst, _ = netip.AddrFromSlice(d.ip6.DstIP)
			out.Proto = uint8(d.ip6.NextHeader)
			out.L3Len = int(d.ip6.Length) + 40
		case layers.LayerTypeTCP:
			haveL4 = true
			out.Proto = ProtoTCP
			out.SPort, out.DPort = uint16(d.tcp.SrcPort), uint16(d.tcp.DstPort)
			out.Seq, out.Ack = d.tcp.Seq, d.tcp.Ack
			var f uint8
			if d.tcp.FIN {
				f |= FlagFIN
			}
			if d.tcp.SYN {
				f |= FlagSYN
			}
			if d.tcp.RST {
				f |= FlagRST
			}
			if d.tcp.PSH {
				f |= FlagPSH
			}
			if d.tcp.ACK {
				f |= FlagACK
			}
			out.Flags = f
			out.Payload = d.tcp.Payload
		case layers.LayerTypeUDP:
			haveL4 = true
			out.Proto = ProtoUDP
			out.SPort, out.DPort = uint16(d.udp.SrcPort), uint16(d.udp.DstPort)
			out.Payload = d.udp.Payload
		case layers.LayerTypeICMPv4:
			haveL4 = true
			out.Proto = ProtoICMP
			out.ICMPType = uint8(d.icmp4.TypeCode.Type())
		case layers.LayerTypeICMPv6:
			haveL4 = true
			out.Proto = ProtoICMPv6
			out.ICMPType = uint8(d.icmp6.TypeCode.Type())
		}
	}
	if !haveL3 {
		return false
	}
	if !haveL4 { // unknown transport: still account as an IP-level flow
		out.Payload = nil
	}
	if out.L3Len == 0 || out.L3Len > rp.OrigLen+64 {
		out.L3Len = rp.OrigLen
	}
	return true
}

func protoName(p uint8) string {
	switch p {
	case ProtoTCP:
		return "TCP"
	case ProtoUDP:
		return "UDP"
	case ProtoICMP:
		return "ICMP"
	case ProtoICMPv6:
		return "ICMPv6"
	}
	return "IP/" + itoa(int(p))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
