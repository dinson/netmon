package protocol

import (
	"encoding/binary"
)

type WSFrame struct {
	Fin     bool
	RSV1    bool // permessage-deflate marker
	Opcode  byte
	Masked  bool
	Length  uint64
	Payload []byte // unmasked, possibly truncated to the capture limit
	Trunc   bool
}

func OpcodeName(op byte) string {
	switch op {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	}
	return "reserved"
}

// WSParser incrementally parses a WebSocket frame stream.
type WSParser struct {
	buf   []byte
	Limit int // max payload bytes kept per frame
	skip  uint64
	cur   *WSFrame
	mask  [4]byte
	got   uint64
}

// Feed appends data and returns completed frames.
func (p *WSParser) Feed(data []byte) []WSFrame {
	if p.Limit <= 0 {
		p.Limit = 64 << 10
	}
	var out []WSFrame
	p.buf = append(p.buf, data...)
	for {
		if p.cur != nil { // inside a payload
			remain := p.cur.Length - p.got
			n := uint64(len(p.buf))
			if n > remain {
				n = remain
			}
			chunk := p.buf[:n]
			for i, c := range chunk {
				pos := p.got + uint64(i)
				if p.cur.Masked {
					c ^= p.mask[pos%4]
				}
				if len(p.cur.Payload) < p.Limit {
					p.cur.Payload = append(p.cur.Payload, c)
				} else {
					p.cur.Trunc = true
				}
			}
			p.got += n
			p.buf = p.buf[n:]
			if p.got == p.cur.Length {
				out = append(out, *p.cur)
				p.cur = nil
				continue
			}
			p.buf = nil
			return out
		}
		if len(p.buf) < 2 {
			return out
		}
		b0, b1 := p.buf[0], p.buf[1]
		f := WSFrame{Fin: b0&0x80 != 0, RSV1: b0&0x40 != 0, Opcode: b0 & 0x0f, Masked: b1&0x80 != 0}
		ln := uint64(b1 & 0x7f)
		hdr := 2
		switch ln {
		case 126:
			if len(p.buf) < 4 {
				return out
			}
			ln = uint64(binary.BigEndian.Uint16(p.buf[2:4]))
			hdr = 4
		case 127:
			if len(p.buf) < 10 {
				return out
			}
			ln = binary.BigEndian.Uint64(p.buf[2:10])
			hdr = 10
		}
		if f.Masked {
			if len(p.buf) < hdr+4 {
				return out
			}
			copy(p.mask[:], p.buf[hdr:hdr+4])
			hdr += 4
		}
		f.Length = ln
		p.buf = p.buf[hdr:]
		p.got = 0
		if ln == 0 {
			out = append(out, f)
			continue
		}
		p.cur = &f
	}
}
