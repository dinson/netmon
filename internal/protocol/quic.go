package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// QUIC v1 Initial packets are protected with keys derived from the
// destination connection ID (RFC 9001 §5.2), so the ClientHello (and with it
// the SNI and ALPN) can be read passively. Nothing beyond the Initial flight
// can be decrypted.

var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

type QUICInfo struct {
	Version     uint32
	VersionName string
	DCID        []byte
}

func quicVersionName(v uint32) string {
	switch {
	case v == 1:
		return "v1"
	case v == 0x6b3343cf:
		return "v2"
	case v == 0:
		return "version-negotiation"
	case v>>8 == 0xff0000:
		return "draft-" + itoa(int(v&0xff))
	}
	return "0x" + hex8(v)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
func hex8(v uint32) string {
	const d = "0123456789abcdef"
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = d[v&15]
		v >>= 4
	}
	return string(b[:])
}

// DetectQUIC checks the invariant long-header fields. It does not claim
// certainty for arbitrary UDP: version must be a known QUIC version.
func DetectQUIC(p []byte) (*QUICInfo, bool) {
	if len(p) < 7 || p[0]&0x80 == 0 {
		return nil, false
	}
	v := binary.BigEndian.Uint32(p[1:5])
	known := v == 1 || v == 0x6b3343cf || v>>8 == 0xff0000
	if !known && !(v == 0 && p[0]&0x40 != 0) {
		return nil, false
	}
	if v != 0 && p[0]&0x40 == 0 {
		return nil, false
	}
	dl := int(p[5])
	if dl > 20 || len(p) < 6+dl+1 {
		return nil, false
	}
	return &QUICInfo{Version: v, VersionName: quicVersionName(v), DCID: append([]byte(nil), p[6:6+dl]...)}, true
}

func expandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		return nil
	}
	return out
}

// InitialKeys are the client Initial protection keys.
type InitialKeys struct{ Key, IV, HP []byte }

func ClientInitialKeys(dcid []byte) InitialKeys {
	initial, _ := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	cs := expandLabel(initial, "client in", 32)
	return InitialKeys{Key: expandLabel(cs, "quic key", 16), IV: expandLabel(cs, "quic iv", 12), HP: expandLabel(cs, "quic hp", 16)}
}

func varint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

type cryptoFrag struct {
	off  uint64
	data []byte
}

// QUICCrypto accumulates CRYPTO frame data of client Initial packets of one flow.
type QUICCrypto struct {
	frags []cryptoFrag
	size  int
}

// AddInitial decrypts one client Initial packet and stores its CRYPTO frames.
// Returns false when the packet is not a v1 client Initial or fails to open.
func (q *QUICCrypto) AddInitial(pkt []byte) bool {
	info, ok := DetectQUIC(pkt)
	if !ok || info.Version != 1 || (pkt[0]&0x30) != 0 { // Initial packet type == 0
		return false
	}
	pos := 6 + len(info.DCID)
	if pos >= len(pkt) {
		return false
	}
	scid := int(pkt[pos])
	pos += 1 + scid
	tok, n := varint(pkt[min(pos, len(pkt)):])
	if n == 0 {
		return false
	}
	pos += n + int(tok)
	plen, n := varint(pkt[min(pos, len(pkt)):])
	if n == 0 {
		return false
	}
	pos += n
	pnOff := pos
	end := pnOff + int(plen)
	if end > len(pkt) || plen < 20 || pnOff+4+16 > len(pkt) {
		return false
	}
	keys := ClientInitialKeys(info.DCID)
	blk, err := aes.NewCipher(keys.HP)
	if err != nil {
		return false
	}
	var mask [16]byte
	blk.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	hdr := append([]byte(nil), pkt[:pnOff+4]...)
	hdr[0] ^= mask[0] & 0x0f
	pnLen := int(hdr[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[pnOff+i])
	}
	hdr = hdr[:pnOff+pnLen]
	nonce := append([]byte(nil), keys.IV...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	gcmBlk, err := aes.NewCipher(keys.Key)
	if err != nil {
		return false
	}
	gcm, err := cipher.NewGCM(gcmBlk)
	if err != nil {
		return false
	}
	plain, err := gcm.Open(nil, nonce, pkt[pnOff+pnLen:end], hdr)
	if err != nil {
		return false
	}
	// frames
	for len(plain) > 0 {
		ft, n := varint(plain)
		if n == 0 {
			break
		}
		plain = plain[n:]
		switch {
		case ft == 0x00 || ft == 0x01: // PADDING, PING
		case ft == 0x06: // CRYPTO
			off, n1 := varint(plain)
			if n1 == 0 {
				return len(q.frags) > 0
			}
			ln, n2 := varint(plain[n1:])
			if n2 == 0 || uint64(len(plain)-n1-n2) < ln {
				return len(q.frags) > 0
			}
			data := plain[n1+n2 : n1+n2+int(ln)]
			if q.size+len(data) <= 32<<10 {
				q.frags = append(q.frags, cryptoFrag{off, append([]byte(nil), data...)})
				q.size += len(data)
			}
			plain = plain[n1+n2+int(ln):]
		case ft == 0x02 || ft == 0x03: // ACK: skip
			for i := 0; i < 3; i++ {
				_, n := varint(plain)
				if n == 0 {
					return len(q.frags) > 0
				}
				plain = plain[n:]
			}
			cnt, n := varint(plain)
			_ = cnt
			if n == 0 {
				return len(q.frags) > 0
			}
			plain = plain[n:]
			// ranges: not worth parsing precisely
			return len(q.frags) > 0
		default:
			return len(q.frags) > 0
		}
	}
	return true
}

// ClientHello reassembles the contiguous CRYPTO stream and parses it.
func (q *QUICCrypto) ClientHello() (*ClientHello, Status) {
	if len(q.frags) == 0 {
		return nil, NeedMore
	}
	fr := append([]cryptoFrag(nil), q.frags...)
	sort.Slice(fr, func(i, j int) bool { return fr[i].off < fr[j].off })
	var stream []byte
	var next uint64
	for _, f := range fr {
		if f.off > next {
			break
		}
		if end := f.off + uint64(len(f.data)); end > next {
			stream = append(stream, f.data[next-f.off:]...)
			next = end
		}
	}
	if len(stream) < 4 || stream[0] != 1 {
		return nil, NotThis
	}
	l := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
	if len(stream) < 4+l {
		return nil, NeedMore
	}
	ch, ok := decodeClientHello(stream[4 : 4+l])
	if !ok {
		return nil, NotThis
	}
	return ch, Done
}
