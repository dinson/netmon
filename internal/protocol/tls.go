// Package protocol contains passive protocol parsers: TLS handshakes, QUIC
// Initial packets, plaintext HTTP heads and WebSocket frames.
package protocol

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"netmon/internal/events"
)

type Status int

const (
	NeedMore Status = iota
	Done
	NotThis
)

type ClientHello struct {
	Version     string
	ServerName  string
	ALPN        []string
	ECH         bool
	CipherCount int
}

type ServerHello struct {
	Version     string
	CipherSuite string
	ALPN        string
	Certs       []events.CertInfo
	CertNote    string
	GotHello    bool
	GotCerts    bool
	Finished    bool // saw ServerHelloDone / TLS 1.3 encrypted records
}

func versionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// LooksLikeTLS reports whether b starts like a TLS handshake record.
func LooksLikeTLS(b []byte) bool {
	return len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x04
}

// handshakeStream extracts handshake message bytes from the TLS record
// stream. It stops at the first non-handshake record.
func handshakeStream(b []byte) (hs []byte, sawOther bool, complete bool) {
	for len(b) >= 5 {
		typ := b[0]
		if b[1] != 0x03 {
			return hs, true, true
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if typ != 22 {
			return hs, true, true
		}
		if len(b) < 5+n {
			hs = append(hs, b[5:]...) // partial record: use what we have
			return hs, false, false
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
	}
	return hs, false, len(b) == 0
}

// ParseClientHello parses a (possibly partial) client byte stream.
func ParseClientHello(b []byte) (*ClientHello, Status) {
	if len(b) < 3 {
		return nil, NeedMore
	}
	if !LooksLikeTLS(b) {
		return nil, NotThis
	}
	hs, _, _ := handshakeStream(b)
	if len(hs) < 4 {
		return nil, NeedMore
	}
	if hs[0] != 1 {
		return nil, NotThis
	}
	l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+l {
		return nil, NeedMore
	}
	ch, ok := decodeClientHello(hs[4 : 4+l])
	if !ok {
		return nil, NotThis
	}
	return ch, Done
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u8() int {
	if len(r.b) < 1 {
		r.bad = true
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return int(v)
}
func (r *reader) u16() int {
	if len(r.b) < 2 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return int(v)
}
func (r *reader) take(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func decodeClientHello(b []byte) (*ClientHello, bool) {
	r := &reader{b: b}
	legacy := uint16(r.u16())
	r.take(32)
	r.take(r.u8())
	cs := r.u16()
	r.take(cs)
	r.take(r.u8())
	ch := &ClientHello{Version: versionName(legacy), CipherCount: cs / 2}
	if r.bad {
		return nil, false
	}
	if len(r.b) < 2 {
		return ch, true // no extensions
	}
	ext := &reader{b: r.take(r.u16())}
	if r.bad {
		ext.b = r.b // truncated extension block: parse what we have
		ext.bad = false
	}
	best := uint16(0)
	for len(ext.b) >= 4 {
		t := ext.u16()
		d := &reader{b: ext.take(ext.u16())}
		if ext.bad {
			break
		}
		switch t {
		case 0x0000:
			d.u16()
			for len(d.b) > 3 {
				nt := d.u8()
				name := d.take(d.u16())
				if nt == 0 && !d.bad {
					ch.ServerName = strings.ToLower(string(name))
					break
				}
			}
		case 0x0010:
			lst := &reader{b: d.take(d.u16())}
			for len(lst.b) > 0 && !lst.bad {
				ch.ALPN = append(ch.ALPN, string(lst.take(lst.u8())))
			}
		case 0x002b:
			n := d.u8()
			vs := &reader{b: d.take(n)}
			for len(vs.b) >= 2 {
				v := uint16(vs.u16())
				if !isGrease(v) && v > best {
					best = v
				}
			}
		case 0xfe0d, 0xfe08, 0xba5a: // encrypted_client_hello (final + drafts)
			ch.ECH = true
		}
	}
	if best != 0 {
		ch.Version = versionName(best)
	}
	return ch, true
}

// ParseServerFlight parses the server's handshake records.
func ParseServerFlight(b []byte) (*ServerHello, Status) {
	if len(b) < 3 {
		return nil, NeedMore
	}
	if !LooksLikeTLS(b) {
		return nil, NotThis
	}
	hs, other, _ := handshakeStream(b)
	sh := &ServerHello{}
	for len(hs) >= 4 {
		t := hs[0]
		l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+l {
			break
		}
		body := hs[4 : 4+l]
		switch t {
		case 2:
			decodeServerHello(body, sh)
		case 11:
			decodeCertificates(body, sh)
		case 14:
			sh.Finished = true
		}
		hs = hs[4+l:]
	}
	if other && sh.GotHello && sh.Version == "TLS 1.3" {
		sh.Finished = true
		sh.CertNote = "certificate is encrypted in TLS 1.3 and not visible passively"
	}
	if !sh.GotHello {
		if other {
			return nil, NotThis
		}
		return nil, NeedMore
	}
	if sh.Finished || sh.GotCerts {
		return sh, Done
	}
	return sh, NeedMore
}

func decodeServerHello(b []byte, sh *ServerHello) {
	r := &reader{b: b}
	legacy := uint16(r.u16())
	r.take(32)
	r.take(r.u8())
	cs := uint16(r.u16())
	r.u8()
	if r.bad {
		return
	}
	sh.GotHello = true
	sh.Version = versionName(legacy)
	sh.CipherSuite = tls.CipherSuiteName(cs)
	if sh.CipherSuite == "" || strings.HasPrefix(sh.CipherSuite, "0x") {
		sh.CipherSuite = fmt.Sprintf("0x%04x", cs)
	}
	if len(r.b) < 2 {
		return
	}
	ext := &reader{b: r.take(r.u16())}
	for len(ext.b) >= 4 {
		t := ext.u16()
		d := &reader{b: ext.take(ext.u16())}
		if ext.bad {
			return
		}
		switch t {
		case 0x002b:
			if v := uint16(d.u16()); !d.bad {
				sh.Version = versionName(v)
			}
		case 0x0010:
			d.u16()
			sh.ALPN = string(d.take(d.u8()))
		}
	}
}

func decodeCertificates(b []byte, sh *ServerHello) {
	if len(b) < 3 {
		return
	}
	total := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	b = b[3:]
	if total < len(b) {
		b = b[:total]
	}
	sh.GotCerts = true
	for len(b) >= 3 && len(sh.Certs) < 5 {
		n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if len(b) < 3+n {
			return
		}
		der := b[3 : 3+n]
		b = b[3+n:]
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(der)
		ci := events.CertInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter,
			SHA256: strings.ToUpper(hex.EncodeToString(sum[:]))}
		ci.DNSNames = c.DNSNames
		if len(ci.DNSNames) > 10 {
			ci.DNSNames = ci.DNSNames[:10]
		}
		sh.Certs = append(sh.Certs, ci)
	}
}
