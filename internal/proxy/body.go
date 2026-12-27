package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"

	"netmon/internal/events"
	"netmon/internal/security"
)

// capBuf keeps at most max bytes but counts everything written.
type capBuf struct {
	buf   bytes.Buffer
	max   int
	total int64
}

func (c *capBuf) Write(p []byte) (int, error) {
	c.total += int64(len(p))
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *capBuf) truncated() bool { return c.total > int64(c.buf.Len()) }

// teeReadCloser records what flows through a request body.
type teeReadCloser struct {
	r io.ReadCloser
	c *capBuf
}

func (t *teeReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		_, _ = t.c.Write(p[:n])
	}
	return n, err
}
func (t *teeReadCloser) Close() error { return t.r.Close() }

var errTooLarge = errors.New("decompressed body exceeds limit")

// decode inflates data per Content-Encoding (comma separated, applied in
// reverse). It never produces more than limit bytes.
func decode(data []byte, encoding string, limit int64) (out []byte, applied string, err error) {
	encs := splitEnc(encoding)
	if len(encs) == 0 {
		return data, "", nil
	}
	cur := data
	for i := len(encs) - 1; i >= 0; i-- {
		var rd io.Reader
		br := bytes.NewReader(cur)
		switch encs[i] {
		case "gzip", "x-gzip":
			zr, e := gzip.NewReader(br)
			if e != nil {
				return data, "", e
			}
			rd = zr
		case "deflate":
			if zr, e := zlib.NewReader(br); e == nil {
				rd = zr
			} else {
				rd = flate.NewReader(bytes.NewReader(cur))
			}
		case "br":
			rd = brotli.NewReader(br)
		case "identity":
			continue
		default:
			return data, "", errors.New("unsupported content-encoding " + encs[i])
		}
		buf, e := io.ReadAll(io.LimitReader(rd, limit+1))
		if int64(len(buf)) > limit {
			buf, e = buf[:limit], errTooLarge
		}
		if len(buf) == 0 && e != nil {
			return data, "", e
		}
		cur, err = buf, e // partial output is still useful (truncated streams)
	}
	return cur, strings.Join(encs, ","), err
}

func splitEnc(h string) []string {
	var out []string
	for _, p := range strings.Split(strings.ToLower(h), ",") {
		if p = strings.TrimSpace(p); p != "" && p != "identity" {
			out = append(out, p)
		}
	}
	return out
}

func looksText(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	s := b[:n]
	if bytes.IndexByte(s, 0) >= 0 {
		return false
	}
	return utf8.Valid(s) || (n == 8192 && utf8.Valid(s[:n-3]))
}

// makeBody turns captured bytes into a Body: decode, redact, then store inline
// or as a payload file. total is the number of body bytes on the wire.
func (s *Server) makeBody(raw []byte, total int64, truncated bool, ct, enc, name string) *events.Body {
	if total == 0 && len(raw) == 0 {
		return nil
	}
	cfg := s.d.Config()
	b := &events.Body{Size: total, Truncated: truncated}
	data := raw
	if enc != "" && len(raw) > 0 {
		dec, applied, err := decode(raw, enc, int64(cfg.Payload.MaxDecompressedKB)<<10)
		if applied != "" {
			data, b.Decoded = dec, applied
		}
		if err != nil {
			if errors.Is(err, errTooLarge) {
				b.Truncated = true
			}
			b.DecodeErr = err.Error()
		}
	}
	text := looksText(data)
	if text {
		b.Encoding = "utf8"
		if red, changed := s.d.Red.Body(ct, data); changed {
			data, b.Redacted = red, true
		}
	} else {
		b.Encoding = "binary"
	}
	b.StoredSize = int64(len(data))
	if len(data) == 0 {
		return b
	}
	if text && len(data) <= cfg.Storage.InlineBodyMaxKB<<10 {
		b.Inline = string(data)
		return b
	}
	if st := s.d.Payloads(); st != nil {
		if ref, err := st.WritePayload(name, data); err == nil {
			b.PayloadRef = ref
		} else {
			s.log.Warn("payload write failed", "err", err)
		}
	}
	return b
}

var _ = security.Redacted
