package protocol

import (
	"bytes"
	"strconv"
	"strings"
)

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

type HTTPRequestHead struct {
	Method, Path, Version, Host, UserAgent string
	Upgrade                                string
	WebSocket                              bool
}

type HTTPResponseHead struct {
	Version string
	Status  int
	Upgrade string
}

// LooksLikeHTTPRequest reports whether b starts with an HTTP/1 method.
func LooksLikeHTTPRequest(b []byte) bool {
	for _, m := range httpMethods {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			return true
		}
	}
	return false
}

// MaybeHTTPRequestPrefix is true when b could still become an HTTP request.
func MaybeHTTPRequestPrefix(b []byte) bool {
	for _, m := range httpMethods {
		n := len(b)
		if n > len(m) {
			n = len(m)
		}
		if n > 0 && string(b[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// ParseHTTPRequestHead parses the request line and headers of a (possibly
// partial) request. Done means the header block is complete.
func ParseHTTPRequestHead(b []byte) (*HTTPRequestHead, Status) {
	if !LooksLikeHTTPRequest(b) {
		if MaybeHTTPRequestPrefix(b) {
			return nil, NeedMore
		}
		return nil, NotThis
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	st := Done
	head := b
	if end < 0 {
		st = NeedMore
		if len(b) > 16<<10 {
			return nil, NotThis
		}
		if i := bytes.IndexByte(b, '\n'); i < 0 {
			return nil, NeedMore
		}
	} else {
		head = b[:end]
	}
	lines := strings.Split(string(head), "\r\n")
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		if st == Done {
			return nil, NotThis
		}
		return nil, NeedMore
	}
	h := &HTTPRequestHead{Method: parts[0], Path: parts[1], Version: parts[2]}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "host":
			h.Host = v
		case "user-agent":
			h.UserAgent = v
		case "upgrade":
			h.Upgrade = v
			h.WebSocket = strings.EqualFold(v, "websocket")
		}
	}
	return h, st
}

func ParseHTTPResponseHead(b []byte) (*HTTPResponseHead, Status) {
	if len(b) < 5 {
		if strings.HasPrefix("HTTP/", string(b)) {
			return nil, NeedMore
		}
		return nil, NotThis
	}
	if !bytes.HasPrefix(b, []byte("HTTP/")) {
		return nil, NotThis
	}
	line := b
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		line = b[:i]
	} else if len(b) < 256 {
		return nil, NeedMore
	}
	parts := strings.SplitN(strings.TrimSpace(string(line)), " ", 3)
	if len(parts) < 2 {
		return nil, NotThis
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, NotThis
	}
	h := &HTTPResponseHead{Version: parts[0], Status: code}
	if end := bytes.Index(b, []byte("\r\n\r\n")); end > 0 {
		for _, l := range strings.Split(string(b[:end]), "\r\n")[1:] {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "upgrade") {
				h.Upgrade = strings.TrimSpace(v)
			}
		}
	}
	return h, Done
}
