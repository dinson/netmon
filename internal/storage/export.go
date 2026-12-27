package storage

import (
	"bufio"
	"context"
	"encoding/base64"
	csvenc "encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"netmon/internal/events"
)

// Export streams events of s that match f to w in the given format
// (jsonl, json, csv, har). It scans the session files; memory use is constant.
func Export(ctx context.Context, s *Session, f *Filter, format string, w io.Writer) (int, error) {
	if err := s.waitIndex(); err != nil {
		return 0, err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	n := 0
	var emit func(e *events.Event) error
	var finish func() error
	switch format {
	case "jsonl":
		enc := json.NewEncoder(bw)
		emit = func(e *events.Event) error { return enc.Encode(e) }
		finish = func() error { return nil }
	case "json":
		bw.WriteString("[")
		emit = func(e *events.Event) error {
			if n > 0 {
				bw.WriteString(",\n")
			}
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			_, err = bw.Write(b)
			return err
		}
		finish = func() error { _, err := bw.WriteString("]\n"); return err }
	case "csv":
		cw := csvenc.NewWriter(bw)
		_ = cw.Write([]string{"timestamp", "type", "source", "application", "pid", "method", "url", "host", "destination_ip", "destination_port", "protocol", "status", "bytes_sent", "bytes_received", "duration_ms", "inspection", "reason"})
		emit = func(e *events.Event) error {
			sm := events.Summarize(e)
			return cw.Write([]string{e.Timestamp.Format(time.RFC3339Nano), string(e.EventType), string(e.CaptureSource), csvSafe(sm.App),
				strconv.Itoa(sm.PID), csvSafe(sm.Method), csvSafe(sm.URL), csvSafe(sm.Host), sm.DstIP, strconv.Itoa(sm.DstPort), sm.Proto,
				strconv.Itoa(sm.Status), strconv.FormatInt(e.BytesSent, 10), strconv.FormatInt(e.BytesReceived, 10),
				strconv.FormatFloat(e.DurationMs, 'f', 2, 64), sm.Inspection, sm.Reason})
		}
		finish = func() error { cw.Flush(); return cw.Error() }
	case "har":
		bw.WriteString(`{"log":{"version":"1.2","creator":{"name":"netmon","version":"1.0"},"pages":[],"entries":[`)
		emit = func(e *events.Event) error {
			if e.EventType != events.HTTPTransaction || e.HTTP == nil {
				return errSkip
			}
			if n > 0 {
				bw.WriteString(",\n")
			}
			b, err := json.Marshal(harEntry(s, e))
			if err != nil {
				return err
			}
			_, err = bw.Write(b)
			return err
		}
		finish = func() error { _, err := bw.WriteString("]}}\n"); return err }
	default:
		return 0, fmt.Errorf("unknown export format %q", format)
	}
	err := s.Scan(ctx, func(e *events.Event) bool {
		sm := events.Summarize(e)
		if !f.Matches(&sm) {
			return true
		}
		if err := emit(e); err != nil {
			if err == errSkip {
				return true
			}
			return false
		}
		n++
		return true
	})
	if err != nil {
		return n, err
	}
	return n, finish()
}

type skipErr struct{}

func (skipErr) Error() string { return "skip" }

var errSkip = skipErr{}

func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func harHeaders(h events.Headers) []map[string]string {
	out := []map[string]string{}
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, map[string]string{"name": k, "value": v})
		}
	}
	return out
}

func bodyText(s *Session, b *events.Body) (text, enc string) {
	if b == nil {
		return "", ""
	}
	if b.Inline != "" || b.PayloadRef == "" {
		return b.Inline, ""
	}
	f, err := s.OpenPayload(b.PayloadRef)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 8<<20))
	if b.Encoding == "binary" {
		return base64.StdEncoding.EncodeToString(data), "base64"
	}
	return string(data), ""
}

func harEntry(s *Session, e *events.Event) map[string]any {
	h := e.HTTP
	q := []map[string]string{}
	for _, kv := range h.Query {
		q = append(q, map[string]string{"name": kv[0], "value": kv[1]})
	}
	req := map[string]any{"method": h.Method, "url": h.URL, "httpVersion": h.ProtocolVersion, "cookies": []any{},
		"headers": harHeaders(h.Request.Headers), "queryString": q, "headersSize": -1, "bodySize": h.Request.Size}
	if txt, _ := bodyText(s, h.Request.Body); txt != "" {
		req["postData"] = map[string]any{"mimeType": h.Request.ContentTyp, "text": txt}
	}
	resp := map[string]any{"status": 0, "statusText": "", "httpVersion": h.ProtocolVersion, "cookies": []any{}, "headers": []any{},
		"content": map[string]any{"size": 0, "mimeType": ""}, "redirectURL": "", "headersSize": -1, "bodySize": -1}
	if r := h.Response; r != nil {
		txt, enc := bodyText(s, r.Body)
		content := map[string]any{"size": r.Size, "mimeType": r.ContentTyp, "text": txt}
		if enc != "" {
			content["encoding"] = enc
		}
		resp = map[string]any{"status": r.StatusCode, "statusText": strings.TrimPrefix(r.Status, strconv.Itoa(r.StatusCode)+" "), "httpVersion": h.ProtocolVersion,
			"cookies": []any{}, "headers": harHeaders(r.Headers), "content": content, "redirectURL": r.Headers.Get("Location"), "headersSize": -1, "bodySize": r.Size}
	}
	entry := map[string]any{"startedDateTime": e.Timestamp.Format(time.RFC3339Nano), "time": e.DurationMs, "request": req, "response": resp,
		"cache": map[string]any{}, "timings": map[string]any{"send": 0, "wait": e.DurationMs, "receive": 0}}
	if e.Network != nil {
		entry["serverIPAddress"] = e.Network.DestinationIP
	}
	if e.Process != nil {
		entry["_application"] = e.Process.DisplayName()
	}
	return entry
}
