package events

import (
	"net/url"
	"strconv"
	"strings"
)

// Inspection status labels shown in the UI.
const (
	InspDecrypted    = "decrypted"     // HTTPS decrypted by the proxy
	InspPlaintext    = "plaintext"     // plain HTTP, fully visible
	InspMetadataOnly = "metadata_only" // encrypted, headers/bodies not visible
	InspPassthrough  = "passthrough"   // proxy tunnelled without decrypting
	InspRejected     = "rejected"      // client refused our certificate (pinning?)
	InspNone         = "none"          // no payload concept (DNS, flow without TLS...)
)

// Summary is the compact, table-oriented projection of an Event. It is what
// the in-memory index holds and what list/stream endpoints return.
type Summary struct {
	ID          string  `json:"id"`
	Seq         uint64  `json:"seq"`
	TS          int64   `json:"ts"` // unix milliseconds
	Type        Type    `json:"type"`
	Source      Source  `json:"source"`
	FlowID      string  `json:"flowId,omitempty"`
	ConnID      string  `json:"connectionId,omitempty"`
	App         string  `json:"app,omitempty"`
	BundleID    string  `json:"bundleId,omitempty"`
	PID         int     `json:"pid,omitempty"`
	Confidence  string  `json:"confidence,omitempty"`
	Host        string  `json:"host,omitempty"`
	URL         string  `json:"url,omitempty"`
	SrcIP       string  `json:"srcIP,omitempty"`
	SrcPort     int     `json:"srcPort,omitempty"`
	DstIP       string  `json:"dstIP,omitempty"`
	DstPort     int     `json:"dstPort,omitempty"`
	Method      string  `json:"method,omitempty"`
	Status      int     `json:"status,omitempty"`
	Proto       string  `json:"proto,omitempty"` // application protocol
	Transport   string  `json:"transport,omitempty"`
	Iface       string  `json:"iface,omitempty"`
	Dir         string  `json:"dir,omitempty"`
	ContentType string  `json:"contentType,omitempty"`
	ReqSize     int64   `json:"reqSize,omitempty"`
	RespSize    int64   `json:"respSize,omitempty"`
	BytesSent   int64   `json:"bytesSent"`
	BytesRecv   int64   `json:"bytesRecv"`
	Basis       string  `json:"basis,omitempty"`
	DurMs       float64 `json:"durMs,omitempty"`
	HasPayload  bool    `json:"hasPayload,omitempty"`
	Inspection  string  `json:"inspection"`
	Reason      string  `json:"reason,omitempty"`
	ViaProxy    bool    `json:"viaProxy,omitempty"`

	// storage location, not serialised to clients
	File int   `json:"-"`
	Off  int64 `json:"-"`
	Len  int   `json:"-"`
}

const maxSummaryURL = 300

func Summarize(e *Event) Summary {
	s := Summary{
		ID: e.ID, Seq: e.Seq, TS: e.Timestamp.UnixMilli(), Type: e.EventType, Source: e.CaptureSource,
		FlowID: e.FlowID, ConnID: e.ConnectionID, BytesSent: e.BytesSent, BytesRecv: e.BytesReceived,
		Basis: string(e.ByteBasis), DurMs: e.DurationMs, Inspection: InspNone,
	}
	if p := e.Process; p != nil {
		s.App, s.BundleID, s.PID, s.Confidence = p.DisplayName(), p.BundleID, p.PID, string(p.AttributionConfidence)
	}
	if n := e.Network; n != nil {
		s.Host, s.SrcIP, s.SrcPort, s.DstIP, s.DstPort = n.Hostname, n.SourceIP, n.SourcePort, n.DestinationIP, n.DestinationPort
		s.Proto, s.Transport, s.Iface, s.Dir, s.ViaProxy = n.ApplicationProtocol, n.TransportProtocol, n.Interface, n.Direction, n.ViaProxy
	}
	if h := e.HTTP; h != nil {
		s.Method, s.URL, s.ReqSize = h.Method, h.URL, h.Request.Size
		if s.Host == "" {
			s.Host = h.Host
		}
		if h.Response != nil {
			s.Status, s.RespSize, s.ContentType = h.Response.StatusCode, h.Response.Size, h.Response.ContentTyp
		}
		if s.ContentType == "" {
			s.ContentType = h.Request.ContentTyp
		}
		s.HasPayload = (h.Request.Body != nil && h.Request.Body.StoredSize > 0) ||
			(h.Response != nil && h.Response.Body != nil && h.Response.Body.StoredSize > 0)
	} else if e.DNS != nil {
		s.URL = e.DNS.QueryName
		s.Method = e.DNS.QueryType
		if s.Host == "" {
			s.Host = e.DNS.QueryName
		}
	} else if e.WebSocket != nil {
		s.URL = e.WebSocket.URL
		s.Method = e.WebSocket.Opcode
		s.HasPayload = e.WebSocket.Size > 0
	} else if e.Flow != nil && e.Flow.HTTPHost != "" {
		s.Method = e.Flow.HTTPMethod
		s.Status = e.Flow.HTTPStatus
		s.URL = "http://" + e.Flow.HTTPHost + e.Flow.HTTPPath
	}
	if s.URL == "" {
		s.URL = s.Host
	}
	if len(s.URL) > maxSummaryURL {
		s.URL = s.URL[:maxSummaryURL]
	}
	if e.TLS != nil && s.Host == "" {
		s.Host = e.TLS.ServerName
	}
	if i := e.Inspection; i != nil {
		s.Reason = i.Reason
		switch {
		case i.Decrypted:
			s.Inspection = InspDecrypted
		case i.PayloadVisible:
			s.Inspection = InspPlaintext
		case i.Reason == ReasonPinned:
			s.Inspection = InspRejected
		case i.Reason == ReasonExcluded || i.Reason == ReasonInterceptOff || i.Reason == ReasonCANotAvailable:
			s.Inspection = InspPassthrough
		case i.Reason != "":
			s.Inspection = InspMetadataOnly
		}
	}
	if s.Inspection == InspNone && e.CaptureSource == SourcePacket && e.EventType != DNSQuery && e.EventType != DNSResponse &&
		(e.TLS != nil || s.Proto == "HTTPS" || s.Proto == "TLS" || s.Proto == "QUIC") {
		s.Inspection = InspMetadataOnly
	}
	// A proxy tunnel that was not decrypted is a CONNECT: show it as such, with host:port,
	// instead of an empty method (the path inside the tunnel is encrypted and unknown).
	if e.CaptureSource == SourceHTTPS && e.HTTP == nil && s.Method == "" &&
		(s.Inspection == InspPassthrough || s.Inspection == InspRejected) {
		s.Method = "CONNECT"
		if s.Host != "" && s.DstPort != 0 {
			s.URL = s.Host + ":" + strconv.Itoa(s.DstPort)
		}
	}
	return s
}

// HostOfURL returns the hostname of rawURL or "".
func HostOfURL(rawURL string) string {
	if !strings.Contains(rawURL, "://") {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
