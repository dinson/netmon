// Package events defines the normalized event schema shared by every capture
// mechanism (passive packet capture and the HTTP/HTTPS proxy).
package events

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

const SchemaVersion = 1

type Type string

const (
	ConnectionOpen   Type = "connection_open"
	ConnectionClose  Type = "connection_close"
	DNSQuery         Type = "dns_query"
	DNSResponse      Type = "dns_response"
	HTTPTransaction  Type = "http_transaction"
	TLSHandshake     Type = "tls_handshake"
	WebSocketMessage Type = "websocket_message"
	NetworkFlow      Type = "network_flow"
	CaptureError     Type = "capture_error"
)

type Source string

const (
	SourcePacket Source = "packet_capture"
	SourceHTTP   Source = "http_proxy"
	SourceHTTPS  Source = "https_proxy"
	SourceSystem Source = "system"
)

type Confidence string

const (
	ConfExact      Confidence = "exact"
	ConfCorrelated Confidence = "correlated"
	ConfUnknown    Confidence = "unknown"
)

type ByteBasis string

const (
	BasisWire    ByteBasis = "wire"
	BasisPayload ByteBasis = "payload"
)

// Event is the unit stored in JSONL and streamed to the UI.
type Event struct {
	ID            string     `json:"id"`
	Seq           uint64     `json:"seq"`
	SchemaVersion int        `json:"schemaVersion"`
	SessionID     string     `json:"sessionId"`
	FlowID        string     `json:"flowId,omitempty"`
	ConnectionID  string     `json:"connectionId,omitempty"`
	Timestamp     time.Time  `json:"timestamp"`
	EventType     Type       `json:"eventType"`
	CaptureSource Source     `json:"captureSource"`
	Process       *Process   `json:"process,omitempty"`
	Network       *Network   `json:"network,omitempty"`
	HTTP          *HTTP      `json:"http,omitempty"`
	DNS           *DNS       `json:"dns,omitempty"`
	TLS           *TLS       `json:"tls,omitempty"`
	WebSocket     *WebSocket `json:"websocket,omitempty"`
	Flow          *FlowInfo  `json:"flow,omitempty"`
	Inspection    *Inspect   `json:"inspection,omitempty"`
	Error         *ErrorInfo `json:"error,omitempty"`
	DurationMs    float64    `json:"durationMs,omitempty"`
	// BytesSent/BytesReceived are from the local machine's point of view.
	// ByteBasis says whether they count wire bytes or application payload.
	BytesSent     int64     `json:"bytesSent"`
	BytesReceived int64     `json:"bytesReceived"`
	ByteBasis     ByteBasis `json:"byteBasis,omitempty"`
}

type CodeSigning struct {
	Signed     bool   `json:"signed"`
	Identifier string `json:"identifier,omitempty"`
	TeamID     string `json:"teamId,omitempty"`
	Authority  string `json:"authority,omitempty"`
	Platform   bool   `json:"platformBinary,omitempty"`
}

type Process struct {
	PID                   int          `json:"pid"`
	PPID                  int          `json:"ppid,omitempty"`
	UID                   int          `json:"uid"`
	Name                  string       `json:"name,omitempty"`
	Path                  string       `json:"path,omitempty"`
	AppName               string       `json:"appName,omitempty"`
	AppPath               string       `json:"appPath,omitempty"`
	BundleID              string       `json:"bundleId,omitempty"`
	CodeSigning           *CodeSigning `json:"codeSigning,omitempty"`
	AttributionConfidence Confidence   `json:"attributionConfidence"`
	AttributionMethod     string       `json:"attributionMethod,omitempty"`
}

// DisplayName is the best human readable application name.
func (p *Process) DisplayName() string {
	if p == nil {
		return ""
	}
	if p.AppName != "" {
		return p.AppName
	}
	return p.Name
}

type Network struct {
	Interface           string `json:"interface,omitempty"`
	Direction           string `json:"direction,omitempty"` // outbound|inbound|local
	IPVersion           int    `json:"ipVersion,omitempty"`
	SourceIP            string `json:"sourceIP,omitempty"`
	SourcePort          int    `json:"sourcePort,omitempty"`
	DestinationIP       string `json:"destinationIP,omitempty"`
	DestinationPort     int    `json:"destinationPort,omitempty"`
	Hostname            string `json:"hostname,omitempty"`
	HostnameSource      string `json:"hostnameSource,omitempty"` // sni|http_host|dns|proxy|connect
	SourceHostname      string `json:"sourceHostname,omitempty"`
	TransportProtocol   string `json:"transportProtocol,omitempty"`
	ApplicationProtocol string `json:"applicationProtocol,omitempty"`
	ViaProxy            bool   `json:"viaProxy,omitempty"`
}

type Headers map[string][]string

type Body struct {
	Size       int64  `json:"size"`                 // bytes on the wire for the body (as sent)
	StoredSize int64  `json:"storedSize,omitempty"` // bytes kept (after decode/truncate)
	Truncated  bool   `json:"truncated,omitempty"`
	Encoding   string `json:"encoding,omitempty"` // utf8|binary
	Inline     string `json:"inline,omitempty"`   // small text bodies only
	PayloadRef string `json:"payloadRef,omitempty"`
	Decoded    string `json:"decodedFrom,omitempty"` // gzip|deflate|br when we inflated for storage
	DecodeErr  string `json:"decodeError,omitempty"`
	Redacted   bool   `json:"redacted,omitempty"`
}

type HTTPMessage struct {
	Headers    Headers   `json:"headers,omitempty"`
	Body       *Body     `json:"body,omitempty"`
	Size       int64     `json:"size"`
	StatusCode int       `json:"statusCode,omitempty"`
	Status     string    `json:"status,omitempty"`
	ContentTyp string    `json:"contentType,omitempty"`
	Timestamp  time.Time `json:"timestamp,omitzero"`
}

type HTTP struct {
	Method          string       `json:"method"`
	URL             string       `json:"url"`
	Scheme          string       `json:"scheme"`
	Host            string       `json:"host"`
	Port            int          `json:"port"`
	Path            string       `json:"path"`
	Query           [][2]string  `json:"query,omitempty"`
	ProtocolVersion string       `json:"protocolVersion"`
	Request         HTTPMessage  `json:"request"`
	Response        *HTTPMessage `json:"response,omitempty"`
	Streaming       bool         `json:"streaming,omitempty"`
	Upgrade         string       `json:"upgrade,omitempty"`
}

type DNSAnswer struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

type DNS struct {
	TransactionID uint16      `json:"transactionId"`
	QueryName     string      `json:"queryName"`
	QueryType     string      `json:"queryType"`
	ResponseCode  string      `json:"responseCode,omitempty"`
	Answers       []DNSAnswer `json:"answers,omitempty"`
	LatencyMs     float64     `json:"latencyMs,omitempty"`
	Resolver      string      `json:"resolver,omitempty"`
	Unanswered    bool        `json:"unanswered,omitempty"`
}

type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	DNSNames  []string  `json:"dnsNames,omitempty"`
	SHA256    string    `json:"sha256"`
}

type TLS struct {
	Version        string     `json:"version,omitempty"`
	ServerName     string     `json:"serverName,omitempty"`
	ALPN           []string   `json:"alpn,omitempty"`
	NegotiatedALPN string     `json:"negotiatedAlpn,omitempty"`
	CipherSuite    string     `json:"cipherSuite,omitempty"`
	ECH            bool       `json:"encryptedClientHello,omitempty"`
	Certificates   []CertInfo `json:"certificates,omitempty"`
	CertNote       string     `json:"certificateNote,omitempty"`
}

type WebSocket struct {
	Direction  string `json:"direction"` // client_to_server|server_to_client
	Opcode     string `json:"opcode"`
	Size       int64  `json:"size"`
	Text       string `json:"text,omitempty"`
	Binary     bool   `json:"binary,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	PayloadRef string `json:"payloadRef,omitempty"`
	Compressed bool   `json:"compressed,omitempty"`
	URL        string `json:"url,omitempty"`
}

type FlowInfo struct {
	StartedAt   time.Time `json:"startedAt"`
	EndedAt     time.Time `json:"endedAt,omitzero"`
	PacketsSent int64     `json:"packetsSent"`
	PacketsRecv int64     `json:"packetsReceived"`
	PayloadSent int64     `json:"transportPayloadSent"`
	PayloadRecv int64     `json:"transportPayloadReceived"`
	TCPState    string    `json:"tcpState,omitempty"`
	CloseReason string    `json:"closeReason,omitempty"`
	HTTPMethod  string    `json:"httpMethod,omitempty"`
	HTTPHost    string    `json:"httpHost,omitempty"`
	HTTPPath    string    `json:"httpPath,omitempty"`
	HTTPStatus  int       `json:"httpStatus,omitempty"`
	UserAgent   string    `json:"userAgent,omitempty"`
	WebSocket   bool      `json:"webSocket,omitempty"`
	QUICVersion string    `json:"quicVersion,omitempty"`
}

// Inspection status codes used for "why is the payload not visible".
const (
	ReasonNone            = ""
	ReasonPlainHTTP       = "plaintext_http"
	ReasonTLSNotIntercept = "tls_not_intercepted"
	ReasonExcluded        = "excluded_by_rule"
	ReasonInterceptOff    = "https_interception_disabled"
	ReasonCANotAvailable  = "ca_not_available"
	ReasonPinned          = "client_rejected_certificate"
	ReasonQUIC            = "quic_encrypted"
	ReasonECH             = "encrypted_client_hello"
	ReasonDoT             = "dns_over_tls"
	ReasonDoH             = "dns_over_https_suspected"
	ReasonVPN             = "vpn_overlay"
	ReasonUnknownProto    = "unknown_encrypted_protocol"
	ReasonProxyBypass     = "proxy_bypassed"
	ReasonWSCompressed    = "websocket_compressed"
	ReasonTruncated       = "body_truncated"
	ReasonUpstreamError   = "upstream_error"
)

type Inspect struct {
	PayloadVisible bool     `json:"payloadVisible"`
	Decrypted      bool     `json:"decrypted"`
	Truncated      bool     `json:"truncated"`
	Reason         string   `json:"reason,omitempty"`
	Limitations    []string `json:"limitations,omitempty"`
}

type ErrorInfo struct {
	Component string `json:"component"`
	Message   string `json:"message"`
	Fatal     bool   `json:"fatal,omitempty"`
}

// Sink receives events from capture mechanisms. Emit must never block.
type Sink interface {
	Emit(*Event)
}

// ---- ID generation: time-sortable, 26 chars crockford base32 ----

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	idMu   sync.Mutex
	idLast uint64
	idRand [10]byte
)

// NewID returns a ULID-like identifier (48-bit ms time + 80-bit random,
// monotonic within the process).
func NewID() string { return NewIDAt(time.Now()) }

func NewIDAt(t time.Time) string {
	idMu.Lock()
	ms := uint64(t.UnixMilli())
	if ms == idLast {
		for i := 9; i >= 0; i-- { // increment
			idRand[i]++
			if idRand[i] != 0 {
				break
			}
		}
	} else {
		idLast = ms
		_, _ = rand.Read(idRand[:])
		idRand[0] &= 0x7f // leave headroom for increments
	}
	var b [16]byte
	var tb [8]byte
	binary.BigEndian.PutUint64(tb[:], ms)
	copy(b[0:6], tb[2:8])
	copy(b[6:], idRand[:])
	idMu.Unlock()
	return encode32(b)
}

func encode32(b [16]byte) string {
	var out [26]byte
	// 128 bits -> 26 chars of 5 bits (first char holds 3 bits)
	var acc uint32
	bits := 0
	idx := 25
	for i := 15; i >= 0; i-- {
		acc |= uint32(b[i]) << bits
		bits += 8
		for bits >= 5 {
			out[idx] = crockford[acc&31]
			idx--
			acc >>= 5
			bits -= 5
		}
	}
	if bits > 0 {
		out[idx] = crockford[acc&31]
	}
	return string(out[:])
}

// TrafficDelta is a periodic wire-byte increment for one flow. It feeds live
// statistics (time series, per-app/destination byte counters) without waiting
// for the flow to end.
type TrafficDelta struct {
	Time       time.Time
	App        string
	AppKey     string
	BundleID   string
	AppPath    string
	PID        int
	Confidence Confidence
	Host       string
	IP         string
	Port       int
	Protocol   string
	Interface  string
	Sent, Recv int64
}

// TrafficSink is optionally implemented by sinks that accept TrafficDelta.
type TrafficSink interface {
	AddTraffic(TrafficDelta)
}

// Get returns the first value of a header, case-insensitively.
func (h Headers) Get(name string) string {
	for k, v := range h {
		if len(v) > 0 && equalFold(k, name) {
			return v[0]
		}
	}
	return ""
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 32
		}
		if y >= 'A' && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}
