// Hand-written mirror of the Go JSON shapes (internal/events, internal/config, docs/API.md).

export type EventType =
  | 'connection_open' | 'connection_close' | 'dns_query' | 'dns_response' | 'http_transaction'
  | 'tls_handshake' | 'websocket_message' | 'network_flow' | 'capture_error'
export type Source = 'packet_capture' | 'http_proxy' | 'https_proxy' | 'system'
export type Confidence = 'exact' | 'correlated' | 'unknown'
export type InspectionLabel = 'decrypted' | 'plaintext' | 'metadata_only' | 'passthrough' | 'rejected' | 'none'

export interface Summary {
  id: string; seq: number; ts: number; type: EventType; source: Source
  flowId?: string; connectionId?: string
  app?: string; bundleId?: string; pid?: number; confidence?: Confidence
  host?: string; url?: string; srcIP?: string; srcPort?: number; dstIP?: string; dstPort?: number
  method?: string; status?: number; proto?: string; transport?: string; iface?: string; dir?: string
  contentType?: string; reqSize?: number; respSize?: number
  bytesSent: number; bytesRecv: number; basis?: string; durMs?: number
  hasPayload?: boolean; inspection: InspectionLabel; reason?: string; viaProxy?: boolean
}

export interface CodeSigning { signed: boolean; identifier?: string; teamId?: string; authority?: string; platformBinary?: boolean }
export interface Process {
  pid: number; ppid?: number; uid: number; name?: string; path?: string; appName?: string; appPath?: string
  bundleId?: string; codeSigning?: CodeSigning; attributionConfidence: Confidence; attributionMethod?: string
}
export interface Network {
  interface?: string; direction?: string; ipVersion?: number; sourceIP?: string; sourcePort?: number
  destinationIP?: string; destinationPort?: number; hostname?: string; hostnameSource?: string
  sourceHostname?: string; transportProtocol?: string; applicationProtocol?: string; viaProxy?: boolean
}
export type Headers = Record<string, string[]>
export interface Body {
  size: number; storedSize?: number; truncated?: boolean; encoding?: string; inline?: string
  payloadRef?: string; decodedFrom?: string; decodeError?: string; redacted?: boolean
}
export interface HTTPMessage {
  headers?: Headers; body?: Body; size: number; statusCode?: number; status?: string; contentType?: string; timestamp?: string
}
export interface HTTPInfo {
  method: string; url: string; scheme: string; host: string; port: number; path: string
  query?: [string, string][]; protocolVersion: string; request: HTTPMessage; response?: HTTPMessage
  streaming?: boolean; upgrade?: string
}
export interface DNSAnswer { name: string; type: string; ttl: number; data: string }
export interface DNSInfo {
  transactionId: number; queryName: string; queryType: string; responseCode?: string
  answers?: DNSAnswer[]; latencyMs?: number; resolver?: string; unanswered?: boolean
}
export interface CertInfo { subject: string; issuer: string; notBefore: string; notAfter: string; dnsNames?: string[]; sha256: string }
export interface TLSInfo {
  version?: string; serverName?: string; alpn?: string[]; negotiatedAlpn?: string; cipherSuite?: string
  encryptedClientHello?: boolean; certificates?: CertInfo[]; certificateNote?: string
}
export interface WebSocketInfo {
  direction: string; opcode: string; size: number; text?: string; binary?: boolean; truncated?: boolean
  payloadRef?: string; compressed?: boolean; url?: string
}
export interface FlowInfo {
  startedAt: string; endedAt?: string; packetsSent: number; packetsReceived: number
  transportPayloadSent: number; transportPayloadReceived: number; tcpState?: string; closeReason?: string
  httpMethod?: string; httpHost?: string; httpPath?: string; httpStatus?: number; userAgent?: string
  webSocket?: boolean; quicVersion?: string
}
export interface Inspect { payloadVisible: boolean; decrypted: boolean; truncated: boolean; reason?: string; limitations?: string[] }
export interface ErrorInfo { component: string; message: string; fatal?: boolean }

export interface NetEvent {
  id: string; seq: number; schemaVersion: number; sessionId: string; flowId?: string; connectionId?: string
  timestamp: string; eventType: EventType; captureSource: Source
  process?: Process; network?: Network; http?: HTTPInfo; dns?: DNSInfo; tls?: TLSInfo
  websocket?: WebSocketInfo; flow?: FlowInfo; inspection?: Inspect; error?: ErrorInfo
  durationMs?: number; bytesSent: number; bytesReceived: number; byteBasis?: string
}

// ---- API ----
export interface EventsPage { events: Summary[]; nextCursor: string; total: number; indexTruncated: boolean }

export interface SessionRef { id: string; name: string; status: string; startedAt: string | number; eventCount: number }
export interface Status {
  version: string; startedAt: string | number; uptimeSec: number
  platform: { os: string; arch: string; osVersion?: string }
  dashboard: string
  session: SessionRef | null
  capture: { running: boolean; mode: 'local' | 'agent' | 'off'; interfaces: string[]; error?: string; packetsSeen: number; packetsDropped: number; rawRecording: boolean; hint?: string }
  proxy: { listening: boolean; addr: string; interceptHTTPS: boolean; systemProxyEnabled: boolean; services: string[]; activeConnections: number }
  ca: { exists: boolean; trusted: boolean; fingerprint?: string; notAfter?: string; path?: string; subject?: string }
  pipeline: { queueLen: number; queueCap: number; droppedEvents: number; storageErrors: number; writerQueueLen: number; eventsTotal: number }
  privileges: { isRoot: boolean; bpfReadable: boolean; agentSocketPresent: boolean }
  unsafeUnredacted: boolean; redaction: boolean; csrf: string
}
export interface NetInterface { name: string; flags: string[]; addresses: string[]; up: boolean; loopback: boolean; vpn: boolean; selected: boolean; kind: 'wifi' | 'ethernet' | 'loopback' | 'vpn' | 'other' }

export interface AppRow {
  key: string; name: string; bundleId?: string; path?: string; pids: number[]; requests: number; connections: number
  activeConnections: number; bytesSent: number; bytesReceived: number; domains: string[]; domainCount: number
  protocols: Record<string, number>; firstSeen: number; lastSeen: number
  confidence: { exact: number; correlated: number; unknown: number }
}
export interface DestRow {
  key: string; host: string; ips: string[]; ports: number[]; protocols: Record<string, number>; apps: string[]
  firstSeen: number; lastSeen: number; connections: number; requests: number; bytesSent: number; bytesReceived: number
}
export interface ConnRow {
  flowId: string; app?: string; pid?: number; confidence?: string; host?: string; srcIP: string; srcPort: number
  dstIP: string; dstPort: number; transport: string; proto?: string; iface?: string; dir?: string; state?: string
  startedAt: number; lastSeen: number; bytesSent: number; bytesRecv: number; packets: number; sni?: string; viaProxy?: boolean
}
export interface NameStat { name: string; bytes: number; requests: number; connections: number }
export interface Statistics {
  totals: {
    connections: number; httpRequests: number; activeConnections: number; uniqueIPs: number; uniqueDomains: number
    bytesSent: number; bytesReceived: number; payloadBytesSent: number; payloadBytesReceived: number
    http2xx: number; http3xx: number; http4xx: number; http5xx: number; httpErrorRate: number
    decryptedConnections: number; encryptedConnections: number; plaintextConnections: number; dnsQueries: number; events: number
  }
  bucketSec: number
  series: { t: number; bytesSent: number; bytesRecv: number; requests: number; connections: number }[]
  protocols: { name: string; count: number; bytes: number }[]
  topApps: NameStat[]; topDomains: NameStat[]; topIPs: NameStat[]
  coverage: {
    packetsSeen: number; packetsDropped: number; eventsDropped: number; storageErrors: number; queueUtilization: number
    attributionExact: number; attributionCorrelated: number; attributionUnknown: number; captureRunning: boolean; proxyRunning: boolean
  }
  limitations: { code: string; title: string; description: string; count: number }[]
}
export interface SessionInfo {
  id: string; name: string; status: 'running' | 'completed' | 'interrupted'; startedAt: string | number; endedAt?: string | number
  durationSec: number; eventCount: number; sizeBytes: number; active: boolean
}

export interface Config {
  listen: string
  capture: { enabled: boolean; interfaces: string[]; snaplen: number; promiscuous: boolean; bpfFilter: string; agentSocket: string; rawPackets: { enabled: boolean; maxFileMB: number; maxFiles: number } }
  proxy: { enabled: boolean; listen: string; interceptHTTPS: boolean; excludeDomains: string[]; excludeProcesses: string[]; upstreamProxy: string; maxConcurrentConnections: number; networkServices: string[] }
  storage: { maxFileMB: number; maxDiskMB: number; retentionDays: number; compressCompleted: boolean; eventQueueSize: number; maxIndexEntries: number; inlineBodyMaxKB: number }
  payload: { maxRequestBodyKB: number; maxResponseBodyKB: number; maxDecompressedKB: number }
  privacy: { redact: boolean; extraRedactKeys: string[]; unsafeCaptureUnredacted: boolean }
}

// ---- filters (UI state; serialised to query params) ----
export interface Filters {
  q: string
  app: string[]; domain: string[]; ip: string[]; cidr: string[]; url: string[]
  method: string[]; status: string[]; protocol: string[]; port: string[]; iface: string[]
  direction: string[]; contentType: string[]; type: string[]; inspection: string[]
  from: string; to: string; payload: '' | 'true' | 'false'; minSize: string; maxSize: string
}
