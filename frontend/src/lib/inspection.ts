import type { InspectionLabel } from '../types'

export const INSPECTION_LABELS: Record<InspectionLabel, { text: string; cls: string; help: string }> = {
  decrypted: { text: 'Decrypted', cls: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40', help: 'HTTPS decrypted by the netmon proxy: headers and bodies are visible.' },
  plaintext: { text: 'Plaintext', cls: 'bg-sky-500/15 text-sky-300 ring-sky-500/40', help: 'Plain HTTP: fully visible.' },
  metadata_only: { text: 'Metadata only', cls: 'bg-amber-500/15 text-amber-300 ring-amber-500/40', help: 'Encrypted: only metadata (hosts, ports, sizes, timing) is visible.' },
  passthrough: { text: 'Passthrough', cls: 'bg-violet-500/15 text-violet-300 ring-violet-500/40', help: 'Tunnelled through the proxy without decryption.' },
  rejected: { text: 'Rejected', cls: 'bg-red-500/15 text-red-300 ring-red-500/40', help: 'The client refused the netmon certificate (likely certificate pinning).' },
  none: { text: 'n/a', cls: 'bg-zinc-500/10 text-zinc-400 ring-zinc-500/30', help: 'No payload concept for this event.' },
}

export const REASONS: Record<string, string> = {
  plaintext_http: 'Plain HTTP traffic; fully visible.',
  tls_not_intercepted: 'This is an encrypted TLS connection that was not intercepted. Only metadata (host, ports, sizes, timing) is available.',
  excluded_by_rule: 'The destination or process matches an exclusion rule, so HTTPS was tunnelled without decryption.',
  https_interception_disabled: 'HTTPS interception is turned off, so the connection was tunnelled without decryption. Enable it in Settings (requires a trusted CA).',
  ca_not_available: 'No usable netmon CA certificate is available, so HTTPS could not be decrypted.',
  client_rejected_certificate: 'The client rejected the netmon certificate. The application most likely uses certificate pinning and cannot be inspected.',
  quic_encrypted: 'QUIC / HTTP/3 is encrypted end-to-end and cannot be intercepted by the HTTP proxy. Only metadata is visible.',
  encrypted_client_hello: 'The TLS handshake uses Encrypted Client Hello (ECH), hiding the server name. The real destination may be unknown.',
  dns_over_tls: 'DNS over TLS (port 853): queries are encrypted and cannot be read.',
  dns_over_https_suspected: 'This looks like DNS over HTTPS; queries are hidden inside HTTPS traffic.',
  vpn_overlay: 'Traffic travels through a VPN/overlay interface; visibility is limited to the tunnel.',
  unknown_encrypted_protocol: 'An unknown encrypted protocol; only metadata is visible.',
  proxy_bypassed: 'The application bypassed the system proxy, so only passive packet metadata is available.',
  websocket_compressed: 'WebSocket messages are compressed (permessage-deflate) and were not decoded.',
  body_truncated: 'The body exceeded the configured capture limit and was truncated.',
  upstream_error: 'The upstream server could not be reached or returned a protocol error.',
}
export function reasonText(code?: string): string {
  if (!code) return ''
  return REASONS[code] ?? code.replace(/_/g, ' ')
}

export const EVENT_TYPES = [
  'http_transaction', 'network_flow', 'connection_close', 'connection_open', 'dns_query', 'dns_response',
  'tls_handshake', 'websocket_message', 'capture_error',
] as const
export const DEFAULT_TYPES = ['http_transaction', 'network_flow', 'connection_close', 'dns_query', 'dns_response', 'websocket_message', 'capture_error']
