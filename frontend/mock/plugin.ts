// Dev-only mock backend (VITE_MOCK=1 npm run dev). Never part of the production bundle:
// it runs inside the Vite dev server as middleware and is excluded from `vite build`.
import type { Plugin } from 'vite'
import type { IncomingMessage, ServerResponse } from 'node:http'

type S = Record<string, any>
const APPS = [
  { name: 'Google Chrome', bundleId: 'com.google.Chrome', pid: 4121 }, { name: 'Slack', bundleId: 'com.tinyspeck.slackmacgap', pid: 5230 },
  { name: 'curl', bundleId: '', pid: 9911 }, { name: 'Spotify', bundleId: 'com.spotify.client', pid: 6120 }, { name: 'Code Helper', bundleId: 'com.microsoft.VSCode', pid: 7001 },
  { name: 'mDNSResponder', bundleId: '', pid: 310 },
]
const HOSTS = ['api.github.com', 'example.com', 'api.openai.com', 'cdn.jsdelivr.net', 'slack.com', 'spclient.wg.spotify.com', 'update.code.visualstudio.com', 'httpbin.org', 'apple.com', 'tracking.example.net']
let seq = 1
let rnd = 12345
const r = () => { rnd = (rnd * 1103515245 + 12345) & 0x7fffffff; return rnd / 0x7fffffff }
const pick = <T,>(a: T[]) => a[Math.floor(r() * a.length)]
const PATHS = ['/v1/users', '/v1/chat/completions', '/repos/foo/bar', '/assets/app.js', '/api/items?page=2&q=net%20mon', '/login', '/graphql', '/data.xml', '/img/logo.png', '/form']
const store: S[] = []
const bodies = new Map<string, { req?: Buffer; res?: Buffer; ct: string; rct: string }>()

function mk(ts: number): S {
  const id = String(seq).padStart(8, '0') + Math.floor(r() * 1e6).toString(36).toUpperCase()
  const app = pick(APPS), host = pick(HOSTS), kindR = r()
  const base: S = {
    id, seq: seq++, ts, source: 'https_proxy', app: app.name, bundleId: app.bundleId, pid: app.pid, confidence: r() < 0.8 ? 'exact' : r() < 0.5 ? 'correlated' : 'unknown',
    host, dstIP: `93.184.${Math.floor(r() * 255)}.${Math.floor(r() * 255)}`, srcIP: '192.168.1.20', srcPort: 50000 + Math.floor(r() * 9000), dstPort: 443, transport: 'tcp', iface: 'en0', dir: 'outbound',
    flowId: 'flow-' + (seq % 400), connectionId: 'conn-' + (seq % 400), bytesSent: 0, bytesRecv: 0, inspection: 'none',
  }
  if (kindR < 0.55) {
    const status = pick([200, 200, 200, 200, 201, 204, 301, 304, 400, 401, 404, 500, 503]), method = pick(['GET', 'GET', 'POST', 'PUT', 'DELETE'])
    const path = pick(PATHS), insp = r() < 0.7 ? 'decrypted' : r() < 0.5 ? 'plaintext' : 'rejected'
    const isJson = !path.includes('xml') && !path.includes('png') && !path.includes('form') && !path.includes('.js')
    const res = isJson ? Buffer.from(JSON.stringify({ id: seq, ok: true, items: [{ name: 'alpha', tags: ['a', 'b'] }, { name: 'beta', nested: { deep: [1, 2, 3], token: '[REDACTED]' } }], message: '<script>alert(1)</script>' })) : path.includes('xml') ? Buffer.from('<?xml version="1.0"?><root><item id="1">hello &amp; bye</item><item id="2"/></root>') : path.includes('png') ? Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3, 250, 251, 0x0d, 0x0a, ...Array.from({ length: 40 }, (_, i) => i * 5)]) : Buffer.from('function f(){ return "hi" } // js')
    const rct = isJson ? 'application/json' : path.includes('xml') ? 'application/xml' : path.includes('png') ? 'image/png' : path.includes('.js') ? 'application/javascript' : 'text/plain'
    const form = path === '/form'
    const req = method === 'GET' || method === 'DELETE' ? undefined : form ? Buffer.from('user=bob&pass=%5BREDACTED%5D&x=1+2') : Buffer.from(JSON.stringify({ prompt: 'hello', n: 3 }))
    Object.assign(base, {
      type: 'http_transaction', method, status, proto: pick(['HTTP/2', 'HTTP/1.1']), url: `${insp === 'plaintext' ? 'http' : 'https'}://${host}${path}`, contentType: rct,
      reqSize: req?.length ?? 0, respSize: res.length, bytesSent: (req?.length ?? 0) + 400, bytesRecv: res.length + 300, durMs: Math.round(r() * 800), hasPayload: insp !== 'rejected',
      inspection: insp, reason: insp === 'rejected' ? 'client_rejected_certificate' : insp === 'plaintext' ? 'plaintext_http' : '', viaProxy: true, basis: 'payload',
    })
    if (insp === 'plaintext') base.dstPort = 80
    bodies.set(id, { req, res, ct: form ? 'application/x-www-form-urlencoded' : 'application/json', rct })
  } else if (kindR < 0.8) {
    const reason = pick(['tls_not_intercepted', 'quic_encrypted', 'encrypted_client_hello', 'proxy_bypassed', 'unknown_encrypted_protocol'])
    Object.assign(base, { type: 'network_flow', source: 'packet_capture', proto: reason === 'quic_encrypted' ? 'QUIC' : 'TLS', transport: reason === 'quic_encrypted' ? 'udp' : 'tcp', url: host, bytesSent: Math.floor(r() * 50000), bytesRecv: Math.floor(r() * 5e6), durMs: Math.floor(r() * 20000), inspection: 'metadata_only', reason })
  } else if (kindR < 0.95) {
    Object.assign(base, { type: 'dns_query', source: 'packet_capture', proto: 'DNS', transport: 'udp', dstPort: 53, method: 'A', url: host, bytesSent: 60, bytesRecv: 120, durMs: Math.round(r() * 40), app: 'mDNSResponder', pid: 310 })
  } else Object.assign(base, { type: 'connection_close', source: 'packet_capture', proto: 'TCP', url: host, bytesSent: 1200, bytesRecv: 9000, durMs: 3000 })
  return base
}
const now = Date.now()
for (let i = 0; i < 6000; i++) store.push(mk(now - (6000 - i) * 1500))

function full(s: S): S {
  const b = bodies.get(s.id)
  const e: S = {
    id: s.id, seq: s.seq, schemaVersion: 1, sessionId: 'sess-live', flowId: s.flowId, connectionId: s.connectionId, timestamp: new Date(s.ts).toISOString(), eventType: s.type, captureSource: s.source,
    process: { pid: s.pid, uid: 501, name: s.app, appName: s.app, path: '/Applications/' + s.app + '.app/Contents/MacOS/' + s.app, bundleId: s.bundleId, attributionConfidence: s.confidence, attributionMethod: 'proc_pidfdinfo', codeSigning: { signed: true, teamId: 'EQHXZ8M8AV', identifier: s.bundleId } },
    network: { interface: s.iface, direction: s.dir, ipVersion: 4, sourceIP: s.srcIP, sourcePort: s.srcPort, destinationIP: s.dstIP, destinationPort: s.dstPort, hostname: s.host, hostnameSource: 'sni', transportProtocol: s.transport, applicationProtocol: s.proto, viaProxy: s.viaProxy },
    inspection: { payloadVisible: s.inspection === 'decrypted' || s.inspection === 'plaintext', decrypted: s.inspection === 'decrypted', truncated: false, reason: s.reason },
    durationMs: s.durMs, bytesSent: s.bytesSent, bytesReceived: s.bytesRecv, byteBasis: s.basis ?? 'wire',
    tls: s.dstPort === 443 ? { version: 'TLS 1.3', serverName: s.host, alpn: ['h2', 'http/1.1'], negotiatedAlpn: 'h2', cipherSuite: 'TLS_AES_128_GCM_SHA256', encryptedClientHello: s.reason === 'encrypted_client_hello', certificates: [{ subject: 'CN=' + s.host, issuer: 'CN=netmon CA', notBefore: new Date(now - 864e5).toISOString(), notAfter: new Date(now + 864e5 * 30).toISOString(), dnsNames: [s.host], sha256: 'ab12'.repeat(16) }] } : undefined,
  }
  if (s.type === 'http_transaction') {
    const u = new URL(s.url)
    const inl = (buf?: Buffer, ct?: string) => buf && buf.length ? (ct!.includes('png') ? { size: buf.length, storedSize: buf.length, encoding: 'binary', payloadRef: 'p' + s.id } : { size: buf.length, storedSize: buf.length, encoding: 'utf8', ...(buf.length < 100 ? { inline: buf.toString() } : { payloadRef: 'p' + s.id }), decodedFrom: ct!.includes('json') ? 'gzip' : undefined }) : undefined
    e.http = {
      method: s.method, url: s.url, scheme: u.protocol.slice(0, -1), host: s.host, port: s.dstPort, path: u.pathname, query: [...u.searchParams.entries()], protocolVersion: s.proto,
      request: { headers: { Host: [s.host], 'User-Agent': [s.app + '/1.0'], Authorization: ['[REDACTED]'], Accept: ['*/*'], ...(b?.req ? { 'Content-Type': [b.ct] } : {}) }, body: inl(b?.req, b?.ct), size: s.reqSize, contentType: b?.req ? b.ct : '' },
      response: { statusCode: s.status, status: 'OK', headers: { 'Content-Type': [s.contentType], 'Set-Cookie': ['[REDACTED]'], 'Cache-Control': ['no-store'] }, body: s.inspection === 'rejected' ? undefined : inl(b?.res, s.contentType), size: s.respSize, contentType: s.contentType },
    }
    if (s.inspection === 'rejected') e.inspection = { payloadVisible: false, decrypted: false, truncated: false, reason: 'client_rejected_certificate' }
  } else if (s.type === 'dns_query') e.dns = { transactionId: 4242, queryName: s.host, queryType: 'A', responseCode: 'NOERROR', answers: [{ name: s.host, type: 'A', ttl: 300, data: s.dstIP }], latencyMs: s.durMs, resolver: '192.168.1.1' }
  else e.flow = { startedAt: new Date(s.ts - s.durMs).toISOString(), packetsSent: 120, packetsReceived: 340, transportPayloadSent: s.bytesSent, transportPayloadReceived: s.bytesRecv, tcpState: 'ESTABLISHED' }
  return e
}

function match(s: S, q: URLSearchParams): boolean {
  const types = q.get('type')?.split(',') ?? ['http_transaction', 'network_flow', 'connection_close', 'dns_query', 'dns_response', 'websocket_message', 'capture_error']
  if (!types.includes(s.type)) return false
  const list = (k: string) => q.get(k)?.split(',').filter(Boolean)
  const app = list('app'); if (app && !app.includes(s.app)) return false
  const dom = list('domain'); if (dom && !dom.includes(s.host)) return false
  const ip = list('ip'); if (ip && !ip.includes(s.dstIP)) return false
  const m = list('method'); if (m && !m.includes(s.method)) return false
  const insp = list('inspection'); if (insp && !insp.includes(s.inspection)) return false
  const st = list('status'); if (st && !st.some((x) => (x.endsWith('xx') ? Math.floor(s.status / 100) === +x[0] : +x === s.status))) return false
  const pr = list('protocol'); if (pr && !pr.some((x) => x.toLowerCase() === String(s.proto).toLowerCase())) return false
  if (q.get('payload') === 'true' && !s.hasPayload) return false
  const fl = q.get('flow'); if (fl && s.flowId !== fl) return false
  const cn = q.get('conn'); if (cn && s.connectionId !== cn) return false
  const from = q.get('from'); if (from && s.ts < Date.parse(from)) return false
  const qq = q.get('q')?.toLowerCase()
  if (qq && !`${s.app} ${s.host} ${s.url} ${s.dstIP} ${s.method} ${s.status}`.toLowerCase().includes(qq)) return false
  return true
}

const send = (res: ServerResponse, code: number, body: unknown, type = 'application/json', extra: Record<string, string> = {}) => {
  res.writeHead(code, { 'Content-Type': type, ...extra })
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body))
}
const sum = (s: S) => s

function stats(): S {
  const http = store.filter((s) => s.type === 'http_transaction')
  const by = (key: (s: S) => string) => {
    const m = new Map<string, S>()
    for (const s of store) { const k = key(s); if (!k) continue; const x = m.get(k) ?? { name: k, bytes: 0, requests: 0, connections: 0 }; x.bytes += s.bytesSent + s.bytesRecv; x.requests += s.type === 'http_transaction' ? 1 : 0; x.connections++; m.set(k, x) }
    return [...m.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 10)
  }
  const series = []
  for (let t = now - 3600e3; t < Date.now(); t += 10e3) series.push({ t, bytesSent: Math.floor(r() * 5e4 * (1 + Math.sin(t / 3e5))), bytesRecv: Math.floor(r() * 4e5 * (1 + Math.cos(t / 2e5))), requests: 3, connections: 2 })
  const protos = new Map<string, S>(); for (const s of store) { const p = s.proto || s.transport; const x = protos.get(p) ?? { name: p, count: 0, bytes: 0 }; x.count++; x.bytes += s.bytesRecv; protos.set(p, x) }
  return {
    totals: { connections: 1523, httpRequests: http.length, activeConnections: 17, uniqueIPs: 212, uniqueDomains: 64, bytesSent: 12e6, bytesReceived: 340e6, payloadBytesSent: 3e6, payloadBytesReceived: 90e6, http2xx: 2000, http3xx: 200, http4xx: 180, http5xx: 90, httpErrorRate: 0.081, decryptedConnections: 800, encryptedConnections: 500, plaintextConnections: 70, dnsQueries: 400, events: store.length },
    bucketSec: 10, series, protocols: [...protos.values()].sort((a, b) => b.count - a.count), topApps: by((s) => s.app), topDomains: by((s) => s.host), topIPs: by((s) => s.dstIP),
    coverage: { packetsSeen: 1234567, packetsDropped: 12, eventsDropped: 0, storageErrors: 0, queueUtilization: 0.07, attributionExact: 900, attributionCorrelated: 250, attributionUnknown: 120, captureRunning: true, proxyRunning: true },
    limitations: [
      { code: 'cert_pinning', title: 'Certificate-pinned connections', description: 'Clients that reject the netmon certificate cannot be decrypted.', count: 41 },
      { code: 'quic', title: 'QUIC / HTTP/3', description: 'Encrypted UDP; only metadata is visible.', count: 120 },
      { code: 'encrypted_dns', title: 'Encrypted DNS (DoH/DoT)', description: 'Lookups over DoH/DoT are not readable.', count: 3 },
      { code: 'ech', title: 'Encrypted Client Hello', description: 'Server name is hidden in the TLS handshake.', count: 5 },
      { code: 'vpn', title: 'VPN traffic', description: 'Only the outer tunnel is visible on VPN interfaces.', count: 0 },
      { code: 'proxy_bypass', title: 'Apps bypassing the system proxy', description: 'Visible only as passive packet metadata.', count: 77 },
      { code: 'unknown_process', title: 'Unknown process attribution', description: 'Short-lived connections not matched to a process.', count: 120 },
    ],
  }
}

const sessions: S[] = [
  { id: 'sess-live', name: 'Live session', status: 'running', startedAt: now - 7200e3, durationSec: 7200, eventCount: 6000, sizeBytes: 48e6, active: true },
  { id: 'sess-old1', name: 'Debugging Slack', status: 'completed', startedAt: now - 86400e3, endedAt: now - 82800e3, durationSec: 3600, eventCount: 12000, sizeBytes: 90e6, active: false },
  { id: 'sess-old2', name: 'Crashed run', status: 'interrupted', startedAt: now - 3 * 86400e3, durationSec: 900, eventCount: 800, sizeBytes: 5e6, active: false },
]
let settings: S = {
  listen: '127.0.0.1:8080',
  capture: { enabled: true, interfaces: ['auto'], snaplen: 2048, promiscuous: false, bpfFilter: '', agentSocket: '', rawPackets: { enabled: false, maxFileMB: 100, maxFiles: 10 } },
  proxy: { enabled: true, listen: '127.0.0.1:8888', interceptHTTPS: false, excludeDomains: [], excludeProcesses: [], upstreamProxy: '', maxConcurrentConnections: 512, networkServices: [] },
  storage: { maxFileMB: 64, maxDiskMB: 4096, retentionDays: 14, compressCompleted: true, eventQueueSize: 20000, maxIndexEntries: 100000, inlineBodyMaxKB: 32 },
  payload: { maxRequestBodyKB: 1024, maxResponseBodyKB: 4096, maxDecompressedKB: 16384 },
  privacy: { redact: true, extraRedactKeys: [], unsafeCaptureUnredacted: false },
}
const state = { running: true, sysProxy: false, caExists: true, caTrusted: false }

function route(req: IncomingMessage, res: ServerResponse, url: URL, body: any) {
  const p = url.pathname, q = url.searchParams, m = req.method
  if (p === '/api/status') return send(res, 200, {
    version: 'mock', startedAt: now - 7200e3, uptimeSec: 7200, platform: { os: 'darwin', arch: 'arm64', macos: '15.0' }, dashboard: '127.0.0.1:8080',
    session: { id: 'sess-live', name: 'Live session', status: 'running', startedAt: now - 7200e3, eventCount: store.length },
    capture: { running: state.running, mode: state.running ? 'local' : 'off', interfaces: ['en0'], packetsSeen: 1234567, packetsDropped: 12, rawRecording: false, hint: 'MOCK DATA: this is the dev mock backend.' },
    proxy: { listening: true, addr: '127.0.0.1:8888', interceptHTTPS: settings.proxy.interceptHTTPS, systemProxyEnabled: state.sysProxy, services: ['Wi-Fi'], activeConnections: 3 },
    ca: { exists: state.caExists, trusted: state.caTrusted, fingerprint: 'AB:CD:12:34', notAfter: new Date(now + 365 * 864e5).toISOString() },
    pipeline: { queueLen: 120, queueCap: 20000, droppedEvents: 0, storageErrors: 0, writerQueueLen: 0, eventsTotal: store.length },
    privileges: { isRoot: false, bpfReadable: true, agentSocketPresent: false }, unsafeUnredacted: settings.privacy.unsafeCaptureUnredacted, redaction: settings.privacy.redact, csrf: 'x',
  })
  if (p === '/api/interfaces') return send(res, 200, [
    { name: 'en0', flags: ['up'], addresses: ['192.168.1.20'], up: true, loopback: false, vpn: false, selected: true, kind: 'wifi' },
    { name: 'lo0', flags: ['up', 'loopback'], addresses: ['127.0.0.1', '::1'], up: true, loopback: true, vpn: false, selected: true, kind: 'loopback' },
    { name: 'utun3', flags: ['up'], addresses: ['10.8.0.2'], up: true, loopback: false, vpn: true, selected: false, kind: 'vpn' },
    { name: 'en5', flags: [], addresses: [], up: false, loopback: false, vpn: false, selected: false, kind: 'ethernet' },
  ])
  if (p === '/api/events' && m === 'GET') {
    let rows = store.filter((s) => match(s, q))
    const sort = q.get('sort'), dir = q.get('dir')
    const keys: S = { ts: 'ts', bytesSent: 'bytesSent', bytesRecv: 'bytesRecv', durMs: 'durMs', status: 'status', app: 'app', host: 'host', dstPort: 'dstPort' }
    if (sort && keys[sort]) { const k = keys[sort]; rows = rows.sort((a, b) => (a[k] > b[k] ? 1 : a[k] < b[k] ? -1 : 0) * (dir === 'asc' ? 1 : -1)) } else rows = rows.reverse()
    if (q.get('order') === 'asc' && !sort) rows = rows.reverse()
    const limit = Math.min(1000, +(q.get('limit') ?? 200)), off = +(q.get('cursor') ?? 0)
    const page = rows.slice(off, off + limit)
    return send(res, 200, { events: page.map(sum), nextCursor: off + limit < rows.length ? String(off + limit) : '', total: rows.length, indexTruncated: false })
  }
  let mm: RegExpMatchArray | null
  if ((mm = p.match(/^\/api\/events\/([^/]+)\/payload$/))) {
    const b = [...bodies.entries()].find(([k]) => 'p' + k === mm![1] || k === mm![1])?.[1]
    const buf = q.get('part') === 'request' ? b?.req : b?.res
    if (!buf) return send(res, 404, { error: { code: 'not_found', message: 'no payload' } })
    return send(res, 200, buf, 'application/octet-stream', { 'Content-Disposition': 'attachment' })
  }
  if ((mm = p.match(/^\/api\/events\/([^/]+)$/)) && p !== '/api/events/stream') {
    const s = store.find((x) => x.id === mm![1]); return s ? send(res, 200, full(s)) : send(res, 404, { error: { code: 'not_found', message: 'event not found' } })
  }
  if (p === '/api/applications') {
    const m = new Map<string, S>()
    for (const s of store) { if (!s.app) continue; const a = m.get(s.app) ?? { key: s.app, name: s.app, bundleId: s.bundleId, path: '/Applications/' + s.app + '.app', pids: [s.pid], requests: 0, connections: 0, activeConnections: Math.floor(r() * 5), bytesSent: 0, bytesReceived: 0, domainSet: new Set(), protocols: {}, firstSeen: s.ts, lastSeen: s.ts, confidence: { exact: 0, correlated: 0, unknown: 0 } }; a.requests += s.type === 'http_transaction' ? 1 : 0; a.connections++; a.bytesSent += s.bytesSent; a.bytesReceived += s.bytesRecv; a.domainSet.add(s.host); a.protocols[s.proto || s.transport] = (a.protocols[s.proto || s.transport] ?? 0) + 1; a.lastSeen = s.ts; a.confidence[s.confidence]++; m.set(s.app, a) }
    return send(res, 200, [...m.values()].map(({ domainSet, ...a }) => ({ ...a, domains: [...domainSet].slice(0, 20), domainCount: domainSet.size })))
  }
  if (p === '/api/destinations') {
    const m = new Map<string, S>()
    for (const s of store) { const d = m.get(s.host) ?? { key: s.host, host: s.host, ips: new Set(), ports: new Set(), protocols: {}, apps: new Set(), firstSeen: s.ts, lastSeen: s.ts, connections: 0, requests: 0, bytesSent: 0, bytesReceived: 0 }; d.ips.add(s.dstIP); d.ports.add(s.dstPort); d.apps.add(s.app); d.protocols[s.proto || s.transport] = 1; d.connections++; d.requests += s.type === 'http_transaction' ? 1 : 0; d.bytesSent += s.bytesSent; d.bytesReceived += s.bytesRecv; d.lastSeen = s.ts; m.set(s.host, d) }
    return send(res, 200, [...m.values()].map((d) => ({ ...d, ips: [...d.ips].slice(0, 10), ports: [...d.ports], apps: [...d.apps] })))
  }
  if (p === '/api/connections') return send(res, 200, store.slice(-30).map((s) => ({ flowId: s.flowId + s.id, app: s.app, pid: s.pid, confidence: s.confidence, host: s.host, srcIP: s.srcIP, srcPort: s.srcPort, dstIP: s.dstIP, dstPort: s.dstPort, transport: s.transport, proto: s.proto, iface: s.iface, dir: s.dir, state: 'ESTABLISHED', startedAt: s.ts, lastSeen: Date.now() - Math.floor(r() * 9000), bytesSent: s.bytesSent, bytesRecv: s.bytesRecv, packets: 40, viaProxy: s.viaProxy })))
  if (p === '/api/statistics') return send(res, 200, stats())
  if (p === '/api/sessions' && m === 'GET') return send(res, 200, sessions)
  if (p === '/api/sessions' && m === 'POST') { const s = { id: 'sess-' + Date.now(), name: body?.name || 'New session', status: 'running', startedAt: Date.now(), durationSec: 0, eventCount: 0, sizeBytes: 0, active: true }; sessions.forEach((x) => { x.active = false; if (x.status === 'running') x.status = 'completed' }); sessions.push(s); return send(res, 200, s) }
  if ((mm = p.match(/^\/api\/sessions\/([^/]+)$/))) {
    const s = sessions.find((x) => x.id === mm![1]); if (!s) return send(res, 404, { error: { code: 'not_found', message: 'no such session' } })
    if (m === 'PATCH') { s.name = body.name; return send(res, 200, s) }
    if (m === 'DELETE') { if (s.active) return send(res, 409, { error: { code: 'conflict', message: 'cannot delete the active session' } }); sessions.splice(sessions.indexOf(s), 1); res.writeHead(204); return res.end() }
  }
  if (p === '/api/capture/start') { state.running = true; return send(res, 200, {}) }
  if (p === '/api/capture/stop') { state.running = false; return send(res, 200, {}) }
  if (p === '/api/proxy/enable') { state.sysProxy = true; return send(res, 200, {}) }
  if (p === '/api/proxy/disable') { state.sysProxy = false; return send(res, 200, {}) }
  if (p === '/api/ca/generate') { state.caExists = true; return send(res, 200, {}) }
  if (p === '/api/ca/install') { state.caTrusted = true; return send(res, 200, {}) }
  if (p === '/api/ca/uninstall') { state.caTrusted = false; return send(res, 200, {}) }
  if (p === '/api/ca/cert') return send(res, 200, '-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n', 'application/x-pem-file')
  if (p === '/api/settings' && m === 'GET') return send(res, 200, settings)
  if (p === '/api/settings' && m === 'PUT') { settings = body; return send(res, 200, { settings, restartRequired: body.listen !== '127.0.0.1:8080' ? ['listen'] : [] }) }
  if (p === '/api/export') return send(res, 200, store.slice(0, 50).map((s) => JSON.stringify(s)).join('\n'), 'application/octet-stream', { 'Content-Disposition': `attachment; filename="netmon-export.${body?.format ?? 'jsonl'}"` })
  return send(res, 404, { error: { code: 'not_found', message: 'mock: unknown endpoint ' + p } })
}

export function mockPlugin(): Plugin {
  return {
    name: 'netmon-mock-api',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (!req.url?.startsWith('/api/')) return next()
        const url = new URL(req.url, 'http://x')
        if (url.pathname === '/api/events/stream') {
          res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' })
          res.write(': hello\n\n')
          const q = url.searchParams
          const t = setInterval(() => {
            const n = 1 + Math.floor(r() * 4)
            for (let i = 0; i < n; i++) { const s = mk(Date.now()); store.push(s); if (match(s, q)) res.write(`event: event\nid: ${s.seq}\ndata: ${JSON.stringify(s)}\n\n`) }
          }, 400)
          req.on('close', () => clearInterval(t))
          return
        }
        const chunks: Buffer[] = []
        req.on('data', (c) => chunks.push(c))
        req.on('end', () => {
          let body: any
          try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined } catch { /* */ }
          try { route(req, res, url, body) } catch (e) { send(res, 500, { error: { code: 'internal', message: String(e) } }) }
        })
      })
    },
  }
}
