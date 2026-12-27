import { useMemo, useState } from 'react'
import { api } from '../lib/api'
import { fmtBytes, fmtDateTime, fmtDur, fmtTime } from '../lib/format'
import { usePoll } from '../lib/hooks'
import { EVENT_TYPES, reasonText } from '../lib/inspection'
import { highlight } from '../lib/highlight'
import type { Headers, NetEvent, Summary } from '../types'
import { BodyView, KVTable } from './BodyView'
import { Badge, Button, CopyButton, Empty, ErrorBox, InspectionBadge, KV, Spinner, StatusCode, Tabs } from './ui'

type Tab = 'overview' | 'reqh' | 'reqb' | 'resh' | 'resb' | 'query' | 'network' | 'tls' | 'process' | 'raw' | 'related' | 'dns' | 'msg'

function HeadersTable({ headers }: { headers?: Headers }) {
  const [f, setF] = useState('')
  const rows = useMemo(() => {
    const r: [string, string][] = []
    for (const [k, vs] of Object.entries(headers ?? {})) for (const v of vs) r.push([k, v])
    return r.filter(([k, v]) => !f || (k + v).toLowerCase().includes(f.toLowerCase()))
  }, [headers, f])
  if (!headers || Object.keys(headers).length === 0) return <Empty>No headers.</Empty>
  return (
    <div>
      <div className="flex items-center gap-2 border-b border-line p-2">
        <input aria-label="Filter headers" value={f} onChange={(e) => setF(e.target.value)} placeholder="Filter headers" className="w-48 rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-xs" />
        <CopyButton text={() => rows.map(([k, v]) => `${k}: ${v}`).join('\n')} label="Copy headers" />
      </div>
      <KVTable rows={rows} />
    </div>
  )
}

function shq(s: string) { return `'${s.replace(/'/g, `'\\''`)}'` }
function toCurl(e: NetEvent): string {
  const h = e.http
  if (!h) return ''
  const parts = [`curl -X ${h.method} ${shq(h.url)}`]
  for (const [k, vs] of Object.entries(h.request.headers ?? {})) for (const v of vs) {
    if (/^(content-length|host|connection|accept-encoding)$/i.test(k)) continue
    parts.push(`-H ${shq(`${k}: ${v}`)}`)
  }
  if (h.request.body?.inline) parts.push(`--data-raw ${shq(h.request.body.inline)}`)
  return parts.join(' \\\n  ')
}

function Raw({ e }: { e: NetEvent }) {
  const text = useMemo(() => JSON.stringify(e, null, 2), [e])
  const toks = useMemo(() => highlight(text, 'json'), [text])
  return (
    <div className="p-2">
      <div className="mb-2"><CopyButton text={text} /></div>
      <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-[1.45]">{toks.map(([c, t], i) => (c ? <span key={i} className={c}>{t}</span> : t))}</pre>
    </div>
  )
}

function Related({ e, session, onSelect, selectedId }: { e: NetEvent; session?: string; onSelect: (s: Summary) => void; selectedId: string }) {
  const { data, error, loading } = usePoll(() => api.events({
    flow: e.flowId || undefined, conn: e.flowId ? undefined : e.connectionId, session, limit: 200, order: 'asc', type: [...EVENT_TYPES],
  }), 0, [e.id])
  if (!e.flowId && !e.connectionId) return <Empty>This event has no flow or connection id to correlate on.</Empty>
  return (
    <div className="p-2">
      <ErrorBox error={error} />
      {loading && <Spinner />}
      {data && data.events.length === 0 && <Empty>No related events.</Empty>}
      <ul className="divide-y divide-line">
        {data?.events.map((s) => (
          <li key={s.id}>
            <button onClick={() => onSelect(s)} className={`flex w-full items-center gap-2 px-1 py-1 text-left text-xs hover:bg-zinc-800 ${s.id === selectedId ? 'bg-zinc-800' : ''}`}>
              <span className="font-mono text-zinc-500">{fmtTime(s.ts)}</span>
              <Badge>{s.type}</Badge>
              <span className="truncate">{s.method} {s.url || s.host}</span>
              <span className="ml-auto"><StatusCode status={s.status} /></span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function DetailPanel({ summary, session, onSelect, onClose }: { summary: Summary; session?: string; onSelect: (s: Summary) => void; onClose: () => void }) {
  const [tab, setTab] = useState<Tab>('overview')
  const { data: e, error, loading } = usePoll(() => api.event(summary.id, session), 0, [summary.id, session])
  const h = e?.http
  const isHTTP = !!h
  const ins = e?.inspection
  const reason = ins?.reason ?? summary.reason

  const tabs: { id: Tab; label: string; hidden?: boolean }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'dns', label: 'DNS', hidden: !e?.dns },
    { id: 'reqh', label: 'Request headers', hidden: !isHTTP },
    { id: 'reqb', label: 'Request body', hidden: !isHTTP },
    { id: 'resh', label: 'Response headers', hidden: !isHTTP },
    { id: 'resb', label: 'Response body', hidden: !isHTTP },
    { id: 'query', label: 'Query', hidden: !isHTTP },
    { id: 'msg', label: 'Message', hidden: !e?.websocket },
    { id: 'network', label: 'Network' },
    { id: 'tls', label: 'TLS' },
    { id: 'process', label: 'Process' },
    { id: 'raw', label: 'Raw JSON' },
    { id: 'related', label: 'Related' },
  ]
  const active = tabs.find((t) => t.id === tab && !t.hidden) ? tab : 'overview'

  return (
    <div className="flex h-full min-h-0 flex-col bg-surface">
      <div className="flex items-center gap-2 border-b border-line px-3 py-1.5">
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-xs" title={summary.url}>{summary.method} {summary.url || summary.host}</div>
          <div className="flex items-center gap-2 text-xs text-zinc-500">{summary.app ?? 'unknown app'} · <StatusCode status={summary.status} /> · <InspectionBadge label={summary.inspection} reason={summary.reason} /></div>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose} aria-label="Close detail panel">✕</Button>
      </div>
      <Tabs tabs={tabs} value={active} onChange={setTab} />
      <div className="min-h-0 flex-1 overflow-auto">
        {loading && !e && <div className="p-3"><Spinner /></div>}
        <div className="p-0"><ErrorBox error={error} /></div>
        {e && active === 'overview' && (
          <div className="space-y-3 p-3">
            {reason && !ins?.payloadVisible && (
              <div className="rounded border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-amber-100">
                <div className="font-medium">Why is the payload not visible?</div>
                <div className="text-sm">{reasonText(reason)}</div>
              </div>
            )}
            {reason && ins?.payloadVisible && <div className="text-xs text-zinc-400">Note: {reasonText(reason)}</div>}
            <KV rows={[
              ['Event', `${e.eventType} (${e.captureSource})`],
              ['Time', `${fmtDateTime(e.timestamp)}.${String(new Date(e.timestamp).getMilliseconds()).padStart(3, '0')}`],
              ['Application', e.process ? `${e.process.appName || e.process.name} (pid ${e.process.pid}) · ${e.process.attributionConfidence}` : 'unknown'],
              ['URL', h?.url],
              ['Method', h?.method],
              ['Status', h?.response ? `${h.response.statusCode} ${h.response.status ?? ''}` : undefined],
              ['HTTP version', h?.protocolVersion],
              ['Host', e.network?.hostname],
              ['Destination', e.network?.destinationIP ? `${e.network.destinationIP}:${e.network.destinationPort ?? ''}` : undefined],
              ['Protocol', [e.network?.transportProtocol, e.network?.applicationProtocol].filter(Boolean).join(' / ')],
              ['Duration', fmtDur(e.durationMs)],
              ['Sent', `${fmtBytes(e.bytesSent)} (${e.byteBasis ?? 'n/a'})`],
              ['Received', fmtBytes(e.bytesReceived)],
              ['Via proxy', e.network?.viaProxy ? 'yes' : undefined],
              ['Session', e.sessionId],
              ['Flow ID', e.flowId], ['Connection ID', e.connectionId], ['Event ID', e.id],
            ]} />
            {ins && (
              <div className="flex flex-wrap items-center gap-1.5">
                <InspectionBadge label={summary.inspection} reason={reason} />
                {ins.decrypted && <Badge>decrypted</Badge>}{ins.truncated && <Badge cls="bg-amber-500/15 text-amber-300 ring-amber-500/40">truncated</Badge>}
                {ins.limitations?.map((l) => <Badge key={l} title={reasonText(l)}>{l}</Badge>)}
              </div>
            )}
            {e.error && <div className="rounded border border-red-500/40 bg-red-950/40 px-3 py-2 text-red-100">{e.error.component}: {e.error.message}{e.error.fatal ? ' (fatal)' : ''}</div>}
            {e.flow && <KV rows={[
              ['Flow started', fmtDateTime(e.flow.startedAt)], ['Flow ended', e.flow.endedAt ? fmtDateTime(e.flow.endedAt) : undefined],
              ['Packets sent/recv', `${e.flow.packetsSent} / ${e.flow.packetsReceived}`],
              ['Transport payload', `${fmtBytes(e.flow.transportPayloadSent)} / ${fmtBytes(e.flow.transportPayloadReceived)}`],
              ['TCP state', e.flow.tcpState], ['Close reason', e.flow.closeReason], ['User agent', e.flow.userAgent], ['QUIC version', e.flow.quicVersion],
              ['WebSocket', e.flow.webSocket ? 'yes' : undefined],
            ]} />}
            {isHTTP && <CopyButton text={() => toCurl(e)} label="Copy as cURL" />}
          </div>
        )}
        {e && active === 'dns' && e.dns && (
          <div className="space-y-3 p-3">
            <KV rows={[['Query', e.dns.queryName], ['Type', e.dns.queryType], ['Response code', e.dns.responseCode], ['Resolver', e.dns.resolver], ['Latency', e.dns.latencyMs ? fmtDur(e.dns.latencyMs) : undefined], ['Unanswered', e.dns.unanswered ? 'yes' : undefined], ['Transaction', String(e.dns.transactionId)]]} />
            {e.dns.answers?.length ? <KVTable rows={e.dns.answers.map((a) => [`${a.name} ${a.type} (ttl ${a.ttl})`, a.data])} /> : <div className="text-zinc-500">No answers.</div>}
          </div>
        )}
        {e && active === 'reqh' && <HeadersTable headers={h?.request.headers} />}
        {e && active === 'resh' && (h?.response ? <HeadersTable headers={h.response.headers} /> : <Empty>No response was received.</Empty>)}
        {e && active === 'reqb' && h && <div className="h-full"><BodyView eventId={e.id} part="request" body={h.request.body} contentType={h.request.contentType || h.request.headers?.['Content-Type']?.[0]} session={session} reason={reason} emptyHint="This request has no body." /></div>}
        {e && active === 'resb' && h && (h.response ? <div className="h-full"><BodyView eventId={e.id} part="response" body={h.response.body} contentType={h.response.contentType || h.response.headers?.['Content-Type']?.[0]} session={session} reason={reason} emptyHint="This response has no body." /></div> : <Empty>No response was received.</Empty>)}
        {e && active === 'msg' && e.websocket && (
          <div className="h-full">
            <div className="flex gap-2 border-b border-line px-3 py-1 text-xs text-zinc-400">{e.websocket.direction} · {e.websocket.opcode} · {fmtBytes(e.websocket.size)} {e.websocket.compressed && <Badge>compressed</Badge>}</div>
            <BodyView eventId={e.id} part="ws" contentType={e.websocket.binary ? 'application/octet-stream' : ''} session={session} reason={reason}
              body={{ size: e.websocket.size, storedSize: e.websocket.size, truncated: e.websocket.truncated, inline: e.websocket.text, payloadRef: e.websocket.payloadRef, encoding: e.websocket.binary ? 'binary' : 'utf8' }} />
          </div>
        )}
        {e && active === 'query' && h && (h.query?.length ? <KVTable rows={h.query} /> : <Empty>No query parameters.</Empty>)}
        {e && active === 'network' && (e.network ? <div className="p-3"><KV rows={[
          ['Interface', e.network.interface], ['Direction', e.network.direction], ['IP version', e.network.ipVersion ? `IPv${e.network.ipVersion}` : undefined],
          ['Source', e.network.sourceIP ? `${e.network.sourceIP}:${e.network.sourcePort ?? ''}` : undefined],
          ['Destination', e.network.destinationIP ? `${e.network.destinationIP}:${e.network.destinationPort ?? ''}` : undefined],
          ['Hostname', e.network.hostname], ['Hostname source', e.network.hostnameSource], ['Source hostname', e.network.sourceHostname],
          ['Transport', e.network.transportProtocol], ['Application protocol', e.network.applicationProtocol], ['Via proxy', e.network.viaProxy ? 'yes' : 'no'],
        ]} /></div> : <Empty>No network information.</Empty>)}
        {e && active === 'tls' && (e.tls ? <div className="space-y-3 p-3">
          <KV rows={[['Version', e.tls.version], ['Server name (SNI)', e.tls.serverName], ['ALPN offered', e.tls.alpn?.join(', ')], ['ALPN negotiated', e.tls.negotiatedAlpn], ['Cipher suite', e.tls.cipherSuite], ['Encrypted Client Hello', e.tls.encryptedClientHello ? 'yes (server name hidden)' : undefined], ['Note', e.tls.certificateNote]]} />
          {e.tls.certificates?.map((c) => <div key={c.sha256} className="rounded border border-line p-2"><KV rows={[['Subject', c.subject], ['Issuer', c.issuer], ['Valid from', fmtDateTime(c.notBefore)], ['Valid until', fmtDateTime(c.notAfter)], ['DNS names', c.dnsNames?.join(', ')], ['SHA-256', c.sha256]]} /></div>)}
        </div> : <Empty>No TLS information for this event.</Empty>)}
        {e && active === 'process' && (e.process ? <div className="p-3"><KV rows={[
          ['Name', e.process.appName || e.process.name], ['Process', e.process.name], ['PID', String(e.process.pid)], ['PPID', e.process.ppid ? String(e.process.ppid) : undefined], ['UID', String(e.process.uid)],
          ['Path', e.process.path], ['App path', e.process.appPath], ['Bundle ID', e.process.bundleId],
          ['Attribution', `${e.process.attributionConfidence}${e.process.attributionMethod ? ' via ' + e.process.attributionMethod : ''}`],
          ['Code signing', e.process.codeSigning ? (e.process.codeSigning.signed ? `signed${e.process.codeSigning.platformBinary ? ' (Apple platform binary)' : ''}` : 'unsigned') : undefined],
          ['Signing identifier', e.process.codeSigning?.identifier], ['Team ID', e.process.codeSigning?.teamId], ['Authority', e.process.codeSigning?.authority],
        ]} />
          {e.process.attributionConfidence !== 'exact' && <p className="mt-3 text-xs text-amber-300">Attribution is {e.process.attributionConfidence}: the process was matched heuristically and could be wrong.</p>}
        </div> : <Empty>Process unknown. The connection could not be attributed to a local process (it may have closed too quickly, or belongs to another user).</Empty>)}
        {e && active === 'raw' && <Raw e={e} />}
        {e && active === 'related' && <Related e={e} session={session} selectedId={summary.id} onSelect={onSelect} />}
      </div>
    </div>
  )
}
