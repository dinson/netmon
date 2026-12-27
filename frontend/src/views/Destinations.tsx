import { useState } from 'react'
import { api } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtAgo, fmtBytes, fmtDateTime, fmtNum } from '../lib/format'
import { usePoll } from '../lib/hooks'
import type { DestRow } from '../types'
import { SimpleTable, type Col } from '../components/SimpleTable'
import { Badge, Button, Card, ErrorBox } from '../components/ui'

export default function Destinations() {
  const { session, navigate } = useApp()
  const { data, error } = usePoll(() => api.destinations(session || undefined), session ? 0 : 3000, [session])
  const [sel, setSel] = useState<string>()
  const cur = data?.find((d) => d.key === sel)
  const cols: Col<DestRow>[] = [
    { id: 'host', header: 'Domain', render: (d) => d.host || <span className="text-zinc-500">(no hostname)</span>, sort: (d) => d.host.toLowerCase() },
    { id: 'ips', header: 'IPs', render: (d) => <span className="font-mono">{d.ips.slice(0, 2).join(', ')}{d.ips.length > 2 ? ` +${d.ips.length - 2}` : ''}</span> },
    { id: 'ports', header: 'Ports', render: (d) => d.ports.join(', ') },
    { id: 'proto', header: 'Protocols', render: (d) => Object.keys(d.protocols).join(', ') },
    { id: 'apps', header: 'Apps', render: (d) => d.apps.slice(0, 3).join(', ') + (d.apps.length > 3 ? ` +${d.apps.length - 3}` : '') },
    { id: 'first', header: 'First seen', render: (d) => fmtDateTime(d.firstSeen), sort: (d) => d.firstSeen },
    { id: 'last', header: 'Last seen', render: (d) => fmtAgo(d.lastSeen), sort: (d) => d.lastSeen, num: true },
    { id: 'conn', header: 'Conns', render: (d) => fmtNum(d.connections), sort: (d) => d.connections, num: true },
    { id: 'req', header: 'Requests', render: (d) => fmtNum(d.requests), sort: (d) => d.requests, num: true },
    { id: 'sent', header: 'Sent', render: (d) => fmtBytes(d.bytesSent), sort: (d) => d.bytesSent, num: true },
    { id: 'recv', header: 'Received', render: (d) => fmtBytes(d.bytesReceived), sort: (d) => d.bytesReceived, num: true },
  ]
  return (
    <div className="flex h-full">
      <div className="min-w-0 flex-1 space-y-3 overflow-auto p-3">
        <h1 className="text-base font-semibold">Destinations</h1>
        <ErrorBox error={error} />
        <SimpleTable rows={data ?? []} cols={cols} rowKey={(d) => d.key} search={(d) => d.host + ' ' + d.ips.join(' ') + ' ' + d.apps.join(' ')} initialSort={{ id: 'recv', desc: true }} onRowClick={(d) => setSel(d.key)} selectedKey={sel} empty="No destinations observed yet." />
      </div>
      {cur && (
        <aside className="w-96 shrink-0 space-y-3 overflow-auto border-l border-line bg-surface p-3">
          <div className="flex items-start justify-between"><div className="break-all text-base font-semibold">{cur.host || cur.ips[0]}</div><Button size="sm" variant="ghost" onClick={() => setSel(undefined)} aria-label="Close">✕</Button></div>
          <div className="flex flex-wrap gap-2">
            {cur.host && <Button variant="primary" onClick={() => navigate('traffic', { domain: [cur.host] })}>Traffic for domain</Button>}
            {cur.ips.length > 0 && <Button onClick={() => navigate('traffic', { ip: cur.ips })}>Traffic for IPs</Button>}
          </div>
          <Card title="IP addresses"><ul className="space-y-0.5 font-mono text-xs">{cur.ips.map((ip) => <li key={ip}><button className="text-sky-300 hover:underline" onClick={() => navigate('traffic', { ip: [ip] })}>{ip}</button></li>)}</ul></Card>
          <Card title="Applications"><div className="flex flex-wrap gap-1">{cur.apps.map((a) => <button key={a} onClick={() => navigate('traffic', { app: [a], ...(cur.host ? { domain: [cur.host] } : {}) })}><Badge cls="bg-zinc-800 text-sky-300 ring-zinc-600">{a}</Badge></button>)}</div></Card>
          <Card title="Protocols and ports"><div className="flex flex-wrap gap-1">{Object.entries(cur.protocols).map(([p, n]) => <Badge key={p}>{p || 'unknown'} · {fmtNum(n)}</Badge>)}</div><div className="mt-2 text-xs text-zinc-400">Ports: {cur.ports.join(', ')}</div></Card>
        </aside>
      )}
    </div>
  )
}
