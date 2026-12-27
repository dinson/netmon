import { useState } from 'react'
import { api } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtAgo, fmtBytes, fmtNum } from '../lib/format'
import { usePoll } from '../lib/hooks'
import type { AppRow } from '../types'
import { SimpleTable, type Col } from '../components/SimpleTable'
import { Badge, Button, Card, ErrorBox } from '../components/ui'

const total = (a: AppRow) => a.confidence.exact + a.confidence.correlated + a.confidence.unknown
function ConfMix({ a }: { a: AppRow }) {
  const t = total(a) || 1
  return (
    <span className="inline-flex items-center gap-1" title={`exact ${a.confidence.exact}, correlated ${a.confidence.correlated}, unknown ${a.confidence.unknown}`}>
      <span className="flex h-2 w-16 overflow-hidden rounded bg-zinc-800">
        <span className="bg-emerald-500" style={{ width: `${(a.confidence.exact / t) * 100}%` }} /><span className="bg-sky-500" style={{ width: `${(a.confidence.correlated / t) * 100}%` }} /><span className="bg-zinc-500" style={{ width: `${(a.confidence.unknown / t) * 100}%` }} />
      </span>
      <span className="text-zinc-500">{Math.round((a.confidence.exact / t) * 100)}% exact</span>
    </span>
  )
}

export default function Applications() {
  const { session, navigate } = useApp()
  const { data, error } = usePoll(() => api.applications(session || undefined), session ? 0 : 3000, [session])
  const [sel, setSel] = useState<string>()
  const cur = data?.find((a) => a.key === sel)
  const cols: Col<AppRow>[] = [
    { id: 'name', header: 'Application', render: (a) => <span className="font-medium">{a.name || 'unknown'}</span>, sort: (a) => a.name.toLowerCase() },
    { id: 'pids', header: 'PIDs', render: (a) => a.pids.slice(0, 4).join(', ') + (a.pids.length > 4 ? ` +${a.pids.length - 4}` : ''), sort: (a) => a.pids.length, num: true },
    { id: 'req', header: 'Requests', render: (a) => fmtNum(a.requests), sort: (a) => a.requests, num: true },
    { id: 'act', header: 'Active conns', render: (a) => fmtNum(a.activeConnections), sort: (a) => a.activeConnections, num: true },
    { id: 'up', header: 'Uploaded', render: (a) => fmtBytes(a.bytesSent), sort: (a) => a.bytesSent, num: true },
    { id: 'down', header: 'Downloaded', render: (a) => fmtBytes(a.bytesReceived), sort: (a) => a.bytesReceived, num: true },
    { id: 'dom', header: 'Domains', render: (a) => fmtNum(a.domainCount), sort: (a) => a.domainCount, num: true },
    { id: 'proto', header: 'Protocols', render: (a) => Object.keys(a.protocols).join(', ') },
    { id: 'last', header: 'Last activity', render: (a) => fmtAgo(a.lastSeen), sort: (a) => a.lastSeen, num: true },
    { id: 'conf', header: 'Attribution', render: (a) => <ConfMix a={a} />, sort: (a) => a.confidence.exact / (total(a) || 1), num: true },
  ]
  return (
    <div className="flex h-full">
      <div className="min-w-0 flex-1 space-y-3 overflow-auto p-3">
        <h1 className="text-base font-semibold">Applications</h1>
        <ErrorBox error={error} />
        <SimpleTable rows={data ?? []} cols={cols} rowKey={(a) => a.key} search={(a) => a.name + ' ' + (a.bundleId ?? '')} initialSort={{ id: 'down', desc: true }} onRowClick={(a) => setSel(a.key)} selectedKey={sel} empty="No applications observed yet." />
      </div>
      {cur && (
        <aside className="w-96 shrink-0 space-y-3 overflow-auto border-l border-line bg-surface p-3">
          <div className="flex items-start justify-between"><div><div className="text-base font-semibold">{cur.name || 'unknown'}</div><div className="break-all text-xs text-zinc-500">{cur.bundleId} {cur.path}</div></div><Button size="sm" variant="ghost" onClick={() => setSel(undefined)} aria-label="Close">✕</Button></div>
          <Button variant="primary" onClick={() => navigate('traffic', { app: [cur.name] })}>View traffic</Button>
          <Card title={`Domains (${cur.domainCount})`}>
            <ul className="space-y-0.5 text-xs">{cur.domains.map((d) => <li key={d}><button className="text-sky-300 hover:underline" onClick={() => navigate('traffic', { app: [cur.name], domain: [d] })}>{d}</button></li>)}</ul>
            {cur.domainCount > cur.domains.length && <div className="mt-1 text-xs text-zinc-500">Top {cur.domains.length} shown.</div>}
          </Card>
          <Card title="Protocols"><div className="flex flex-wrap gap-1">{Object.entries(cur.protocols).map(([p, n]) => <Badge key={p}>{p || 'unknown'} · {fmtNum(n)}</Badge>)}</div></Card>
          <Card title="Process attribution"><ConfMix a={cur} /><div className="mt-1 text-xs text-zinc-500">PIDs: {cur.pids.join(', ')}</div></Card>
        </aside>
      )}
    </div>
  )
}
