import { useState } from 'react'
import { api } from '../lib/api'
import { fmtAgo, fmtBytes, fmtNum } from '../lib/format'
import { usePoll } from '../lib/hooks'
import type { ConnRow } from '../types'
import { SimpleTable, type Col } from '../components/SimpleTable'
import { Badge, ErrorBox } from '../components/ui'

export default function Connections() {
  const [active, setActive] = useState(true)
  const { data, error } = usePoll(() => api.connections(active), 2000, [active])
  const cols: Col<ConnRow>[] = [
    { id: 'app', header: 'Application', render: (c) => c.app || <span className="text-zinc-600">unknown</span>, sort: (c) => c.app ?? '' },
    { id: 'pid', header: 'PID', render: (c) => c.pid || '', sort: (c) => c.pid ?? 0, num: true },
    { id: 'dst', header: 'Destination', render: (c) => <span title={c.sni}>{c.host || c.sni || c.dstIP}</span>, sort: (c) => c.host ?? c.dstIP },
    { id: 'src', header: 'Source', render: (c) => <span className="font-mono text-zinc-400">{c.srcIP}:{c.srcPort}</span> },
    { id: 'dip', header: 'Dest IP:port', render: (c) => <span className="font-mono">{c.dstIP}:{c.dstPort}</span>, sort: (c) => c.dstIP },
    { id: 'proto', header: 'Protocol', render: (c) => `${c.proto || ''}${c.proto && c.transport ? ' / ' : ''}${c.transport}` },
    { id: 'dir', header: 'Dir', render: (c) => c.dir },
    { id: 'iface', header: 'Iface', render: (c) => c.iface },
    { id: 'state', header: 'State', render: (c) => <Badge>{c.state || '-'}</Badge>, sort: (c) => c.state ?? '' },
    { id: 'sent', header: 'Sent', render: (c) => fmtBytes(c.bytesSent), sort: (c) => c.bytesSent, num: true },
    { id: 'recv', header: 'Received', render: (c) => fmtBytes(c.bytesRecv), sort: (c) => c.bytesRecv, num: true },
    { id: 'pk', header: 'Packets', render: (c) => fmtNum(c.packets), sort: (c) => c.packets, num: true },
    { id: 'start', header: 'Started', render: (c) => fmtAgo(c.startedAt), sort: (c) => c.startedAt, num: true },
    { id: 'last', header: 'Last seen', render: (c) => fmtAgo(c.lastSeen), sort: (c) => c.lastSeen, num: true },
    { id: 'conf', header: 'Attribution', render: (c) => c.confidence ?? '' },
    { id: 'via', header: 'Proxy', render: (c) => (c.viaProxy ? 'via proxy' : '') },
  ]
  return (
    <div className="space-y-3 p-3">
      <div className="flex items-center gap-3">
        <h1 className="text-base font-semibold">Connections</h1>
        <label className="flex items-center gap-1 text-xs text-zinc-400"><input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} /> Active only</label>
        <span className="text-xs text-zinc-500">live: refreshes every 2s (current connection table, not a historical session)</span>
      </div>
      <ErrorBox error={error} />
      <SimpleTable rows={data ?? []} cols={cols} rowKey={(c) => c.flowId} search={(c) => [c.app, c.host, c.dstIP, c.srcIP, c.sni, c.proto].join(' ')} initialSort={{ id: 'recv', desc: true }} empty="No connections." />
    </div>
  )
}
