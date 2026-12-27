import { createColumnHelper } from '@tanstack/react-table'
import type { Summary } from '../types'
import { fmtBytes, fmtDur, fmtTime } from '../lib/format'
import { InspectionBadge, StatusCode } from '../components/ui'

const h = createColumnHelper<Summary>()

const dest = (s: Summary) => s.url || s.host || s.dstIP || ''

export function createColumnDef() {
  return [
    h.accessor('ts', { id: 'ts', header: 'Time', size: 112, cell: (c) => <span className="font-mono text-zinc-400">{fmtTime(c.getValue())}</span>, sortDescFirst: true }),
    h.accessor((s) => s.app ?? '', { id: 'app', header: 'Application', size: 130, cell: (c) => c.getValue() || <span className="text-zinc-600" title="Process could not be attributed">unknown</span> }),
    h.accessor((s) => s.pid ?? 0, { id: 'pid', header: 'PID', size: 60, meta: { num: true }, enableSorting: true, cell: (c) => c.getValue() || '' }),
    h.accessor((s) => s.dir ?? '', { id: 'dir', header: 'Dir', size: 66, cell: (c) => <span className="text-zinc-400">{c.getValue()}</span> }),
    h.accessor((s) => s.method ?? '', { id: 'method', header: 'Method', size: 70, cell: (c) => <span className="font-mono">{c.getValue()}</span> }),
    h.accessor(dest, { id: 'dest', header: 'Destination', size: 300, meta: { grow: true }, cell: (c) => <span title={c.getValue()}>{c.getValue()}</span> }),
    h.accessor((s) => s.dstIP ?? '', { id: 'dip', header: 'Dest IP', size: 112, cell: (c) => <span className="font-mono text-zinc-400">{c.getValue()}</span> }),
    h.accessor((s) => s.dstPort ?? 0, { id: 'dport', header: 'Port', size: 56, meta: { num: true }, cell: (c) => c.getValue() || '' }),
    h.accessor((s) => s.proto || s.transport || '', { id: 'proto', header: 'Protocol', size: 80 }),
    h.accessor((s) => s.status ?? 0, { id: 'status', header: 'Status', size: 62, meta: { num: true }, cell: (c) => <StatusCode status={c.getValue()} /> }),
    h.accessor((s) => s.bytesSent, { id: 'sent', header: 'Sent', size: 80, meta: { num: true }, cell: (c) => fmtBytes(c.getValue()) }),
    h.accessor((s) => s.bytesRecv, { id: 'recv', header: 'Received', size: 84, meta: { num: true }, cell: (c) => fmtBytes(c.getValue()) }),
    h.accessor((s) => s.durMs ?? 0, { id: 'dur', header: 'Duration', size: 80, meta: { num: true }, cell: (c) => <span className="text-zinc-400">{fmtDur(c.getValue())}</span> }),
    h.accessor('inspection', { id: 'inspection', header: 'Inspection', size: 112, cell: (c) => <InspectionBadge label={c.getValue()} reason={c.row.original.reason} /> }),
    h.accessor('type', { id: 'type', header: 'Type', size: 120, cell: (c) => <span className="text-zinc-400">{c.getValue()}</span> }),
    h.accessor('source', { id: 'source', header: 'Source', size: 110, cell: (c) => <span className="text-zinc-400">{c.getValue()}</span> }),
    h.accessor((s) => s.iface ?? '', { id: 'iface', header: 'Interface', size: 76 }),
  ]
}
