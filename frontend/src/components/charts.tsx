import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { fmtBytes, fmtCompact, fmtTime } from '../lib/format'
import type { Statistics } from '../types'

// Dark-surface categorical slots from the validated palette (blue, orange).
export const C_SENT = '#338ced'
export const C_RECV = '#e76624'
export const C_BAR = '#338ced'
const AXIS = '#9c9c9c'
const GRID = '#2e2e32'
const tooltipStyle = { background: '#202024', border: '1px solid #3a3a40', borderRadius: 6, fontSize: 12, color: '#efefef' }

export function TrafficChart({ series }: { series: Statistics['series'] }) {
  const data = series.map((s) => ({ ...s }))
  if (data.length === 0) return <div className="flex h-56 items-center justify-center text-zinc-500">No traffic buckets yet</div>
  return (
    <div className="h-56" role="img" aria-label="Bytes sent and received over time">
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 6, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke={GRID} vertical={false} />
          <XAxis dataKey="t" tickFormatter={(t: number) => fmtTime(t).slice(0, 5)} stroke={AXIS} tick={{ fill: AXIS, fontSize: 11 }} minTickGap={40} />
          <YAxis tickFormatter={(v: number) => fmtBytes(v)} stroke={AXIS} tick={{ fill: AXIS, fontSize: 11 }} width={62} />
          <Tooltip contentStyle={tooltipStyle} labelFormatter={(t) => fmtTime(Number(t))} formatter={(v) => fmtBytes(Number(v))} cursor={{ stroke: '#666' }} />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          <Area type="monotone" dataKey="bytesSent" name="Sent" stroke={C_SENT} fill={C_SENT} fillOpacity={0.18} strokeWidth={2} dot={false} isAnimationActive={false} />
          <Area type="monotone" dataKey="bytesRecv" name="Received" stroke={C_RECV} fill={C_RECV} fillOpacity={0.18} strokeWidth={2} dot={false} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function HBar({ data, valueKey, fmt = fmtCompact, label, onClick }: {
  data: { name: string }[]; valueKey: string; fmt?: (n: number) => string; label: string
  onClick?: (name: string) => void
}) {
  const rows = data.slice(0, 8)
  if (!rows.length) return <div className="flex h-24 items-center justify-center text-zinc-500">No data</div>
  return (
    <div style={{ height: rows.length * 26 + 16 }} role="img" aria-label={label}>
      <ResponsiveContainer>
        <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 56, left: 0, bottom: 0 }} barCategoryGap={4}>
          <XAxis type="number" hide />
          <YAxis type="category" dataKey="name" width={130} stroke={AXIS} tick={{ fill: '#d4d4d8', fontSize: 11 }} tickLine={false} axisLine={false}
            tickFormatter={(v: string) => (v.length > 20 ? v.slice(0, 19) + '…' : v)} />
          <Tooltip contentStyle={tooltipStyle} formatter={(v) => fmt(Number(v))} cursor={{ fill: '#ffffff10' }} />
          <Bar dataKey={valueKey} fill={C_BAR} radius={[0, 4, 4, 0]} isAnimationActive={false} cursor={onClick ? 'pointer' : undefined}
            onClick={onClick ? (d: unknown) => onClick((d as { name: string }).name) : undefined}
            label={{ position: 'right', fill: '#d4d4d8', fontSize: 11, formatter: (v: unknown) => fmt(Number(v)) }} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}
