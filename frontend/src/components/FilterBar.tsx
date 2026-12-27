import { useEffect, useState } from 'react'
import type { Filters } from '../types'
import { activeFilterCount, emptyFilters, TIME_PRESETS } from '../lib/filters'
import { EVENT_TYPES, INSPECTION_LABELS } from '../lib/inspection'
import { useDebounced } from '../lib/hooks'
import { Button, cx, TagInput } from './ui'

type ArrKey = { [K in keyof Filters]: Filters[K] extends string[] ? K : never }[keyof Filters]

function Toggles({ label, options, values, onChange }: { label: string; options: string[]; values: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      <span className="w-20 shrink-0 text-xs text-zinc-500">{label}</span>
      {options.map((o) => {
        const on = values.includes(o)
        return (
          <button key={o} type="button" aria-pressed={on} onClick={() => onChange(on ? values.filter((x) => x !== o) : [...values, o])}
            className={cx('rounded-full border px-2 py-px text-xs', on ? 'border-blue-500 bg-blue-500/20 text-blue-100' : 'border-zinc-700 text-zinc-400 hover:border-zinc-500')}>{o}</button>
        )
      })}
    </div>
  )
}
function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="flex items-start gap-1"><span className="w-20 shrink-0 pt-1 text-xs text-zinc-500">{label}</span><div className="min-w-0 flex-1">{children}</div></div>
}

const toLocal = (ms: number) => { const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60000); return d.toISOString().slice(0, 16) }
const fromLocal = (v: string) => (v ? new Date(v).toISOString() : '')
const toLocalFromIso = (iso: string) => { if (!iso) return ''; const ms = Date.parse(iso); return Number.isNaN(ms) ? '' : toLocal(ms) }

export function FilterBar({ filters, onChange, appNames, domainNames }: { filters: Filters; onChange: (f: Filters) => void; appNames: string[]; domainNames: string[] }) {
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState(filters.q)
  const dq = useDebounced(q, 300)
  useEffect(() => { if (dq !== filters.q) onChange({ ...filters, q: dq }) /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [dq])
  useEffect(() => { setQ(filters.q) }, [filters.q])
  const set = <K extends keyof Filters>(k: K, v: Filters[K]) => onChange({ ...filters, [k]: v })
  const n = activeFilterCount(filters)

  const chips: { key: ArrKey; v: string }[] = []
  for (const k of ['app', 'domain', 'ip', 'cidr', 'url', 'method', 'status', 'protocol', 'port', 'iface', 'direction', 'contentType', 'inspection'] as ArrKey[])
    for (const v of filters[k]) chips.push({ key: k, v })

  return (
    <div className="border-b border-line bg-[#18181b]">
      <div className="flex items-center gap-2 px-2 py-1.5">
        <input aria-label="Search" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search app, host, URL, IP, method, status..."
          className="w-80 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-sm placeholder:text-zinc-600" />
        <Button size="sm" onClick={() => setOpen(!open)} aria-expanded={open}>Filters{n > 0 ? ` (${n})` : ''} {open ? '▴' : '▾'}</Button>
        <div className="flex gap-0.5" role="group" aria-label="Time range presets">
          {TIME_PRESETS.map((p) => <Button key={p.label} size="sm" variant="ghost" title={`Last ${p.label}`} onClick={() => onChange({ ...filters, from: new Date(Date.now() - p.ms).toISOString(), to: '' })}>{p.label}</Button>)}
          {(filters.from || filters.to) && <Button size="sm" variant="ghost" onClick={() => onChange({ ...filters, from: '', to: '' })}>all time</Button>}
        </div>
        {(() => {
          const on = filters.type.length === 1 && filters.type[0] === 'http_transaction'
          return (
            <Button size="sm" variant={on ? 'primary' : 'default'} aria-pressed={on}
              title="Show only HTTP/HTTPS requests with method and full URL (hides connection, DNS and TLS metadata rows)"
              onClick={() => onChange({ ...filters, type: on ? [] : ['http_transaction'] })}>API calls only</Button>
          )
        })()}
        {n > 0 && <Button size="sm" variant="ghost" onClick={() => onChange({ ...emptyFilters(), q: filters.q })}>Clear all</Button>}
      </div>
      {(chips.length > 0 || filters.from || filters.to) && (
        <div className="flex flex-wrap gap-1 px-2 pb-1.5">
          {chips.map((c) => (
            <span key={c.key + c.v} className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-px text-xs text-blue-100 ring-1 ring-inset ring-blue-500/40">
              <span className="text-blue-300/70">{c.key}:</span>{c.v}
              <button aria-label={`Remove ${c.key} ${c.v}`} onClick={() => set(c.key, filters[c.key].filter((x) => x !== c.v))}>×</button>
            </span>
          ))}
          {(filters.from || filters.to) && <span className="rounded bg-blue-500/15 px-1.5 py-px text-xs text-blue-100 ring-1 ring-inset ring-blue-500/40">time: {filters.from ? new Date(filters.from).toLocaleString() : '...'} → {filters.to ? new Date(filters.to).toLocaleString() : 'now'}</span>}
        </div>
      )}
      {open && (
        <div className="grid gap-x-6 gap-y-2 border-t border-line px-3 py-2 lg:grid-cols-2">
          <Row label="App"><TagInput id="f-app" values={filters.app} onChange={(v) => set('app', v)} placeholder="application name" suggestions={appNames} /></Row>
          <Row label="Domain"><TagInput id="f-dom" values={filters.domain} onChange={(v) => set('domain', v)} placeholder="example.com" suggestions={domainNames} /></Row>
          <Row label="IP"><TagInput values={filters.ip} onChange={(v) => set('ip', v)} placeholder="1.2.3.4" /></Row>
          <Row label="CIDR"><TagInput values={filters.cidr} onChange={(v) => set('cidr', v)} placeholder="10.0.0.0/8" /></Row>
          <Row label="URL"><TagInput values={filters.url} onChange={(v) => set('url', v)} placeholder="substring of URL" /></Row>
          <Row label="Port"><TagInput values={filters.port} onChange={(v) => set('port', v)} placeholder="443" /></Row>
          <Row label="Interface"><TagInput values={filters.iface} onChange={(v) => set('iface', v)} placeholder="en0" /></Row>
          <Row label="Content type"><TagInput values={filters.contentType} onChange={(v) => set('contentType', v)} placeholder="application/json" /></Row>
          <Toggles label="Method" options={['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT']} values={filters.method} onChange={(v) => set('method', v)} />
          <Toggles label="Status" options={['2xx', '3xx', '4xx', '5xx']} values={filters.status} onChange={(v) => set('status', v)} />
          <Toggles label="Protocol" options={['HTTP', 'HTTPS', 'TLS', 'QUIC', 'DNS', 'TCP', 'UDP', 'ICMP', 'WebSocket']} values={filters.protocol} onChange={(v) => set('protocol', v)} />
          <Toggles label="Direction" options={['outbound', 'inbound', 'local']} values={filters.direction} onChange={(v) => set('direction', v)} />
          <Toggles label="Inspection" options={Object.keys(INSPECTION_LABELS)} values={filters.inspection} onChange={(v) => set('inspection', v)} />
          <Toggles label="Event types" options={[...EVENT_TYPES]} values={filters.type} onChange={(v) => set('type', v)} />
          <Row label="From">
            <div className="flex items-center gap-2">
              <input type="datetime-local" aria-label="From" value={toLocalFromIso(filters.from)} onChange={(e) => set('from', fromLocal(e.target.value))} className="rounded border border-zinc-700 bg-zinc-950 px-1 py-0.5 text-xs" />
              <span className="text-xs text-zinc-500">to</span>
              <input type="datetime-local" aria-label="To" value={toLocalFromIso(filters.to)} onChange={(e) => set('to', fromLocal(e.target.value))} className="rounded border border-zinc-700 bg-zinc-950 px-1 py-0.5 text-xs" />
            </div>
          </Row>
          <Row label="Size / payload">
            <div className="flex items-center gap-2 text-xs">
              <input aria-label="Min size bytes" inputMode="numeric" placeholder="min bytes" value={filters.minSize} onChange={(e) => set('minSize', e.target.value.replace(/\D/g, ''))} className="w-24 rounded border border-zinc-700 bg-zinc-950 px-1 py-0.5" />
              <input aria-label="Max size bytes" inputMode="numeric" placeholder="max bytes" value={filters.maxSize} onChange={(e) => set('maxSize', e.target.value.replace(/\D/g, ''))} className="w-24 rounded border border-zinc-700 bg-zinc-950 px-1 py-0.5" />
              <select aria-label="Payload available" value={filters.payload} onChange={(e) => set('payload', e.target.value as Filters['payload'])} className="rounded border border-zinc-700 bg-zinc-950 px-1 py-0.5">
                <option value="">payload: any</option><option value="true">has payload</option><option value="false">no payload</option>
              </select>
            </div>
          </Row>
        </div>
      )}
    </div>
  )
}
