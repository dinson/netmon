import type { Filters } from '../types'
import type { Params } from './api'
import { DEFAULT_TYPES } from './inspection'

export const emptyFilters = (): Filters => ({
  q: '', app: [], domain: [], ip: [], cidr: [], url: [], method: [], status: [], protocol: [], port: [], iface: [],
  direction: [], contentType: [], type: [...DEFAULT_TYPES], inspection: [], from: '', to: '', payload: '', minSize: '', maxSize: '',
})

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x))

export function filtersToParams(f: Filters): Params {
  const p: Params = {
    q: f.q.trim(), app: f.app, domain: f.domain, ip: f.ip, cidr: f.cidr, url: f.url, method: f.method, status: f.status,
    protocol: f.protocol, port: f.port, iface: f.iface, direction: f.direction, contentType: f.contentType,
    inspection: f.inspection, from: f.from, to: f.to, payload: f.payload, minSize: f.minSize, maxSize: f.maxSize,
  }
  // Only send `type` when it differs from the default so the server default applies otherwise.
  if (!sameSet(f.type, DEFAULT_TYPES)) p.type = f.type.length ? f.type : DEFAULT_TYPES
  return p
}

/** Number of active (non-default) filters, for a badge. */
export function activeFilterCount(f: Filters): number {
  let n = 0
  const e = emptyFilters()
  for (const k of Object.keys(e) as (keyof Filters)[]) {
    const a = f[k], b = e[k]
    if (Array.isArray(a) && Array.isArray(b)) { if (!sameSet(a, b)) n++ } else if (a !== b) n++
  }
  return n
}

export function filtersToExport(f: Filters): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(filtersToParams(f))) {
    if (v === undefined || v === null || v === '') continue
    const s = Array.isArray(v) ? v.join(',') : String(v)
    if (s) out[k] = s
  }
  return out
}

export const TIME_PRESETS: { label: string; ms: number }[] = [
  { label: '5m', ms: 5 * 60e3 }, { label: '15m', ms: 15 * 60e3 }, { label: '1h', ms: 3600e3 },
  { label: '6h', ms: 6 * 3600e3 }, { label: '24h', ms: 24 * 3600e3 },
]
