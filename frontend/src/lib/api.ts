import type {
  AppRow, Config, ConnRow, DestRow, EventsPage, NetEvent, NetInterface, SessionInfo, Statistics, Status,
} from '../types'

export class ApiError extends Error {
  status: number
  code: string
  details?: unknown
  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

type UnauthorizedHandler = () => void
let onUnauthorized: UnauthorizedHandler = () => {}
export const setUnauthorizedHandler = (h: UnauthorizedHandler) => { onUnauthorized = h }

function cookie(name: string): string {
  const m = document.cookie.split('; ').find((c) => c.startsWith(name + '='))
  return m ? decodeURIComponent(m.slice(name.length + 1)) : ''
}

async function parseError(res: Response): Promise<ApiError> {
  let code = 'http_' + res.status, message = res.statusText, details: unknown
  try {
    const j = await res.json()
    if (j?.error) { code = j.error.code ?? code; message = j.error.message ?? message; details = j.error.details }
  } catch { /* non-JSON error body */ }
  return new ApiError(res.status, code, message || `HTTP ${res.status}`, details)
}

async function raw(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = {}
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json'
    const t = cookie('netmon_csrf')
    if (t) headers['X-CSRF-Token'] = t
  }
  let res: Response
  try {
    res = await fetch(path, { method, headers, credentials: 'same-origin', signal, body: body === undefined ? undefined : JSON.stringify(body) })
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    throw new ApiError(0, 'network', 'Cannot reach the netmon backend. Is it running?')
  }
  if (res.status === 401) onUnauthorized()
  if (!res.ok) throw await parseError(res)
  return res
}

async function json<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await raw(method, path, body, signal)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

export type Params = Record<string, string | number | boolean | undefined | null | string[]>
export function qs(p: Params): string {
  const u = new URLSearchParams()
  for (const [k, v] of Object.entries(p)) {
    if (v === undefined || v === null || v === '') continue
    if (Array.isArray(v)) { if (v.length) u.set(k, v.join(',')) } else u.set(k, String(v))
  }
  const s = u.toString()
  return s ? '?' + s : ''
}

export const api = {
  status: (s?: AbortSignal) => json<Status>('GET', '/api/status', undefined, s),
  interfaces: () => json<NetInterface[]>('GET', '/api/interfaces'),
  events: (p: Params, s?: AbortSignal) => json<EventsPage>('GET', '/api/events' + qs(p), undefined, s),
  event: (id: string, session?: string) => json<NetEvent>('GET', `/api/events/${encodeURIComponent(id)}` + qs({ session })),
  payload: async (id: string, part: 'request' | 'response' | 'ws', session?: string): Promise<ArrayBuffer> =>
    (await raw('GET', `/api/events/${encodeURIComponent(id)}/payload` + qs({ part, session }))).arrayBuffer(),
  applications: (session?: string) => json<AppRow[]>('GET', '/api/applications' + qs({ session })),
  destinations: (session?: string) => json<DestRow[]>('GET', '/api/destinations' + qs({ session })),
  connections: (active = true, limit = 500) => json<ConnRow[]>('GET', '/api/connections' + qs({ active, limit })),
  statistics: (session?: string) => json<Statistics>('GET', '/api/statistics' + qs({ session })),
  sessions: () => json<SessionInfo[]>('GET', '/api/sessions'),
  startSession: (name?: string) => json<SessionInfo>('POST', '/api/sessions', name ? { name } : {}),
  renameSession: (id: string, name: string) => json<SessionInfo>('PATCH', `/api/sessions/${encodeURIComponent(id)}`, { name }),
  deleteSession: (id: string) => json<void>('DELETE', `/api/sessions/${encodeURIComponent(id)}`),
  captureStart: (name?: string) => json<Status>('POST', '/api/capture/start', name ? { name } : {}),
  captureStop: () => json<Status>('POST', '/api/capture/stop', {}),
  proxyEnable: () => json<unknown>('POST', '/api/proxy/enable', { confirm: true }),
  proxyDisable: () => json<unknown>('POST', '/api/proxy/disable', {}),
  httpsEnable: () => json<unknown>('POST', '/api/https/enable', {}),
  httpsDisable: () => json<unknown>('POST', '/api/https/disable', {}),
  caGenerate: () => json<unknown>('POST', '/api/ca/generate', {}),
  caInstall: () => json<unknown>('POST', '/api/ca/install', { confirm: true }),
  caUninstall: () => json<unknown>('POST', '/api/ca/uninstall', { confirm: true }),
  settings: () => json<Config>('GET', '/api/settings'),
  saveSettings: (c: Config) => json<{ settings: Config; restartRequired: string[] }>('PUT', '/api/settings', c),
  exportData: async (body: { session?: string; format: string; filter: Record<string, string> }) => {
    const res = await raw('POST', '/api/export', body)
    const cd = res.headers.get('Content-Disposition') ?? ''
    const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd)
    return { blob: await res.blob(), filename: m ? decodeURIComponent(m[1]) : `netmon-export.${body.format}` }
  },
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}
export const CA_CERT_URL = '/api/ca/cert'
