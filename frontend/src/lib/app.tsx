import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, setUnauthorizedHandler } from './api'
import { usePoll } from './hooks'
import type { Filters, Status } from '../types'

export const ROUTES = ['overview', 'traffic', 'applications', 'destinations', 'connections', 'sessions', 'settings'] as const
export type Route = (typeof ROUTES)[number]

interface Preset { filters: Partial<Filters>; nonce: number }

interface Ctx {
  route: Route
  session: string // '' = live/current
  status?: Status
  statusError?: Error
  unauthorized: boolean
  reloadStatus: () => void
  navigate: (r: Route, filters?: Partial<Filters>) => void
  setSession: (id: string) => void
  preset: Preset
  toast: (msg: string, kind?: 'ok' | 'err') => void
}
const AppCtx = createContext<Ctx>(null as unknown as Ctx)
export const useApp = () => useContext(AppCtx)

function parseHash(): { route: Route; session: string } {
  const h = location.hash.replace(/^#\/?/, '')
  const [path, query = ''] = h.split('?')
  const route = (ROUTES as readonly string[]).includes(path) ? (path as Route) : 'overview'
  return { route, session: new URLSearchParams(query).get('session') ?? '' }
}
function buildHash(route: Route, session: string) {
  return `#/${route}${session ? '?session=' + encodeURIComponent(session) : ''}`
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState(parseHash)
  const [unauthorized, setUnauthorized] = useState(false)
  const [preset, setPreset] = useState<Preset>({ filters: {}, nonce: 0 })
  const [toasts, setToasts] = useState<{ id: number; msg: string; kind: 'ok' | 'err' }[]>([])

  useEffect(() => {
    const on = () => setLoc(parseHash())
    window.addEventListener('hashchange', on)
    setUnauthorizedHandler(() => setUnauthorized(true))
    return () => window.removeEventListener('hashchange', on)
  }, [])

  const st = usePoll((s) => api.status(s), 2000, [])
  const navigate = useCallback((r: Route, filters?: Partial<Filters>) => {
    if (filters) setPreset((p) => ({ filters, nonce: p.nonce + 1 }))
    location.hash = buildHash(r, parseHash().session)
  }, [])
  const setSession = useCallback((id: string) => { location.hash = buildHash(parseHash().route, id) }, [])
  const toast = useCallback((msg: string, kind: 'ok' | 'err' = 'ok') => {
    const id = Date.now() + Math.random()
    setToasts((t) => [...t.slice(-3), { id, msg, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === 'err' ? 8000 : 3500)
  }, [])

  const value = useMemo<Ctx>(() => ({
    route: loc.route, session: loc.session, status: st.data, statusError: st.error, unauthorized,
    reloadStatus: st.reload, navigate, setSession, preset, toast,
  }), [loc, st.data, st.error, st.reload, unauthorized, navigate, setSession, preset, toast])

  return (
    <AppCtx.Provider value={value}>
      {children}
      <div className="fixed bottom-3 right-3 z-[100] flex flex-col gap-2" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`max-w-md rounded border px-3 py-2 text-sm shadow-lg ${t.kind === 'err' ? 'border-red-500/50 bg-red-950 text-red-100' : 'border-emerald-500/40 bg-zinc-900 text-zinc-100'}`}>
            {t.msg}
          </div>
        ))}
      </div>
    </AppCtx.Provider>
  )
}
