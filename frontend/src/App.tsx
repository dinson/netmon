import { AppProvider, ROUTES, useApp, type Route } from './lib/app'
import { TopBar } from './components/TopBar'
import { Banner } from './components/ui'
import Overview from './views/Overview'
import Traffic from './views/Traffic'
import Applications from './views/Applications'
import Destinations from './views/Destinations'
import Connections from './views/Connections'
import Sessions from './views/Sessions'
import Settings from './views/Settings'

const LABELS: Record<Route, string> = {
  overview: 'Overview', traffic: 'Traffic', applications: 'Applications', destinations: 'Destinations',
  connections: 'Connections', sessions: 'Sessions', settings: 'Settings',
}
const ICONS: Record<Route, string> = {
  overview: 'M3 13h4v8H3zM10 3h4v18h-4zM17 9h4v12h-4z', traffic: 'M3 6h18M3 12h18M3 18h18',
  applications: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', destinations: 'M12 2a10 10 0 100 20 10 10 0 000-20zM2 12h20M12 2c3 3 3 17 0 20M12 2c-3 3-3 17 0 20',
  connections: 'M5 12h14M15 8l4 4-4 4M9 8l-4 4 4 4', sessions: 'M12 7v5l3 3M12 3a9 9 0 100 18 9 9 0 000-18z',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19 12a7 7 0 00-.1-1.2l2-1.5-2-3.4-2.3 1a7 7 0 00-2-1.2L14 3h-4l-.6 2.7a7 7 0 00-2 1.2l-2.3-1-2 3.4 2 1.5A7 7 0 005 12c0 .4 0 .8.1 1.2l-2 1.5 2 3.4 2.3-1a7 7 0 002 1.2L10 21h4l.6-2.7a7 7 0 002-1.2l2.3 1 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z',
}

function Shell() {
  const { route, session, setSession, unauthorized, statusError, navigate } = useApp()
  return (
    <div className="flex h-full flex-col">
      <TopBar />
      {unauthorized && (
        <Banner kind="danger">Session expired or unauthorized. Run <code className="rounded bg-black/40 px-1">netmon open</code> to reopen the dashboard with a fresh token.</Banner>
      )}
      {!unauthorized && statusError && (
        <Banner kind="warn">Cannot reach the netmon backend: {statusError.message}. Retrying...</Banner>
      )}
      {session && (
        <div className="flex items-center gap-3 border-b border-amber-500/40 bg-amber-950/50 px-3 py-1.5 text-amber-100">
          <span>Viewing historical session <code className="rounded bg-black/40 px-1">{session}</code>. Live streaming is disabled.</span>
          <button className="rounded border border-amber-400/50 px-2 text-xs hover:bg-amber-900" onClick={() => setSession('')}>Return to live</button>
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <nav aria-label="Main" className="flex w-40 shrink-0 flex-col gap-0.5 border-r border-line bg-[#17171a] p-2">
          {ROUTES.map((r) => (
            <a key={r} href={`#/${r}${session ? '?session=' + encodeURIComponent(session) : ''}`} aria-current={route === r ? 'page' : undefined}
              onClick={() => navigate(r)}
              className={`flex items-center gap-2 rounded px-2 py-1.5 text-[13px] ${route === r ? 'bg-zinc-800 text-white' : 'text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-100'}`}>
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d={ICONS[r]} /></svg>
              {LABELS[r]}
            </a>
          ))}
        </nav>
        <main className="min-w-0 flex-1 overflow-hidden">
          {route === 'overview' && <div className="h-full overflow-auto"><Overview /></div>}
          {route === 'traffic' && <Traffic />}
          {route === 'applications' && <div className="h-full overflow-auto"><Applications /></div>}
          {route === 'destinations' && <div className="h-full overflow-auto"><Destinations /></div>}
          {route === 'connections' && <div className="h-full overflow-auto"><Connections /></div>}
          {route === 'sessions' && <div className="h-full overflow-auto"><Sessions /></div>}
          {route === 'settings' && <div className="h-full overflow-auto"><Settings /></div>}
        </main>
      </div>
    </div>
  )
}

export default function App() {
  return <AppProvider><Shell /></AppProvider>
}
