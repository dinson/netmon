import { useState } from 'react'
import { osText } from '../lib/platform'
import { api } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtPct } from '../lib/format'
import { Button, cx } from './ui'

function Pill({ ok, warn, children, title }: { ok?: boolean; warn?: boolean; children: React.ReactNode; title?: string }) {
  const c = ok ? 'text-emerald-300 ring-emerald-500/40 bg-emerald-500/10' : warn ? 'text-amber-300 ring-amber-500/40 bg-amber-500/10' : 'text-zinc-400 ring-zinc-600/50 bg-zinc-800/50'
  return (
    <span title={title} className={cx('inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs ring-1 ring-inset', c)}>
      <span className={cx('h-1.5 w-1.5 rounded-full', ok ? 'bg-emerald-400' : warn ? 'bg-amber-400' : 'bg-zinc-500')} />{children}
    </span>
  )
}

export function TopBar() {
  const { status, reloadStatus, toast } = useApp()
  const [busy, setBusy] = useState(false)
  const os = osText(status?.platform.os)
  const running = status?.capture.running
  const q = status ? status.pipeline.queueLen / Math.max(1, status.pipeline.queueCap) : 0
  const drops = status?.pipeline.droppedEvents ?? 0
  const toggle = async () => {
    setBusy(true)
    try { if (running) await api.captureStop(); else await api.captureStart(); reloadStatus() }
    catch (e) { toast((e as Error).message, 'err') } finally { setBusy(false) }
  }
  return (
    <header className="flex h-11 shrink-0 items-center gap-3 border-b border-line bg-[#1a1a1d] px-3">
      <div className="flex items-center gap-2 font-semibold tracking-tight">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" strokeWidth="2.2" aria-hidden><circle cx="12" cy="12" r="9" /><path d="M3 12h4l2-5 4 10 2-5h6" /></svg>
        netmon
      </div>
      {status ? (
        <>
          <Pill ok={running} title={status.capture.error ?? ''} warn={!!status.capture.error}>
            Capture {running ? 'running' : 'stopped'} <span className="text-zinc-500">({status.capture.mode})</span>
          </Pill>
          <Button size="sm" variant={running ? 'default' : 'primary'} disabled={busy} onClick={toggle}>{running ? 'Stop capture' : 'Start capture'}</Button>
          <span className="truncate text-xs text-zinc-400" title="Current session">
            Session: <span className="text-zinc-200">{status.session?.name ?? 'none'}</span>
            {status.session && <span className="text-zinc-500"> · {status.session.eventCount.toLocaleString()} events</span>}
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Pill ok={q < 0.5 && drops === 0} warn={q >= 0.5 || drops > 0} title={`Event queue ${status.pipeline.queueLen}/${status.pipeline.queueCap}; ${drops} dropped events; ${status.pipeline.storageErrors} storage errors`}>
              Queue {fmtPct(q, 0)}{drops > 0 && <b className="text-amber-200"> · {drops.toLocaleString()} dropped</b>}
            </Pill>
            <Pill ok={status.proxy.listening && status.proxy.systemProxyEnabled} warn={status.proxy.listening && !status.proxy.systemProxyEnabled}
              title={status.proxy.systemProxyEnabled ? `System proxy points to ${status.proxy.addr}` : `Proxy ${status.proxy.listening ? 'listening on ' + status.proxy.addr + ' but not set as the ' + os.name + ' system proxy' : 'not listening'}`}>
              Proxy {status.proxy.listening ? (status.proxy.systemProxyEnabled ? 'on' : 'idle') : 'off'}
            </Pill>
            <Pill ok={status.proxy.interceptHTTPS && status.ca.trusted} warn={status.proxy.interceptHTTPS && !status.ca.trusted}
              title={status.ca.trusted ? 'CA trusted' : 'CA not trusted by ' + os.name}>
              HTTPS inspect {status.proxy.interceptHTTPS ? (status.ca.trusted ? 'on' : 'CA untrusted') : 'off'}
            </Pill>
            {status.unsafeUnredacted && <span className="rounded bg-red-600 px-2 py-0.5 text-xs font-semibold text-white">UNREDACTED</span>}
          </div>
        </>
      ) : <span className="text-xs text-zinc-500">Connecting...</span>}
    </header>
  )
}
