import { useState } from 'react'
import { api } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtBytes, fmtDateTime, fmtNum, fmtSec } from '../lib/format'
import { usePoll } from '../lib/hooks'
import type { SessionInfo } from '../types'
import { ExportDialog } from '../components/ExportDialog'
import { Badge, Button, ConfirmDialog, ErrorBox } from '../components/ui'

function RenameCell({ s, onDone }: { s: SessionInfo; onDone: () => void }) {
  const [edit, setEdit] = useState(false)
  const [v, setV] = useState(s.name)
  const { toast } = useApp()
  const save = async () => {
    setEdit(false)
    if (!v.trim() || v === s.name) return
    try { await api.renameSession(s.id, v.trim()); onDone() } catch (e) { toast((e as Error).message, 'err') }
  }
  if (!edit) return <button className="text-left hover:underline" title="Click to rename" onClick={() => { setV(s.name); setEdit(true) }}>{s.name || s.id}</button>
  return <input autoFocus value={v} aria-label="Session name" onChange={(e) => setV(e.target.value)} onBlur={save} onKeyDown={(e) => { if (e.key === 'Enter') save(); if (e.key === 'Escape') setEdit(false) }} className="w-full rounded border border-blue-500 bg-zinc-950 px-1" />
}

export default function Sessions() {
  const { session, setSession, status, reloadStatus, toast } = useApp()
  const { data, error, reload } = usePoll(() => api.sessions(), 3000, [])
  const [newName, setNewName] = useState('')
  const [del, setDel] = useState<SessionInfo>()
  const [exp, setExp] = useState<SessionInfo>()
  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    try { await fn(); if (ok) toast(ok); reload(); reloadStatus() } catch (e) { toast((e as Error).message, 'err') }
  }
  const sorted = [...(data ?? [])].sort((a, b) => (typeof b.startedAt === 'number' ? b.startedAt : Date.parse(b.startedAt)) - (typeof a.startedAt === 'number' ? a.startedAt : Date.parse(a.startedAt)))
  return (
    <div className="space-y-3 p-3">
      <h1 className="text-base font-semibold">Sessions</h1>
      <div className="flex flex-wrap items-center gap-2 rounded border border-line bg-surface p-2">
        <input aria-label="New session name" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="Session name (optional)" className="w-60 rounded border border-zinc-700 bg-zinc-950 px-2 py-1" />
        <Button variant="primary" onClick={() => run(async () => { await api.startSession(newName || undefined); setNewName('') }, 'New session started')}>Start new session</Button>
        <Button disabled={!status?.capture.running} onClick={() => run(() => api.captureStop(), 'Capture stopped')}>Stop capture</Button>
        <span className="text-xs text-zinc-500">Starting a session ends the current one. Historical sessions are read-only.</span>
      </div>
      <ErrorBox error={error} />
      <div className="overflow-auto rounded border border-line">
        <table className="w-full text-[12px]">
          <thead className="bg-[#202024] text-left text-xs text-zinc-400"><tr>
            {['Name', 'Status', 'Started', 'Duration', 'Events', 'Size', ''].map((h, i) => <th key={i} className="px-2 py-1.5 font-medium">{h}</th>)}
          </tr></thead>
          <tbody>
            {sorted.map((s) => (
              <tr key={s.id} className={`border-t border-zinc-800/70 ${session === s.id ? 'bg-amber-900/20' : ''}`}>
                <td className="px-2 py-1"><RenameCell s={s} onDone={reload} /><div className="font-mono text-[10px] text-zinc-600">{s.id}</div></td>
                <td className="px-2 py-1"><Badge cls={s.status === 'running' ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40' : s.status === 'interrupted' ? 'bg-amber-500/15 text-amber-300 ring-amber-500/40' : undefined} title={s.status === 'interrupted' ? 'netmon exited uncleanly; data written before that is intact and recovered' : undefined}>{s.status}{s.active ? ' (current)' : ''}</Badge></td>
                <td className="px-2 py-1">{fmtDateTime(s.startedAt)}</td>
                <td className="px-2 py-1">{fmtSec(s.durationSec)}</td>
                <td className="px-2 py-1 tabular-nums">{fmtNum(s.eventCount)}</td>
                <td className="px-2 py-1 tabular-nums">{fmtBytes(s.sizeBytes)}</td>
                <td className="whitespace-nowrap px-2 py-1 text-right">
                  <Button size="sm" onClick={() => { setSession(s.active ? '' : s.id); location.hash = `#/traffic${s.active ? '' : '?session=' + encodeURIComponent(s.id)}` }}>{s.active ? 'Open live' : 'Open'}</Button>{' '}
                  <Button size="sm" onClick={() => setExp(s)}>Export</Button>{' '}
                  <Button size="sm" variant="danger" disabled={s.active} title={s.active ? 'The active session cannot be deleted' : 'Delete session'} onClick={() => setDel(s)}>Delete</Button>
                </td>
              </tr>
            ))}
            {sorted.length === 0 && <tr><td colSpan={7} className="px-3 py-8 text-center text-zinc-500">No sessions yet.</td></tr>}
          </tbody>
        </table>
      </div>
      <ConfirmDialog open={!!del} danger title="Delete session?" confirmLabel="Delete permanently" onClose={() => setDel(undefined)}
        onConfirm={async () => { const d = del!; await run(async () => { await api.deleteSession(d.id); if (session === d.id) setSession('') }, 'Session deleted'); setDel(undefined) }}>
        <p>This permanently deletes <b>{del?.name || del?.id}</b> including {fmtNum(del?.eventCount ?? 0)} events and {fmtBytes(del?.sizeBytes ?? 0)} of stored payloads from disk. This cannot be undone.</p>
      </ConfirmDialog>
      {exp && <ExportDialog open onClose={() => setExp(undefined)} session={exp.id} filter={{}} label={`Export all events of session "${exp.name || exp.id}".`} />}
    </div>
  )
}
