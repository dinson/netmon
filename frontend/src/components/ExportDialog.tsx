import { useState } from 'react'
import { api, downloadBlob } from '../lib/api'
import { useApp } from '../lib/app'
import { Button, Dialog } from './ui'

export function ExportDialog({ open, onClose, session, filter, label }: { open: boolean; onClose: () => void; session?: string; filter: Record<string, string>; label: string }) {
  const [format, setFormat] = useState('jsonl')
  const [busy, setBusy] = useState(false)
  const { toast } = useApp()
  const go = async () => {
    setBusy(true)
    try {
      const { blob, filename } = await api.exportData({ session: session || undefined, format, filter })
      downloadBlob(blob, filename)
      onClose()
    } catch (e) { toast((e as Error).message, 'err') } finally { setBusy(false) }
  }
  return (
    <Dialog open={open} onClose={onClose} title="Export events" footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={busy} onClick={go}>{busy ? 'Exporting...' : 'Export'}</Button></>}>
      <p>{label}</p>
      <label className="flex items-center gap-2">Format
        <select value={format} onChange={(e) => setFormat(e.target.value)} className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1">
          <option value="jsonl">JSONL (one event per line)</option><option value="json">JSON array</option><option value="csv">CSV (table columns)</option><option value="har">HAR (HTTP transactions)</option>
        </select>
      </label>
      <p className="text-xs text-zinc-500">Exports honour the redaction setting. Data is generated locally by the netmon backend.</p>
    </Dialog>
  )
}
