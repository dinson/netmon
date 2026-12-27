import { memo, useEffect, useMemo, useState } from 'react'
import { JsonView, allExpanded, collapseAllNested, darkStyles } from 'react-json-view-lite'
import 'react-json-view-lite/dist/index.css'
import { api, downloadBlob } from '../lib/api'
import { fmtBytes } from '../lib/format'
import { highlight, hexdump, prettyJSON, prettyXML, type Lang } from '../lib/highlight'
import { reasonText } from '../lib/inspection'
import type { Body } from '../types'
import { Badge, Button, cx, CopyButton, Spinner } from './ui'

type Kind = 'json' | 'xml' | 'html' | 'css' | 'js' | 'form' | 'text' | 'binary'
const MAX_TEXT = 1024 * 1024
const MAX_HL = 200 * 1024

function kindOf(ct: string, text: string | null): Kind {
  const c = ct.toLowerCase()
  if (text === null) return 'binary'
  if (/json/.test(c)) return 'json'
  if (/x-www-form-urlencoded/.test(c)) return 'form'
  if (/html/.test(c)) return 'html'
  if (/xml/.test(c)) return 'xml'
  if (/css/.test(c)) return 'css'
  if (/javascript|ecmascript/.test(c)) return 'js'
  const t = text.trimStart()
  if ((t.startsWith('{') || t.startsWith('[')) && prettyJSON(text) !== null) return 'json'
  if (t.startsWith('<?xml') || /^<[a-z!]/i.test(t)) return 'xml'
  return 'text'
}
const langOf = (k: Kind): Lang => (k === 'json' ? 'json' : k === 'xml' || k === 'html' ? 'xml' : k === 'css' ? 'css' : k === 'js' ? 'js' : 'plain')

export function Highlighted({ text, lang }: { text: string; lang: Lang }) {
  const toks = useMemo(() => (text.length > MAX_HL ? [['', text] as [string, string]] : highlight(text, lang)), [text, lang])
  return (
    <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-[1.45] text-zinc-200">
      {toks.map(([c, t], i) => (c ? <span key={i} className={c}>{t}</span> : t))}
    </pre>
  )
}

function FormTable({ text }: { text: string }) {
  const rows = useMemo(() => [...new URLSearchParams(text).entries()], [text])
  return <KVTable rows={rows} />
}
export function KVTable({ rows }: { rows: [string, string][] }) {
  if (!rows.length) return <div className="p-3 text-zinc-500">Empty</div>
  return (
    <table className="w-full text-xs">
      <thead><tr className="text-left text-zinc-500"><th className="w-1/3 px-2 py-1 font-normal">Name</th><th className="px-2 py-1 font-normal">Value</th></tr></thead>
      <tbody>{rows.map(([k, v], i) => <tr key={i} className="border-t border-line align-top"><td className="break-all px-2 py-1 font-mono text-sky-300">{k}</td><td className="break-all px-2 py-1 font-mono">{v}</td></tr>)}</tbody>
    </table>
  )
}

function BodyViewInner({ eventId, part, body, contentType, session, reason, emptyHint }: {
  eventId: string; part: 'request' | 'response' | 'ws'; body?: Body; contentType?: string; session?: string; reason?: string; emptyHint?: string
}) {
  const [bytes, setBytes] = useState<Uint8Array | null>(null)
  const [err, setErr] = useState<string>()
  const [loading, setLoading] = useState(false)
  const [mode, setMode] = useState<'pretty' | 'raw' | 'hex'>('pretty')
  const [jsonMode, setJsonMode] = useState<'tree' | 'text'>('tree')

  const hasData = !!body && (body.inline !== undefined && body.inline !== '' ? true : !!body.payloadRef)
  useEffect(() => {
    setBytes(null); setErr(undefined)
    if (!body) return
    if (body.inline) { setBytes(new TextEncoder().encode(body.inline)); return }
    if (!body.payloadRef) return
    let alive = true
    setLoading(true)
    api.payload(eventId, part, session)
      .then((b) => { if (alive) setBytes(new Uint8Array(b)) })
      .catch((e: Error) => { if (alive) setErr(e.message) })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [eventId, part, session, body])

  const text = useMemo(() => {
    if (!bytes) return null
    if (body?.encoding === 'binary') return null
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes) } catch { return null }
  }, [bytes, body?.encoding])
  const kind = useMemo(() => kindOf(contentType ?? '', text), [contentType, text])

  const shown = text !== null && text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) : text
  const pretty = useMemoPretty(shown, kind)

  if (!body) {
    return <Unavailable reason={reason} fallback={emptyHint ?? 'No body was captured for this message.'} />
  }
  if (!hasData && !loading) {
    if (body.size === 0 || body.storedSize === 0 && !reason) return <div className="p-3 text-zinc-500">Empty body.</div>
    return <Unavailable reason={reason} fallback="The body was not stored." body={body} />
  }

  const ext = kind === 'json' ? 'json' : kind === 'xml' ? 'xml' : kind === 'html' ? 'html' : kind === 'binary' ? 'bin' : 'txt'

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-2 py-1">
        <span className="text-xs text-zinc-500">{contentType || 'unknown type'} · {fmtBytes(body.size)}{body.storedSize !== undefined && body.storedSize !== body.size ? ` (stored ${fmtBytes(body.storedSize)})` : ''}</span>
        {body.truncated && <Badge cls="bg-amber-500/15 text-amber-300 ring-amber-500/40" title="Body exceeded the capture limit">truncated</Badge>}
        {body.redacted && <Badge cls="bg-violet-500/15 text-violet-300 ring-violet-500/40" title="Sensitive values were replaced with [REDACTED]">redacted</Badge>}
        {body.decodedFrom && <Badge cls="bg-sky-500/15 text-sky-300 ring-sky-500/40" title="Decompressed for display">decoded from {body.decodedFrom}</Badge>}
        {body.decodeError && <Badge cls="bg-red-500/15 text-red-300 ring-red-500/40" title={body.decodeError}>decode error</Badge>}
        <div className="ml-auto flex items-center gap-1">
          <div className="flex overflow-hidden rounded border border-zinc-700" role="group" aria-label="View mode">
            {(['pretty', 'raw', 'hex'] as const).map((m) => (
              <button key={m} aria-pressed={mode === m} onClick={() => setMode(m)} className={cx('px-2 py-0.5 text-xs capitalize', mode === m ? 'bg-zinc-700 text-white' : 'text-zinc-400 hover:bg-zinc-800')}>{m}</button>
            ))}
          </div>
          <CopyButton text={() => (mode === 'hex' && bytes ? hexdump(bytes, bytes.length) : (mode === 'pretty' && pretty ? pretty : shown ?? ''))} />
          <Button size="sm" disabled={!bytes} onClick={() => bytes && downloadBlob(new Blob([bytes as BlobPart], { type: 'application/octet-stream' }), `${eventId}-${part}.${ext}`)}>Download</Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto p-2">
        {loading && <div className="flex items-center gap-2 text-zinc-400"><Spinner /> Loading payload...</div>}
        {err && <div role="alert" className="text-red-300">Could not load payload: {err}</div>}
        {bytes && mode === 'hex' && <pre className="font-mono text-xs leading-[1.45] text-zinc-300">{hexdump(bytes)}</pre>}
        {bytes && mode !== 'hex' && shown === null && (
          <div>
            <div className="mb-2 text-amber-300">Binary content ({fmtBytes(bytes.length)}); showing hex.</div>
            <pre className="font-mono text-xs leading-[1.45] text-zinc-300">{hexdump(bytes)}</pre>
          </div>
        )}
        {bytes && shown !== null && mode === 'raw' && <Highlighted text={shown} lang="plain" />}
        {bytes && shown !== null && mode === 'pretty' && (
          <>
            {kind === 'json' && pretty !== null && jsonMode === 'tree' && <JsonTree text={shown} />}
            {kind === 'json' && pretty !== null && jsonMode === 'text' && <Highlighted text={pretty} lang="json" />}
            {kind === 'json' && pretty !== null && (
              <div className="mt-2"><Button size="sm" variant="ghost" onClick={() => setJsonMode(jsonMode === 'tree' ? 'text' : 'tree')}>{jsonMode === 'tree' ? 'Show as text' : 'Show as tree'}</Button></div>
            )}
            {kind === 'json' && pretty === null && <Highlighted text={shown} lang="json" />}
            {kind === 'form' && <FormTable text={shown} />}
            {kind !== 'json' && kind !== 'form' && <Highlighted text={pretty ?? shown} lang={langOf(kind)} />}
          </>
        )}
        {text !== null && text.length > MAX_TEXT && <div className="mt-2 text-xs text-amber-300">Showing the first 1 MB of text. Download for the complete body.</div>}
      </div>
    </div>
  )
}
export const BodyView = memo(BodyViewInner)

function useMemoPretty(text: string | null, kind: Kind): string | null {
  return useMemo(() => {
    if (text === null) return null
    if (kind === 'json') return prettyJSON(text)
    if ((kind === 'xml' || kind === 'html') && text.length < 400_000) return prettyXML(text)
    return null
  }, [text, kind])
}

function JsonTree({ text }: { text: string }) {
  const data = useMemo(() => { try { return JSON.parse(text) as object } catch { return null } }, [text])
  if (data === null || typeof data !== 'object') return <Highlighted text={text} lang="json" />
  return <JsonView data={data} style={{ ...darkStyles, container: 'jv-container' }} shouldExpandNode={text.length < 20_000 ? allExpanded : collapseAllNested} />
}

function Unavailable({ reason, fallback, body }: { reason?: string; fallback: string; body?: Body }) {
  return (
    <div className="space-y-2 p-3">
      <div className="rounded border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-amber-100">
        <div className="font-medium">Payload not available</div>
        <div className="text-sm text-amber-100/90">{reason ? reasonText(reason) : fallback}</div>
      </div>
      {body && <div className="text-xs text-zinc-500">Reported body size: {fmtBytes(body.size)}</div>}
    </div>
  )
}
