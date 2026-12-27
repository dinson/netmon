import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react'
import type { InspectionLabel } from '../types'
import { INSPECTION_LABELS, reasonText } from '../lib/inspection'

export function cx(...a: (string | false | undefined | null)[]) { return a.filter(Boolean).join(' ') }

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'default' | 'primary' | 'danger' | 'ghost'; size?: 'sm' | 'md' }
export function Button({ variant = 'default', size = 'md', className, ...p }: BtnProps) {
  const v = {
    default: 'bg-zinc-800 hover:bg-zinc-700 border-zinc-700 text-zinc-100',
    primary: 'bg-blue-600 hover:bg-blue-500 border-blue-500 text-white',
    danger: 'bg-red-700 hover:bg-red-600 border-red-600 text-white',
    ghost: 'bg-transparent hover:bg-zinc-800 border-transparent text-zinc-300',
  }[variant]
  return <button type="button" {...p} className={cx('inline-flex items-center gap-1.5 rounded border whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed', size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1', v, className)} />
}

export function Badge({ children, cls = 'bg-zinc-700/40 text-zinc-300 ring-zinc-600/50', title }: { children: ReactNode; cls?: string; title?: string }) {
  return <span title={title} className={cx('inline-flex items-center rounded px-1.5 py-px text-[11px] leading-4 ring-1 ring-inset whitespace-nowrap', cls)}>{children}</span>
}

export function InspectionBadge({ label, reason }: { label: InspectionLabel; reason?: string }) {
  const m = INSPECTION_LABELS[label] ?? INSPECTION_LABELS.none
  const tip = [m.help, reason ? reasonText(reason) : ''].filter(Boolean).join('\n')
  return <Badge cls={m.cls} title={tip}>{m.text}</Badge>
}

export function StatusCode({ status }: { status?: number }) {
  if (!status) return <span className="text-zinc-500">-</span>
  const c = status >= 500 ? 'text-red-400' : status >= 400 ? 'text-orange-400' : status >= 300 ? 'text-sky-400' : 'text-emerald-400'
  return <span className={cx('font-mono', c)}>{status}</span>
}

export function Card({ title, children, className, right }: { title?: ReactNode; children: ReactNode; className?: string; right?: ReactNode }) {
  return (
    <section className={cx('rounded-md border border-line bg-surface', className)}>
      {title && (
        <header className="flex items-center justify-between border-b border-line px-3 py-1.5">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-zinc-400">{title}</h2>{right}
        </header>
      )}
      <div className="p-3">{children}</div>
    </section>
  )
}

export function ErrorBox({ error }: { error?: Error }) {
  if (!error) return null
  return <div role="alert" className="rounded border border-red-500/40 bg-red-950/50 px-3 py-2 text-red-200">{error.message}</div>
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-3 py-8 text-center text-zinc-500">{children}</div>
}

export function Banner({ kind, children }: { kind: 'info' | 'warn' | 'danger'; children: ReactNode }) {
  const c = { info: 'border-sky-500/40 bg-sky-950/40 text-sky-100', warn: 'border-amber-500/40 bg-amber-950/40 text-amber-100', danger: 'border-red-500/60 bg-red-950/70 text-red-100' }[kind]
  return <div role={kind === 'danger' ? 'alert' : 'note'} className={cx('rounded border px-3 py-2', c)}>{children}</div>
}

export function Dialog({ open, onClose, title, children, footer, width = 'max-w-lg' }: { open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; width?: string }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const prev = document.activeElement as HTMLElement | null
    ref.current?.focus()
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', k)
    return () => { window.removeEventListener('keydown', k); prev?.focus?.() }
  }, [open, onClose])
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 pt-[12vh]" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} className={cx('w-full rounded-lg border border-zinc-700 bg-zinc-900 shadow-2xl outline-none', width)}>
        <div className="border-b border-zinc-800 px-4 py-2.5 text-sm font-semibold">{title}</div>
        <div className="space-y-3 px-4 py-3 text-sm text-zinc-300">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-zinc-800 px-4 py-2.5">{footer}</div>}
      </div>
    </div>
  )
}

export function ConfirmDialog({ open, title, children, confirmLabel = 'Confirm', danger, onConfirm, onClose, requireText }: {
  open: boolean; title: string; children: ReactNode; confirmLabel?: string; danger?: boolean
  onConfirm: () => void | Promise<void>; onClose: () => void; requireText?: string
}) {
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (open) { setTyped(''); setBusy(false) } }, [open])
  const ok = !requireText || typed === requireText
  return (
    <Dialog open={open} onClose={onClose} title={title} footer={<>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant={danger ? 'danger' : 'primary'} disabled={!ok || busy} onClick={async () => { setBusy(true); try { await onConfirm() } finally { setBusy(false) } }}>{confirmLabel}</Button>
    </>}>
      {children}
      {requireText && (
        <label className="block">
          <span className="text-xs text-zinc-400">Type <code className="rounded bg-zinc-800 px-1 text-zinc-100">{requireText}</code> to continue</span>
          <input autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1" />
        </label>
      )}
    </Dialog>
  )
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: string; hidden?: boolean }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="flex flex-wrap gap-0.5 border-b border-line px-2">
      {tabs.filter((t) => !t.hidden).map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={cx('border-b-2 px-2.5 py-1.5 text-xs', value === t.id ? 'border-blue-500 text-zinc-50' : 'border-transparent text-zinc-400 hover:text-zinc-200')}>
          {t.label}
        </button>
      ))}
    </div>
  )
}

export function CopyButton({ text, label = 'Copy' }: { text: string | (() => string); label?: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button size="sm" onClick={async () => {
      const t = typeof text === 'function' ? text() : text
      try { await navigator.clipboard.writeText(t) } catch {
        const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove()
      }
      setDone(true); setTimeout(() => setDone(false), 1200)
    }}>{done ? 'Copied' : label}</Button>
  )
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1">
      {rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-zinc-500">{k}</dt><dd className="min-w-0 break-all font-mono text-zinc-200">{v}</dd></div>
      ))}
    </dl>
  )
}

/** Tag-list input: Enter/comma adds a value. */
export function TagInput({ values, onChange, placeholder, suggestions, id }: { values: string[]; onChange: (v: string[]) => void; placeholder?: string; suggestions?: string[]; id?: string }) {
  const [t, setT] = useState('')
  const add = (raw: string) => {
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (!parts.length) return
    onChange([...values, ...parts.filter((p) => !values.includes(p))])
    setT('')
  }
  const listId = id ? id + '-dl' : undefined
  return (
    <div className="flex flex-wrap items-center gap-1 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-1 focus-within:border-blue-500">
      {values.map((v) => (
        <span key={v} className="inline-flex items-center gap-1 rounded bg-zinc-800 px-1.5 text-xs">
          {v}<button aria-label={`Remove ${v}`} className="text-zinc-400 hover:text-white" onClick={() => onChange(values.filter((x) => x !== v))}>×</button>
        </span>
      ))}
      <input id={id} list={listId} value={t} placeholder={values.length ? '' : placeholder} className="min-w-[6rem] flex-1 bg-transparent text-xs outline-none"
        onChange={(e) => { if (e.target.value.endsWith(',')) add(e.target.value); else setT(e.target.value) }}
        onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add(t) } else if (e.key === 'Backspace' && !t && values.length) onChange(values.slice(0, -1)) }}
        onBlur={() => add(t)} />
      {listId && suggestions && <datalist id={listId}>{suggestions.slice(0, 200).map((s) => <option key={s} value={s} />)}</datalist>}
    </div>
  )
}

export function Spinner() { return <span className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-zinc-600 border-t-zinc-200" aria-label="Loading" /> }
