import { useMemo, useState, type ReactNode } from 'react'
import { cx } from './ui'

export interface Col<T> { id: string; header: string; render: (r: T) => ReactNode; sort?: (r: T) => string | number; num?: boolean; width?: string }

export function SimpleTable<T>({ rows, cols, rowKey, search, onRowClick, selectedKey, initialSort, empty }: {
  rows: T[]; cols: Col<T>[]; rowKey: (r: T) => string; search?: (r: T) => string
  onRowClick?: (r: T) => void; selectedKey?: string; initialSort?: { id: string; desc: boolean }; empty?: string
}) {
  const [q, setQ] = useState('')
  const [sort, setSort] = useState(initialSort ?? { id: cols[0].id, desc: false })
  const [limit, setLimit] = useState(500)
  const shown = useMemo(() => {
    let r = rows
    if (q && search) { const l = q.toLowerCase(); r = r.filter((x) => search(x).toLowerCase().includes(l)) }
    const c = cols.find((x) => x.id === sort.id)
    if (c?.sort) {
      const f = c.sort
      r = [...r].sort((a, b) => { const x = f(a), y = f(b); const d = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y)); return sort.desc ? -d : d })
    }
    return r
  }, [rows, q, sort, cols, search])
  return (
    <div>
      {search && <div className="mb-2"><input aria-label="Filter rows" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter..." className="w-64 rounded border border-zinc-700 bg-zinc-950 px-2 py-1" /> <span className="ml-2 text-xs text-zinc-500">{shown.length} rows</span></div>}
      <div className="overflow-auto rounded border border-line">
        <table className="w-full border-collapse text-[12px]">
          <thead className="sticky top-0 bg-[#202024] text-left text-xs text-zinc-400">
            <tr>{cols.map((c) => (
              <th key={c.id} aria-sort={sort.id === c.id ? (sort.desc ? 'descending' : 'ascending') : 'none'} style={{ width: c.width }} className={cx('whitespace-nowrap px-2 py-1.5 font-medium', c.num && 'text-right')}>
                {c.sort ? <button className="hover:text-zinc-100" onClick={() => setSort({ id: c.id, desc: sort.id === c.id ? !sort.desc : !!c.num })}>{c.header}{sort.id === c.id ? (sort.desc ? ' ▼' : ' ▲') : ''}</button> : c.header}
              </th>))}</tr>
          </thead>
          <tbody>
            {shown.slice(0, limit).map((r) => {
              const k = rowKey(r)
              return (
                <tr key={k} tabIndex={onRowClick ? 0 : undefined} onClick={() => onRowClick?.(r)} onKeyDown={(e) => { if (e.key === 'Enter') onRowClick?.(r) }}
                  className={cx('border-t border-zinc-800/70', onRowClick && 'cursor-pointer', selectedKey === k ? 'bg-blue-600/25' : 'hover:bg-zinc-800/50')}>
                  {cols.map((c) => <td key={c.id} className={cx('max-w-[28rem] truncate px-2 py-1', c.num && 'text-right tabular-nums')}>{c.render(r)}</td>)}
                </tr>
              )
            })}
            {shown.length === 0 && <tr><td colSpan={cols.length} className="px-3 py-8 text-center text-zinc-500">{empty ?? 'Nothing to show yet.'}</td></tr>}
          </tbody>
        </table>
      </div>
      {shown.length > limit && <div className="py-2 text-center"><button className="text-xs text-blue-400 underline" onClick={() => setLimit(limit + 500)}>Show more ({shown.length - limit} remaining)</button></div>}
    </div>
  )
}
