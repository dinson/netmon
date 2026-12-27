import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createColumnDef } from './trafficColumns'
import {
  flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type SortingState, type VisibilityState,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { api, qs } from '../lib/api'
import { useApp } from '../lib/app'
import { useLocalStorage, usePoll } from '../lib/hooks'
import { emptyFilters, filtersToExport, filtersToParams } from '../lib/filters'
import { fmtNum } from '../lib/format'
import type { Filters, Summary } from '../types'
import { FilterBar } from '../components/FilterBar'
import { DetailPanel } from '../components/DetailPanel'
import { ExportDialog } from '../components/ExportDialog'
import { Button, cx, ErrorBox } from '../components/ui'

const MAX_ROWS = 20000
const PAGE = 200
const ROW_H = 24

export default function Traffic() {
  const { session, preset, status } = useApp()
  const historical = !!session
  const [filters, setFilters] = useState<Filters>(emptyFilters)
  const [live, setLive] = useState(true)
  const [paused, setPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [sorting, setSorting] = useState<SortingState>([])
  const [colVis, setColVis] = useLocalStorage<VisibilityState>('netmon.cols', { type: false, source: false, iface: false })
  const [rows, setRows] = useState<Summary[]>([])
  const [cursor, setCursor] = useState('')
  const [total, setTotal] = useState<number | undefined>()
  const [indexTruncated, setIndexTruncated] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<Error>()
  const [selected, setSelected] = useState<Summary | null>(null)
  const [pending, setPending] = useState(0)
  const [dropped, setDropped] = useState(0)
  const [streamState, setStreamState] = useState<'off' | 'connecting' | 'live' | 'reconnecting'>('off')
  const [colMenu, setColMenu] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [panelW, setPanelW] = useLocalStorage('netmon.panelW', 560)

  // apply navigation presets (e.g. "View traffic" from Applications)
  const lastNonce = useRef(preset.nonce)
  useEffect(() => {
    if (preset.nonce !== lastNonce.current) {
      lastNonce.current = preset.nonce
      setFilters({ ...emptyFilters(), ...preset.filters })
    }
  }, [preset])
  useEffect(() => { // on first mount also apply a pending preset
    if (preset.nonce > 0) setFilters({ ...emptyFilters(), ...preset.filters })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const isLive = live && !historical
  const serverSort = !isLive && sorting.length ? sorting[0] : undefined
  const SERVER_SORT: Record<string, string> = { ts: 'ts', app: 'app', dest: 'host', dport: 'dstPort', status: 'status', sent: 'bytesSent', recv: 'bytesRecv', dur: 'durMs' }
  const baseParams = useMemo(() => filtersToParams(filters), [filters])
  const paramKey = JSON.stringify(baseParams) + '|' + session + '|' + (serverSort ? serverSort.id + serverSort.desc : '') + '|' + isLive

  const idsRef = useRef(new Set<string>())
  const bufRef = useRef<Summary[]>([])
  const pausedRef = useRef(paused)
  pausedRef.current = paused
  const genRef = useRef(0)

  const fetchPage = useCallback(async (cur: string, gen: number) => {
    const sortKey = serverSort ? SERVER_SORT[serverSort.id] : undefined
    const page = await api.events({
      ...baseParams, session: session || undefined, limit: PAGE, cursor: cur || undefined,
      sort: sortKey, dir: serverSort ? (serverSort.desc ? 'desc' : 'asc') : undefined, order: 'desc',
    })
    if (gen !== genRef.current) return null
    return page
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paramKey])

  // initial load + reload on filter/sort/session change
  useEffect(() => {
    const gen = ++genRef.current
    setLoading(true); setError(undefined); setRows([]); setCursor(''); setPending(0); bufRef.current = []; idsRef.current = new Set()
    fetchPage('', gen).then((p) => {
      if (!p) return
      idsRef.current = new Set(p.events.map((e) => e.id))
      setRows(p.events); setCursor(p.nextCursor); setTotal(p.total); setIndexTruncated(p.indexTruncated)
    }).catch((e: Error) => { if (gen === genRef.current) setError(e) })
      .finally(() => { if (gen === genRef.current) setLoading(false) })
  }, [fetchPage])

  const loadMore = useCallback(() => {
    if (!cursor || loading) return
    const gen = genRef.current
    setLoading(true)
    fetchPage(cursor, gen).then((p) => {
      if (!p) return
      const fresh = p.events.filter((e) => !idsRef.current.has(e.id))
      fresh.forEach((e) => idsRef.current.add(e.id))
      setRows((r) => [...r, ...fresh].slice(0, MAX_ROWS)); setCursor(p.nextCursor)
    }).catch((e: Error) => setError(e)).finally(() => setLoading(false))
  }, [cursor, loading, fetchPage])

  // live stream
  const flush = useCallback(() => {
    if (pausedRef.current || bufRef.current.length === 0) return
    const incoming = bufRef.current
    bufRef.current = []
    const fresh: Summary[] = []
    for (let i = incoming.length - 1; i >= 0; i--) { // newest first
      const e = incoming[i]
      if (!idsRef.current.has(e.id)) { idsRef.current.add(e.id); fresh.push(e) }
    }
    if (!fresh.length) { setPending(0); return }
    setRows((r) => {
      const next = fresh.concat(r)
      if (next.length > MAX_ROWS) {
        for (let i = MAX_ROWS; i < next.length; i++) idsRef.current.delete(next[i].id)
        next.length = MAX_ROWS
      }
      return next
    })
    setPending(0)
  }, [])

  useEffect(() => {
    if (!isLive) { setStreamState('off'); return }
    setStreamState('connecting')
    const es = new EventSource('/api/events/stream' + qs(baseParams))
    es.onopen = () => setStreamState('live')
    es.onerror = () => setStreamState('reconnecting')
    es.addEventListener('event', (ev) => {
      try { bufRef.current.push(JSON.parse((ev as MessageEvent).data) as Summary) } catch { /* ignore bad frame */ }
      if (pausedRef.current) setPending(bufRef.current.length)
    })
    es.addEventListener('dropped', (ev) => { try { setDropped((d) => d + (JSON.parse((ev as MessageEvent).data).count as number)) } catch { /* */ } })
    es.addEventListener('reset', () => { // server cannot replay: reload from scratch
      const gen = ++genRef.current
      fetchPage('', gen).then((p) => { if (p) { idsRef.current = new Set(p.events.map((e) => e.id)); setRows(p.events); setCursor(p.nextCursor); setTotal(p.total) } }).catch(() => {})
    })
    const t = setInterval(flush, 250)
    return () => { es.close(); clearInterval(t) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paramKey, isLive])

  useEffect(() => { if (!paused) flush() }, [paused, flush])
  useEffect(() => { setDropped(0) }, [paramKey])

  // table
  const columns = useMemo(() => createColumnDef(), [])
  const table = useReactTable({
    data: rows, columns, getRowId: (r) => r.id,
    state: { sorting, columnVisibility: colVis },
    onSortingChange: (u) => setSorting((s) => { const n = typeof u === 'function' ? u(s) : u; return n.slice(-1) }),
    onColumnVisibilityChange: (u) => setColVis(typeof u === 'function' ? u(colVis) : u),
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    manualSorting: !isLive,
    enableSortingRemoval: true,
    enableMultiSort: false,
  })
  const tRows = table.getRowModel().rows
  const visCols = table.getVisibleLeafColumns()
  const totalW = visCols.reduce((a, c) => a + c.getSize(), 0)

  const scroller = useRef<HTMLDivElement>(null)
  const virt = useVirtualizer({ count: tRows.length, getScrollElement: () => scroller.current, estimateSize: () => ROW_H, overscan: 20 })
  const items = virt.getVirtualItems()

  // infinite scroll
  const lastIdx = items.length ? items[items.length - 1].index : 0
  useEffect(() => { if (cursor && !loading && tRows.length > 0 && lastIdx >= tRows.length - 30) loadMore() }, [lastIdx, tRows.length, cursor, loading, loadMore])

  // auto-scroll to newest (top) when unsorted live and the user is near the top
  const topRowId = tRows[0]?.id
  useEffect(() => {
    if (isLive && autoScroll && !paused && sorting.length === 0 && scroller.current) scroller.current.scrollTop = 0
  }, [topRowId, isLive, autoScroll, paused, sorting.length])

  const select = (s: Summary | null) => setSelected(s)
  const onKey = (e: React.KeyboardEvent) => {
    if (!tRows.length) return
    const idx = selected ? tRows.findIndex((r) => r.id === selected.id) : -1
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      const n = Math.min(tRows.length - 1, Math.max(0, idx + (e.key === 'ArrowDown' ? 1 : -1)))
      select(tRows[n].original); virt.scrollToIndex(n, { align: 'auto' })
    } else if (e.key === 'Escape') select(null)
    else if (e.key === 'Home') { e.preventDefault(); virt.scrollToIndex(0) }
    else if (e.key === 'End') { e.preventDefault(); virt.scrollToIndex(tRows.length - 1) }
  }

  const apps = usePoll(() => api.applications(session || undefined), 0, [session])
  const dests = usePoll(() => api.destinations(session || undefined), 0, [session])
  const appNames = useMemo(() => (apps.data ?? []).map((a) => a.name), [apps.data])
  const domainNames = useMemo(() => (dests.data ?? []).map((d) => d.host).filter(Boolean), [dests.data])

  const dragRef = useRef<{ x: number; w: number } | null>(null)
  const startDrag = (e: React.PointerEvent) => {
    dragRef.current = { x: e.clientX, w: panelW }
    ;(e.target as HTMLElement).setPointerCapture(e.pointerId)
  }
  const onDrag = (e: React.PointerEvent) => {
    if (!dragRef.current) return
    setPanelW(Math.max(320, Math.min(window.innerWidth - 400, dragRef.current.w + (dragRef.current.x - e.clientX))))
  }

  const captureOff = status && !status.capture.running && !historical

  return (
    <div className="flex h-full min-h-0 flex-col">
      <FilterBar filters={filters} onChange={setFilters} appNames={appNames} domainNames={domainNames} />
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-[#18181b] px-2 py-1">
        {!historical && (
          <Button size="sm" variant={isLive ? 'primary' : 'default'} onClick={() => setLive(!live)} title="Live streaming via Server-Sent Events. When off, sorting is done by the server over all stored history.">
            {isLive ? '● Live' : '○ Live off'}
          </Button>
        )}
        {isLive && <Button size="sm" onClick={() => setPaused(!paused)}>{paused ? `▶ Resume${pending ? ` (${fmtNum(pending)} pending)` : ''}` : '⏸ Pause'}</Button>}
        {isLive && <label className="flex items-center gap-1 text-xs text-zinc-400"><input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} /> Auto-scroll to newest</label>}
        {isLive && <span className={cx('text-xs', streamState === 'live' ? 'text-emerald-400' : 'text-amber-300')}>{streamState === 'live' ? 'streaming' : streamState}</span>}
        {dropped > 0 && <span className="text-xs text-amber-300" title="The server dropped events for this client because the browser was too slow. Reload to see everything.">{fmtNum(dropped)} events dropped in stream</span>}
        {captureOff && <span className="text-xs text-amber-300">capture is stopped</span>}
        <span className="ml-auto text-xs text-zinc-500">
          {fmtNum(rows.length)} rows loaded{total !== undefined ? ` of ${fmtNum(total)} matching` : ''}{indexTruncated ? ' (older events fell out of the in-memory index)' : ''}
        </span>
        <Button size="sm" onClick={() => setExportOpen(true)}>Export</Button>
        <div className="relative">
          <Button size="sm" onClick={() => setColMenu(!colMenu)} aria-expanded={colMenu}>Columns ▾</Button>
          {colMenu && (
            <div className="absolute right-0 z-30 mt-1 max-h-80 w-44 overflow-auto rounded border border-zinc-700 bg-zinc-900 p-1 shadow-xl" onMouseLeave={() => setColMenu(false)}>
              {table.getAllLeafColumns().map((c) => (
                <label key={c.id} className="flex items-center gap-2 px-2 py-0.5 text-xs hover:bg-zinc-800">
                  <input type="checkbox" checked={c.getIsVisible()} onChange={c.getToggleVisibilityHandler()} />{String(c.columnDef.header)}
                </label>
              ))}
            </div>
          )}
        </div>
      </div>
      <ErrorBox error={error} />

      <div className="flex min-h-0 flex-1">
        <div className="relative min-w-0 flex-1">
          <div ref={scroller} tabIndex={0} onKeyDown={onKey} role="grid" aria-label="Network events" aria-rowcount={tRows.length} className="h-full overflow-auto outline-none">
            <div style={{ width: Math.max(totalW, 0), minWidth: '100%' }}>
              <div role="row" className="sticky top-0 z-10 flex border-b border-line bg-[#202024] text-xs font-medium text-zinc-400" style={{ height: 26 }}>
                {table.getHeaderGroups()[0].headers.map((h) => {
                  const canSort = h.column.getCanSort() && (isLive || !!SERVER_SORT[h.column.id])
                  const dir = h.column.getIsSorted()
                  return (
                    <div key={h.id} role="columnheader" aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none'}
                      style={{ width: h.getSize(), flex: h.column.columnDef.meta && (h.column.columnDef.meta as { grow?: boolean }).grow ? '1 0 auto' : undefined }}
                      className={cx('flex shrink-0 items-center gap-1 overflow-hidden px-2 select-none', canSort && 'cursor-pointer hover:text-zinc-100')}
                      onClick={canSort ? h.column.getToggleSortingHandler() : undefined}>
                      {flexRender(h.column.columnDef.header, h.getContext())}
                      {dir && <span aria-hidden>{dir === 'asc' ? '▲' : '▼'}</span>}
                    </div>
                  )
                })}
              </div>
              <div style={{ height: virt.getTotalSize(), position: 'relative' }}>
                {items.map((v) => {
                  const row = tRows[v.index]
                  const s = row.original
                  const sel = selected?.id === s.id
                  return (
                    <div key={row.id} role="row" aria-selected={sel} onClick={() => select(s)}
                      style={{ position: 'absolute', top: 0, left: 0, width: '100%', height: ROW_H, transform: `translateY(${v.start}px)` }}
                      className={cx('flex cursor-default items-center border-b border-zinc-800/60 text-[12px]', sel ? 'bg-blue-600/30' : 'hover:bg-zinc-800/60', s.type === 'capture_error' && 'text-red-300')}>
                      {row.getVisibleCells().map((c) => (
                        <div key={c.id} role="gridcell" style={{ width: c.column.getSize(), flex: (c.column.columnDef.meta as { grow?: boolean } | undefined)?.grow ? '1 0 auto' : undefined }}
                          className={cx('shrink-0 truncate px-2', (c.column.columnDef.meta as { num?: boolean } | undefined)?.num && 'text-right tabular-nums')}>
                          {flexRender(c.column.columnDef.cell, c.getContext())}
                        </div>
                      ))}
                    </div>
                  )
                })}
              </div>
              {!loading && tRows.length === 0 && (
                <div className="px-3 py-10 text-center text-zinc-500">
                  No events match.{isLive ? ' Waiting for traffic...' : ''}
                  {captureOff && ' Capture is stopped; use "Start capture" in the top bar.'}
                </div>
              )}
              {cursor && <div className="py-2 text-center"><Button size="sm" onClick={loadMore} disabled={loading}>{loading ? 'Loading...' : 'Load more'}</Button></div>}
            </div>
          </div>
        </div>
        {selected && (
          <>
            <div role="separator" aria-orientation="vertical" aria-label="Resize detail panel" onPointerDown={startDrag} onPointerMove={onDrag} onPointerUp={() => { dragRef.current = null }}
              className="w-1 shrink-0 cursor-col-resize bg-line hover:bg-blue-500" />
            <div style={{ width: panelW }} className="min-w-0 shrink-0">
              <DetailPanel summary={selected} session={session || undefined} onSelect={select} onClose={() => select(null)} />
            </div>
          </>
        )}
      </div>
      <ExportDialog open={exportOpen} onClose={() => setExportOpen(false)} session={session || undefined} filter={filtersToExport(filters)} label="Exports all events matching the current filters (not only the rows loaded in the table)." />
    </div>
  )
}
