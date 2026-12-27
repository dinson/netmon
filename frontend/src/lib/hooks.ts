import { useCallback, useEffect, useRef, useState } from 'react'

export interface PollState<T> { data: T | undefined; error: Error | undefined; loading: boolean; reload: () => void }

/** Polls `fn` every `ms` (0 = once). Re-runs when `deps` change. Pauses while the tab is hidden. */
export function usePoll<T>(fn: (signal: AbortSignal) => Promise<T>, ms: number, deps: unknown[]): PollState<T> {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<Error>()
  const [loading, setLoading] = useState(true)
  const [tick, setTick] = useState(0)
  const fnRef = useRef(fn)
  fnRef.current = fn
  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const ctl = new AbortController()
    const run = async () => {
      if (document.hidden && ms > 0) { timer = setTimeout(run, ms); return }
      try {
        const d = await fnRef.current(ctl.signal)
        if (alive) { setData(d); setError(undefined) }
      } catch (e) {
        if (alive && (e as Error).name !== 'AbortError') setError(e as Error)
      } finally {
        if (alive) setLoading(false)
      }
      if (alive && ms > 0) timer = setTimeout(run, ms)
    }
    setLoading(true)
    run()
    return () => { alive = false; ctl.abort(); if (timer) clearTimeout(timer) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ms, tick, ...deps])
  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { data, error, loading, reload }
}

export function useLocalStorage<T>(key: string, init: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try { const s = localStorage.getItem(key); return s ? (JSON.parse(s) as T) : init } catch { return init }
  })
  const set = useCallback((n: T) => { setV(n); try { localStorage.setItem(key, JSON.stringify(n)) } catch { /* ignore */ } }, [key])
  return [v, set]
}

export function useDebounced<T>(v: T, ms: number): T {
  const [d, setD] = useState(v)
  useEffect(() => { const t = setTimeout(() => setD(v), ms); return () => clearTimeout(t) }, [v, ms])
  return d
}
