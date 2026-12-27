import { osText } from '../lib/platform'
import { api } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtBytes, fmtNum, fmtPct } from '../lib/format'
import { usePoll } from '../lib/hooks'
import { HBar, TrafficChart } from '../components/charts'
import { Banner, Card, ErrorBox } from '../components/ui'

function Tile({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: 'warn' | 'bad' }) {
  return (
    <div className="rounded-md border border-line bg-surface px-3 py-2">
      <div className="text-[11px] uppercase tracking-wide text-zinc-500">{label}</div>
      <div className={`text-xl font-semibold tabular-nums ${tone === 'bad' ? 'text-red-400' : tone === 'warn' ? 'text-amber-300' : 'text-zinc-50'}`}>{value}</div>
      {sub && <div className="text-xs text-zinc-500">{sub}</div>}
    </div>
  )
}

export default function Overview() {
  const { session, status, navigate } = useApp()
  const os = osText(status?.platform.os)
  const { data: s, error } = usePoll((sig) => api.statistics(session || undefined).then((r) => { void sig; return r }), session ? 0 : 3000, [session])
  const t = s?.totals
  const cov = s?.coverage
  const attrTotal = cov ? cov.attributionExact + cov.attributionCorrelated + cov.attributionUnknown : 0

  return (
    <div className="space-y-3 p-3">
      {status?.capture.error && <Banner kind="danger"><b>Capture error:</b> {status.capture.error}{status.capture.hint && <div className="mt-1 text-red-200/90">{status.capture.hint}</div>}</Banner>}
      {!status?.capture.error && status?.capture.hint && <Banner kind="info">{status.capture.hint}</Banner>}
      {status?.unsafeUnredacted && <Banner kind="danger"><b>Unredacted capture is ON.</b> Authorization headers, cookies, tokens and passwords are being stored in clear text on disk. Disable it in Settings unless you really need it.</Banner>}
      {status && !status.proxy.systemProxyEnabled && (
        <Banner kind="info">The {os.name} system proxy is not pointed at netmon{status.proxy.listening ? ` (proxy listening on ${status.proxy.addr})` : ''}, so apps are visible only through passive packet metadata unless they are configured to use the proxy. Enable it in <a className="underline" href="#/settings">Settings</a>; nothing is changed without your confirmation.</Banner>
      )}
      {status && status.proxy.interceptHTTPS && !status.ca.trusted && (
        <Banner kind="info">HTTPS interception is enabled but the netmon CA is {status.ca.exists ? `not trusted by ${os.name}` : 'not generated yet'}. HTTPS bodies will not be decrypted until you install and trust it in <a className="underline" href="#/settings">Settings</a>.</Banner>
      )}
      <ErrorBox error={error} />

      <div className="grid grid-cols-2 gap-2 md:grid-cols-4 xl:grid-cols-6">
        <Tile label="Connections" value={fmtNum(t?.connections)} />
        <Tile label="HTTP requests" value={fmtNum(t?.httpRequests)} />
        <Tile label="Active connections" value={fmtNum(t?.activeConnections)} />
        <Tile label="Unique IPs" value={fmtNum(t?.uniqueIPs)} />
        <Tile label="Unique domains" value={fmtNum(t?.uniqueDomains)} />
        <Tile label="HTTP error rate" value={t ? fmtPct(t.httpErrorRate) : '-'} tone={t && t.httpErrorRate > 0.2 ? 'bad' : t && t.httpErrorRate > 0.05 ? 'warn' : undefined}
          sub={t ? `4xx ${t.http4xx} · 5xx ${t.http5xx}` : undefined} />
        <Tile label="Bytes sent" value={fmtBytes(t?.bytesSent)} sub={t ? `payload ${fmtBytes(t.payloadBytesSent)}` : undefined} />
        <Tile label="Bytes received" value={fmtBytes(t?.bytesReceived)} sub={t ? `payload ${fmtBytes(t.payloadBytesReceived)}` : undefined} />
        <Tile label="Decrypted" value={fmtNum(t?.decryptedConnections)} sub="HTTPS visible" />
        <Tile label="Encrypted (metadata)" value={fmtNum(t?.encryptedConnections)} sub="contents not visible" tone="warn" />
        <Tile label="Plaintext HTTP" value={fmtNum(t?.plaintextConnections)} />
        <Tile label="DNS queries" value={fmtNum(t?.dnsQueries)} />
      </div>

      <Card title="Visibility limitations" className="border-amber-500/30">
        <p className="mb-2 text-zinc-400">netmon does not see everything. These are the categories of traffic that could not be fully inspected in this {session ? 'session' : 'capture'}:</p>
        {s?.limitations?.length ? (
          <ul className="grid gap-2 md:grid-cols-2">
            {s.limitations.map((l) => (
              <li key={l.code} className="flex gap-3 rounded border border-line bg-zinc-900/60 p-2">
                <div className={`w-14 shrink-0 text-right text-lg font-semibold tabular-nums ${l.count > 0 ? 'text-amber-300' : 'text-zinc-500'}`}>{fmtNum(l.count)}</div>
                <div className="min-w-0"><div className="font-medium text-zinc-100">{l.title}</div><div className="text-xs text-zinc-400">{l.description}</div></div>
              </li>
            ))}
          </ul>
        ) : <div className="text-zinc-500">Waiting for statistics...</div>}
        <p className="mt-2 text-xs text-zinc-500">Not covered at all: traffic that bypasses both the proxy and the capture interfaces, encrypted DNS, Encrypted Client Hello destinations, QUIC/HTTP3 payloads, and the inside of VPN tunnels.</p>
      </Card>

      <Card title={`Traffic over time (${s?.bucketSec ?? 10}s buckets)`}><TrafficChart series={s?.series ?? []} /></Card>

      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-4">
        <Card title="Protocols (events)"><HBar label="Protocol distribution" valueKey="count" data={(s?.protocols ?? []).map((p) => ({ name: p.name || 'unknown', count: p.count }))} /></Card>
        <Card title="Top apps (bytes)"><HBar label="Top applications by bytes" valueKey="bytes" fmt={fmtBytes} data={s?.topApps ?? []} onClick={(n) => navigate('traffic', { app: [n] })} /></Card>
        <Card title="Top domains (bytes)"><HBar label="Top domains by bytes" valueKey="bytes" fmt={fmtBytes} data={s?.topDomains ?? []} onClick={(n) => navigate('traffic', { domain: [n] })} /></Card>
        <Card title="Top IPs (bytes)"><HBar label="Top IPs by bytes" valueKey="bytes" fmt={fmtBytes} data={s?.topIPs ?? []} onClick={(n) => navigate('traffic', { ip: [n] })} /></Card>
      </div>

      <Card title="Capture coverage and health">
        {cov ? (
          <div className="grid gap-4 md:grid-cols-3">
            <div className="space-y-1">
              <div>Packet capture: <b className={cov.captureRunning ? 'text-emerald-300' : 'text-zinc-400'}>{cov.captureRunning ? 'running' : 'stopped'}</b> · Proxy: <b className={cov.proxyRunning ? 'text-emerald-300' : 'text-zinc-400'}>{cov.proxyRunning ? 'running' : 'stopped'}</b></div>
              <div>Packets seen: <b>{fmtNum(cov.packetsSeen)}</b>, dropped by kernel/libpcap: <b className={cov.packetsDropped ? 'text-amber-300' : ''}>{fmtNum(cov.packetsDropped)}</b></div>
              <div>Events dropped (queue full): <b className={cov.eventsDropped ? 'text-amber-300' : ''}>{fmtNum(cov.eventsDropped)}</b></div>
              <div>Storage errors: <b className={cov.storageErrors ? 'text-red-400' : ''}>{fmtNum(cov.storageErrors)}</b></div>
            </div>
            <div>
              <div className="mb-1 text-zinc-400">Queue utilization</div>
              <div className="h-2 rounded bg-zinc-800"><div className={`h-2 rounded ${cov.queueUtilization > 0.8 ? 'bg-red-500' : cov.queueUtilization > 0.5 ? 'bg-amber-400' : 'bg-emerald-500'}`} style={{ width: `${Math.min(100, cov.queueUtilization * 100)}%` }} /></div>
              <div className="mt-1 text-xs text-zinc-500">{fmtPct(cov.queueUtilization)} of the event queue in use</div>
            </div>
            <div>
              <div className="mb-1 text-zinc-400">Process attribution</div>
              {attrTotal > 0 ? (
                <>
                  <div className="flex h-2 overflow-hidden rounded bg-zinc-800" role="img" aria-label="Attribution confidence mix">
                    <div className="bg-emerald-500" style={{ width: `${(cov.attributionExact / attrTotal) * 100}%` }} />
                    <div className="bg-sky-500" style={{ width: `${(cov.attributionCorrelated / attrTotal) * 100}%` }} />
                    <div className="bg-zinc-500" style={{ width: `${(cov.attributionUnknown / attrTotal) * 100}%` }} />
                  </div>
                  <div className="mt-1 text-xs text-zinc-400">exact {fmtNum(cov.attributionExact)} · correlated {fmtNum(cov.attributionCorrelated)} · unknown {fmtNum(cov.attributionUnknown)}</div>
                </>
              ) : <div className="text-zinc-500">No data</div>}
            </div>
          </div>
        ) : <div className="text-zinc-500">Loading...</div>}
      </Card>
    </div>
  )
}
