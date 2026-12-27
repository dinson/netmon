import { osText } from '../lib/platform'
import { useEffect, useState, type ReactNode } from 'react'
import { api, CA_CERT_URL } from '../lib/api'
import { useApp } from '../lib/app'
import { fmtDateTime } from '../lib/format'
import { usePoll } from '../lib/hooks'
import type { Config } from '../types'
import { Badge, Banner, Button, Card, ConfirmDialog, ErrorBox, TagInput } from '../components/ui'

const inp = 'rounded border border-zinc-700 bg-zinc-950 px-2 py-1 w-full'

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return <label className="block"><span className="text-xs text-zinc-400">{label}</span>{children}{hint && <span className="block text-[11px] text-zinc-600">{hint}</span>}</label>
}
function Num({ label, value, onChange, hint, min = 0 }: { label: string; value: number; onChange: (n: number) => void; hint?: string; min?: number }) {
  return <Field label={label} hint={hint}><input type="number" min={min} className={inp} value={Number.isFinite(value) ? value : ''} onChange={(e) => onChange(e.target.value === '' ? NaN : Number(e.target.value))} /></Field>
}
function Check({ label, checked, onChange, hint, disabled }: { label: string; checked: boolean; onChange: (b: boolean) => void; hint?: string; disabled?: boolean }) {
  return <label className="flex items-start gap-2"><input type="checkbox" className="mt-1" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} /><span>{label}{hint && <span className="block text-[11px] text-zinc-500">{hint}</span>}</span></label>
}

type Action = 'ca-install' | 'ca-uninstall' | 'proxy-enable' | 'proxy-disable' | 'unsafe' | null

export default function Settings() {
  const { status, reloadStatus, toast } = useApp()
  const os = osText(status?.platform.os)
  const { data: remote, error, reload } = usePoll(() => api.settings(), 0, [])
  const ifaces = usePoll(() => api.interfaces(), 0, [])
  const [cfg, setCfg] = useState<Config>()
  const [dirty, setDirty] = useState(false)
  const [restart, setRestart] = useState<string[]>([])
  const [saving, setSaving] = useState(false)
  const [action, setAction] = useState<Action>(null)

  useEffect(() => { if (remote && !dirty) setCfg(structuredClone(remote)) }, [remote, dirty])
  const upd = (fn: (c: Config) => void) => { setCfg((c) => { if (!c) return c; const n = structuredClone(c); fn(n); return n }); setDirty(true) }

  if (!cfg) return <div className="p-4"><ErrorBox error={error} />{!error && <span className="text-zinc-500">Loading settings...</span>}</div>

  const save = async () => {
    setSaving(true)
    try {
      const r = await api.saveSettings(cfg)
      setCfg(r.settings); setRestart(r.restartRequired ?? []); setDirty(false); reload(); reloadStatus()
      toast(r.restartRequired?.length ? 'Settings saved. Some changes need a restart.' : 'Settings saved')
    } catch (e) { toast((e as Error).message, 'err') } finally { setSaving(false) }
  }
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try { await fn(); toast(ok); reloadStatus() } catch (e) { toast((e as Error).message, 'err') }
    setAction(null)
  }

  const auto = cfg.capture.interfaces.includes('auto')
  const toggleIface = (name: string, on: boolean) => upd((c) => {
    const set = new Set(c.capture.interfaces.filter((i) => i !== 'auto'))
    if (on) set.add(name); else set.delete(name)
    c.capture.interfaces = set.size ? [...set] : ['auto']
  })
  const ca = status?.ca, px = status?.proxy

  return (
    <div className="mx-auto max-w-5xl space-y-4 p-4 pb-24">
      <h1 className="text-base font-semibold">Settings</h1>
      <ErrorBox error={error} />
      {restart.length > 0 && <Banner kind="warn"><b>Restart required</b> for: {restart.join(', ')}. Restart netmon to apply these changes.</Banner>}

      <Card title="Certificate authority and HTTPS inspection">
        <div className="space-y-3">
          <p className="text-zinc-400">To read HTTPS requests, netmon acts as a local man-in-the-middle proxy using its own CA certificate. Nothing is trusted or changed automatically: installing the CA into the {os.store} requires your explicit confirmation here and an OS prompt. Apps that use certificate pinning will refuse the connection and show as "Rejected".</p>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            CA: {ca?.exists ? <Badge cls="bg-emerald-500/15 text-emerald-300 ring-emerald-500/40">generated</Badge> : <Badge>not generated</Badge>}
            {ca?.exists && (ca.trusted ? <Badge cls="bg-emerald-500/15 text-emerald-300 ring-emerald-500/40">trusted by {os.name}</Badge> : <Badge cls="bg-amber-500/15 text-amber-300 ring-amber-500/40">not trusted</Badge>)}
            {ca?.fingerprint && <span className="font-mono text-zinc-500" title="SHA-256 fingerprint">{ca.fingerprint}</span>}
            {ca?.notAfter && <span className="text-zinc-500">expires {fmtDateTime(ca.notAfter)}</span>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => act(() => api.caGenerate(), 'CA generated')} disabled={ca?.exists} title={ca?.exists ? 'A CA already exists' : ''}>Generate CA</Button>
            <Button variant="primary" disabled={!ca?.exists || ca?.trusted} onClick={() => setAction('ca-install')}>Install and trust CA...</Button>
            <Button variant="danger" disabled={!ca?.exists || !ca?.trusted} onClick={() => setAction('ca-uninstall')}>Remove trust...</Button>
            <a href={CA_CERT_URL} download="netmon-ca.pem" className={`inline-flex items-center rounded border border-zinc-700 bg-zinc-800 px-3 py-1 hover:bg-zinc-700 ${ca?.exists ? '' : 'pointer-events-none opacity-50'}`}>Download certificate (PEM)</a>
          </div>
          <Check label="Intercept HTTPS (decrypt TLS via the proxy)" checked={cfg.proxy.interceptHTTPS} onChange={(b) => upd((c) => { c.proxy.interceptHTTPS = b })}
            hint="Requires a trusted CA. When off, HTTPS is tunnelled and only host/port/size metadata is visible." />
        </div>
      </Card>

      <Card title="System proxy">
        <div className="space-y-3">
          <p className="text-zinc-400">netmon can point the {os.name} system HTTP/HTTPS proxy at itself so that proxy-aware apps are routed through it. Your original proxy settings are saved first and restored when you disable this or when netmon exits cleanly. Apps that ignore the system proxy are not affected and remain visible only via packet capture.</p>
          <div className="text-xs">Status: {px?.systemProxyEnabled ? <Badge cls="bg-emerald-500/15 text-emerald-300 ring-emerald-500/40">system proxy -&gt; {px.addr}</Badge> : <Badge>system proxy not modified</Badge>} {px?.services?.length ? <span className="text-zinc-500">services: {px.services.join(', ')}</span> : null}</div>
          <div className="flex gap-2">
            <Button variant="primary" disabled={px?.systemProxyEnabled} onClick={() => setAction('proxy-enable')}>Enable system proxy...</Button>
            <Button disabled={!px?.systemProxyEnabled} onClick={() => setAction('proxy-disable')}>Disable and restore original</Button>
          </div>
        </div>
      </Card>

      <Card title="Capture">
        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-2">
            <Check label="Packet capture enabled" checked={cfg.capture.enabled} onChange={(b) => upd((c) => { c.capture.enabled = b })} hint={os.capture} />
            <Check label="Record raw packets (pcap files)" checked={cfg.capture.rawPackets.enabled} onChange={(b) => upd((c) => { c.capture.rawPackets.enabled = b })} hint="Stores full packets on disk. Off by default; may contain sensitive data." />
            <Check label="Promiscuous mode" checked={cfg.capture.promiscuous} onChange={(b) => upd((c) => { c.capture.promiscuous = b })} />
            <Num label="Snap length (bytes)" min={128} value={cfg.capture.snaplen} onChange={(n) => upd((c) => { c.capture.snaplen = n })} />
            <Field label="BPF filter"><input className={inp} disabled={os.windows} value={cfg.capture.bpfFilter} placeholder={os.windows ? "not supported by the Windows capture backend" : "e.g. not port 22"} onChange={(e) => upd((c) => { c.capture.bpfFilter = e.target.value })} /></Field>
            <Field label="Privileged agent socket" hint="Unix socket of a root helper, if you use one."><input className={inp} value={cfg.capture.agentSocket} onChange={(e) => upd((c) => { c.capture.agentSocket = e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-2">
              <Num label="Raw pcap file size (MB)" min={1} value={cfg.capture.rawPackets.maxFileMB} onChange={(n) => upd((c) => { c.capture.rawPackets.maxFileMB = n })} />
              <Num label="Raw pcap files kept" min={1} value={cfg.capture.rawPackets.maxFiles} onChange={(n) => upd((c) => { c.capture.rawPackets.maxFiles = n })} />
            </div>
          </div>
          <fieldset className="space-y-1">
            <legend className="text-xs text-zinc-400">Interfaces</legend>
            <Check label="Automatic (all up interfaces)" checked={auto} onChange={(b) => upd((c) => { c.capture.interfaces = b ? ['auto'] : (ifaces.data ?? []).filter((i) => i.selected).map((i) => i.name).slice(0, 1) })} />
            <ErrorBox error={ifaces.error} />
            <ul className="max-h-64 space-y-0.5 overflow-auto rounded border border-line p-1">
              {(ifaces.data ?? []).map((i) => (
                <li key={i.name}><label className="flex items-center gap-2 px-1 hover:bg-zinc-800/50">
                  <input type="checkbox" disabled={auto} checked={auto ? i.up : cfg.capture.interfaces.includes(i.name)} onChange={(e) => toggleIface(i.name, e.target.checked)} />
                  <span className="font-mono">{i.name}</span><Badge>{i.kind}</Badge>{!i.up && <Badge cls="text-zinc-500">down</Badge>}
                  <span className="truncate text-[11px] text-zinc-500">{i.addresses.join(', ')}</span>
                </label></li>
              ))}
            </ul>
          </fieldset>
        </div>
      </Card>

      <Card title="Proxy">
        <div className="grid gap-3 md:grid-cols-2">
          <Check label="HTTP/HTTPS proxy enabled" checked={cfg.proxy.enabled} onChange={(b) => upd((c) => { c.proxy.enabled = b })} />
          <Field label="Listen address (loopback only)"><input className={inp} value={cfg.proxy.listen} onChange={(e) => upd((c) => { c.proxy.listen = e.target.value })} /></Field>
          <Field label="Upstream proxy" hint="Optional, e.g. http://corp-proxy:3128"><input className={inp} value={cfg.proxy.upstreamProxy} onChange={(e) => upd((c) => { c.proxy.upstreamProxy = e.target.value })} /></Field>
          <Num label="Max concurrent connections" min={1} value={cfg.proxy.maxConcurrentConnections} onChange={(n) => upd((c) => { c.proxy.maxConcurrentConnections = n })} />
          <Field label="Exclude domains from interception"><TagInput id="ex-dom" values={cfg.proxy.excludeDomains} placeholder="*.apple.com" onChange={(v) => upd((c) => { c.proxy.excludeDomains = v })} /></Field>
          <Field label="Exclude processes from interception"><TagInput id="ex-proc" values={cfg.proxy.excludeProcesses} placeholder="process or app name" onChange={(v) => upd((c) => { c.proxy.excludeProcesses = v })} /></Field>
          <Field label="Network services to configure" hint="Empty = all enabled services"><TagInput id="ns" values={cfg.proxy.networkServices} placeholder="Wi-Fi" onChange={(v) => upd((c) => { c.proxy.networkServices = v })} /></Field>
          <Field label="Dashboard listen address (loopback only, restart)"><input className={inp} value={cfg.listen} onChange={(e) => upd((c) => { c.listen = e.target.value })} /></Field>
        </div>
      </Card>

      <Card title="Payloads and storage">
        <div className="grid gap-3 md:grid-cols-3">
          <Num label="Max request body (KB)" value={cfg.payload.maxRequestBodyKB} onChange={(n) => upd((c) => { c.payload.maxRequestBodyKB = n })} />
          <Num label="Max response body (KB)" value={cfg.payload.maxResponseBodyKB} onChange={(n) => upd((c) => { c.payload.maxResponseBodyKB = n })} />
          <Num label="Max decompressed (KB)" min={1} value={cfg.payload.maxDecompressedKB} onChange={(n) => upd((c) => { c.payload.maxDecompressedKB = n })} />
          <Num label="Inline body max (KB)" value={cfg.storage.inlineBodyMaxKB} onChange={(n) => upd((c) => { c.storage.inlineBodyMaxKB = n })} />
          <Num label="Rotate file size (MB)" min={1} value={cfg.storage.maxFileMB} onChange={(n) => upd((c) => { c.storage.maxFileMB = n })} />
          <Num label="Max disk usage (MB)" min={16} value={cfg.storage.maxDiskMB} onChange={(n) => upd((c) => { c.storage.maxDiskMB = n })} />
          <Num label="Retention (days, 0 = forever)" value={cfg.storage.retentionDays} onChange={(n) => upd((c) => { c.storage.retentionDays = n })} />
          <Num label="Event queue size" min={100} value={cfg.storage.eventQueueSize} onChange={(n) => upd((c) => { c.storage.eventQueueSize = n })} />
          <Num label="In-memory index entries" min={1000} value={cfg.storage.maxIndexEntries} onChange={(n) => upd((c) => { c.storage.maxIndexEntries = n })} />
          <Check label="Compress completed files (gzip)" checked={cfg.storage.compressCompleted} onChange={(b) => upd((c) => { c.storage.compressCompleted = b })} />
        </div>
      </Card>

      <Card title="Privacy and redaction">
        <div className="space-y-3">
          <Check label="Redact sensitive values" checked={cfg.privacy.redact} onChange={(b) => upd((c) => { c.privacy.redact = b })} hint="Replaces Authorization, Cookie, Set-Cookie, API keys, tokens and passwords with [REDACTED] before storing." />
          <Field label="Extra keys to redact (headers, query and JSON/form fields)"><TagInput id="rk" values={cfg.privacy.extraRedactKeys} placeholder="x-my-secret" onChange={(v) => upd((c) => { c.privacy.extraRedactKeys = v })} /></Field>
          <div className="rounded border border-red-500/40 bg-red-950/30 p-3">
            <Check label="Unsafe: capture unredacted" checked={cfg.privacy.unsafeCaptureUnredacted}
              onChange={(b) => (b ? setAction('unsafe') : upd((c) => { c.privacy.unsafeCaptureUnredacted = false }))}
              hint="Stores credentials, tokens and cookies in clear text on disk and in exports." />
          </div>
        </div>
      </Card>

      <div className="fixed bottom-0 left-40 right-0 z-20 flex items-center gap-3 border-t border-line bg-[#1a1a1d]/95 px-4 py-2">
        <Button variant="primary" disabled={!dirty || saving} onClick={save}>{saving ? 'Saving...' : 'Save settings'}</Button>
        <Button disabled={!dirty} onClick={() => { setDirty(false); if (remote) setCfg(structuredClone(remote)) }}>Discard changes</Button>
        {dirty && <span className="text-xs text-amber-300">Unsaved changes</span>}
      </div>

      <ConfirmDialog open={action === 'ca-install'} title="Install and trust the netmon CA?" confirmLabel="Install CA" onClose={() => setAction(null)} onConfirm={() => act(() => api.caInstall(), 'CA install requested')}>
        <p>This adds the netmon root CA to your {os.store} as a trusted certificate so decrypted HTTPS can be validated by your apps.</p>
        <p><b>{os.prompt}</b> Nothing is trusted silently. Anyone with access to the CA private key (stored under your netmon data directory) could impersonate websites to this Mac, so keep it private and remove trust when you are done.</p>
      </ConfirmDialog>
      <ConfirmDialog open={action === 'ca-uninstall'} danger title="Remove CA trust?" confirmLabel="Remove trust" onClose={() => setAction(null)} onConfirm={() => act(() => api.caUninstall(), 'CA trust removal requested')}>
        <p>This removes the netmon CA from the {os.store}. The OS may ask you to authenticate. HTTPS interception will stop working until trust is re-installed.</p>
      </ConfirmDialog>
      <ConfirmDialog open={action === 'proxy-enable'} title={`Change ${os.name} system proxy?`} confirmLabel="Enable system proxy" onClose={() => setAction(null)} onConfirm={() => act(() => api.proxyEnable(), 'System proxy enabled')}>
        <p>netmon will set the HTTP and HTTPS proxy of {px?.services?.length ? <b>{px.services.join(', ')}</b> : 'your enabled network services'} to <code>{px?.addr ?? cfg.proxy.listen}</code> using {os.windows ? 'the per-user Internet Settings (WinINET) registry values' : <code>networksetup</code>}.</p>
        <p>Your <b>original proxy settings are saved first</b> and restored when you click "Disable and restore original" or when netmon exits normally. If netmon crashes, the saved settings are restored at its next start. You can also restore manually in System Settings &gt; Network &gt; Proxies.</p>
      </ConfirmDialog>
      <ConfirmDialog open={action === 'proxy-disable'} title="Restore original proxy settings?" confirmLabel="Restore" onClose={() => setAction(null)} onConfirm={() => act(() => api.proxyDisable(), 'Original proxy settings restored')}>
        <p>The system proxy settings saved before netmon changed them will be restored.</p>
      </ConfirmDialog>
      <ConfirmDialog open={action === 'unsafe'} danger requireText="capture unredacted" title="Capture unredacted data?" confirmLabel="Turn on unredacted capture" onClose={() => setAction(null)}
        onConfirm={() => { upd((c) => { c.privacy.unsafeCaptureUnredacted = true }); setAction(null) }}>
        <p className="text-red-200"><b>Warning.</b> With this enabled, passwords, session cookies, bearer tokens and API keys seen in traffic will be written to disk and included in exports in clear text, and shown in this dashboard.</p>
        <p>Only enable this on a machine you fully control, for short debugging sessions, and delete the session afterwards. The change takes effect after you click "Save settings".</p>
      </ConfirmDialog>
    </div>
  )
}
