<<<<<<< HEAD
# netmon
Network monitor for Mac and PC.
=======
# netmon — network traffic and API monitor for macOS and Windows

A locally hosted traffic inspector for **macOS and Windows 10/11**: passive packet capture (Wireshark-style), a per-application view (Little Snitch-style) and an intercepting HTTP/HTTPS proxy (Proxyman-style) in **one Go binary** with an embedded React dashboard at `http://127.0.0.1:8080`.

* Everything stays on this Mac: it binds only to `127.0.0.1`, sends no telemetry and loads nothing from a CDN. Data is stored as plain JSONL files (no database).
* **Nothing is changed on your system without your explicit approval**: no certificate is trusted, no system proxy is set and no firewall is touched unless you run the specific command or press the specific confirmed button.
* Secrets (Authorization, cookies, API keys, passwords, tokens, sensitive query parameters) are redacted **before** anything is stored or shown.

## Requirements

| What | Why |
|---|---|
| macOS 13+ (developed on macOS 15, Apple silicon) **or** Windows 10 / 11 | libproc + networksetup / iphlpapi + WinINET |
| macOS only: Xcode Command Line Tools (`xcode-select --install`) | cgo, libpcap headers (ships with the SDK). Windows needs no C toolchain |
| Go 1.25 or newer | build |
| Node 20 or newer and npm | build the dashboard (only needed to rebuild it) |

No other dependencies. Go modules are fetched on first build.

## Windows

netmon runs on Windows 10 / 11 (x64 and arm64) with the same dashboard, CLI, storage format and proxy. The Windows build is **pure Go (no cgo, no Npcap)**, so it cross-compiles from any machine: `make build-windows` produces `netmon-windows-amd64.exe` / `netmon-windows-arm64.exe`. To build on Windows itself you only need Go and Node (`cd frontend && npm ci && npm run build`, then `go build -o netmon.exe ./cmd/netmon`).

| Feature | macOS | Windows |
|---|---|---|
| Passive capture | libpcap via `/dev/bpf*` | Raw sockets with `SIO_RCVALL`, IPv4 only (see limits below) |
| Privilege for capture | `sudo netmon capture-agent` or ChmodBPF | `netmon capture-agent` in an **Administrator** PowerShell (or `scripts\start-capture-agent.ps1`, which asks via UAC) |
| Agent authentication | kernel peer-uid check | token file readable only by your account (NTFS ACL) |
| Process attribution | libproc | `GetExtendedTcpTable` / `GetExtendedUdpTable` (iphlpapi) |
| System proxy | `networksetup` per network service | Per-user WinINET registry values (`HKCU\...\Internet Settings`) + change notification; any PAC script is suspended and restored |
| CA trust | login keychain (`security`) | current user's Trusted Root store (`certutil -user`), Windows shows its own confirmation |
| Default data dir | `./data` | `%LOCALAPPDATA%\netmon\data` (stable even from an elevated shell) |
| Secret files | mode 0600 | `icacls`: inheritance removed, only your account has access |

Quick start on Windows (PowerShell):

```powershell
.\netmon.exe doctor
.\netmon.exe start --open                 # dashboard + proxy, no admin needed
# optional, second window started with "Run as administrator" (or scripts\start-capture-agent.ps1):
.\netmon.exe capture-agent
# HTTPS inspection, same three explicit steps as on macOS:
.\netmon.exe ca generate; .\netmon.exe ca install; .\netmon.exe https enable
.\netmon.exe proxy enable                 # asks first; restore with: .\netmon.exe proxy disable | restore
```

Windows specifics and limits:

* **Capture backend**: Windows hands every IPv4 datagram on an interface to a raw socket in `RCVALL` mode. There is no Ethernet header, **no IPv6, no loopback traffic**, no BPF filter and no kernel drop counters; the firewall or NIC may hide packets. Traffic through the netmon proxy is unaffected by these limits (the proxy sees everything routed to it, IPv6 included). Npcap is deliberately not required; an Npcap backend would add IPv6/loopback capture but needs a driver install and cgo.
* **Browsers**: Chrome and Edge follow the WinINET system proxy and the Windows trust store, so `proxy enable` + `ca install` decrypts them. **Firefox** has its own trust store and proxy settings and needs its own configuration. Many Windows apps (Go, Python, Node, curl without `-x`) ignore the system proxy and read `HTTPS_PROXY` instead.
* **Crash safety**: original WinINET values are written to `proxy-state.json` before the change. A detached watchdog process (`netmon proxy-watchdog`) restores them if netmon is killed; closing the console window or Ctrl+C restores them as well. Manual fallback: `netmon proxy restore`, or Settings → Network & Internet → Proxy.
* **Attribution**: unelevated netmon sees all sockets, but cannot open some protected/system processes: those show their image name only (`System`, `svchost`) and no path or signature. Code signature = Authenticode (via PowerShell, asynchronous).
* Windows Defender SmartScreen may warn about an unsigned `netmon.exe` you built yourself; netmon does not self-sign.
* The Windows port is cross-compiled and unit-tested for its OS-independent logic (proxy registry values, socket-table parsing, state restore) on macOS; the OS calls themselves (registry, iphlpapi, raw sockets, certutil) need to be exercised on a real Windows machine: run `go test ./...` and `netmon doctor` there.

## Build

```sh
make build        # npm ci + vite build (embedded) + go build  -> ./netmon
# or, if you do not want to rebuild the frontend (internal/webui/dist is already built):
make build-go
```

Verify: `make race` (all tests with the race detector), `make bench`.

## Run

> Shown with macOS shell syntax (`./netmon`). On Windows use `.\netmon.exe` and the differences in the [Windows](#windows) section (capture agent, CA, system proxy and data directory work differently there).

```sh
./netmon doctor           # checks privileges, interfaces, CA, proxy state; tells you what to fix
./netmon start --open     # starts the dashboard and opens it in your browser
```

The start banner looks like this:

```
Dashboard: http://127.0.0.1:8080
HTTP proxy: 127.0.0.1:8888
Packet capture: Active (agent, [en0 lo0])
HTTPS inspection: Off (enable with `netmon https enable` after `netmon ca install`)
Storage: ./data/
```

`start` also prints a **single-use sign-in link**. Opening it sets an HttpOnly session cookie; the CLI uses a separate token kept in `data/runtime.json` (mode 0600). `netmon open` mints a fresh link while it is running.

Without any privileges you immediately get the proxy view: point an app at `127.0.0.1:8888` (for example `curl -x http://127.0.0.1:8888 http://example.com`) and every request appears with its process attributed.

### 1. Passive packet capture (needs privileges — your choice of two)

macOS only lets root read `/dev/bpf*`. netmon keeps the dashboard unprivileged and offers:

**Option A — capture agent (recommended, nothing permanent installed).** In a second terminal:

```sh
sudo ./netmon capture-agent --data ./data
```

The agent (only libpcap + a socket, a few hundred lines) forwards raw frames over a Unix socket that is mode 0600, owned by you, and checks the peer's uid. Then run `./netmon start` as yourself. Stop it with Ctrl+C.

**Option B — ChmodBPF (permanent, no sudo at run time).** Same approach as Wireshark:

```sh
sudo sh scripts/install-chmodbpf.sh        # read the script first; log out/in afterwards
sudo sh scripts/uninstall-chmodbpf.sh      # to undo
```

Use `--no-capture` to run proxy-only. Optional rolling PCAPNG recording is configured in Settings or `config.json` (`capture.rawPackets`: `enabled`, `maxFileMB`, `maxFiles`).

### 2. HTTPS inspection (opt-in, three explicit steps)

```sh
./netmon ca generate      # creates a unique CA in data/certificates (key mode 0600). Trusts nothing.
./netmon ca install       # adds it to YOUR login keychain as trusted. Asks for confirmation, then macOS asks again.
./netmon https enable     # turns on decryption in the proxy
```

Undo: `./netmon ca uninstall` (removes it from the keychain), `./netmon ca delete` (removes the files), `./netmon https disable`.

The CA private key never leaves the machine and is never logged. Anyone who obtains it could impersonate any site to this Mac: uninstall the CA when you finish. Upstream certificate verification is **never** disabled. If an app rejects the netmon certificate (certificate pinning) netmon does not bypass it — the connection is recorded as `client_rejected_certificate` with metadata only. Add domains/processes to *Excluded domains* in Settings to tunnel them without decryption.

### 3. Route apps through the proxy

Per app: set the proxy to `127.0.0.1:8888` (HTTP and HTTPS), or `HTTPS_PROXY=http://127.0.0.1:8888`.

System-wide (approval required, reversible):

```sh
./netmon proxy enable     # shows what it will change and asks first; needs `netmon start` running
./netmon proxy disable    # restores the original settings
./netmon proxy restore    # emergency restore from data/proxy-state.json (also after a crash)
```

The original settings are written to `data/proxy-state.json` *before* any change. They are restored on normal shutdown and on SIGINT/SIGTERM, a detached watchdog restores them if netmon is killed (`kill -9`) or crashes, and `netmon start` restores a stale state left by a dead owner. `--system-proxy` on `start` performs the same prompt-guarded action; `--yes` skips the prompt (do not use it casually).

### Other commands

```
netmon status                          what is running
netmon interfaces                      capture interfaces and which are selected
netmon sessions list
netmon export --session latest --format har --out traffic.har [--filter domain=example.com --filter status=5xx]
                                       formats: jsonl | json | csv | har
netmon open                            open the dashboard of the running instance
netmon start --listen 127.0.0.1:9000 --proxy-listen 127.0.0.1:9999 --data /path --no-record --log-level debug
```

Data directory: `./data` (or `$NETMON_DATA`, or `--data`).

## The dashboard

Overview (totals, throughput, top apps/domains, protocol and status distribution, honest *visibility limitations*), Traffic (virtualised table, live stream, filters on app/process/domain/IP/CIDR/port/protocol/method/status/type/size/duration/time/inspection state, search, sortable columns, export), a detail panel for each event (Overview, Request, Response, Headers, Payload, Timing, TLS, DNS, Process, Related, Raw JSON — JSON/text/hex/image bodies, copy as cURL), Applications, Destinations, Connections, Sessions (new/stop/delete/export), Settings.

Event sources: `packet_capture`, `http_proxy`, `https_proxy`, `process_monitor`. Every row says whether its content is *decrypted*, *plaintext*, *metadata only*, *passthrough* or *rejected by the client*.

## Storage layout

```
data/
  config.json                     settings (0600)
  runtime.json                    pid, address and CLI token of the running instance (0600, removed on exit)
  proxy-state.json                original system proxy settings while netmon owns the proxy
  certificates/netmon-ca.{pem,key}
  sessions/<id>/
     session.json  stats.json
     events-000001.jsonl[.gz]     append-only, rotated by size, completed files gzipped
     payloads/<eventId>.<part>    large bodies (truncated at the configured cap), side files
     pcap/capture-*.pcapng        optional raw capture
```

A partially written final line (crash, power loss) is detected and truncated on the next open. Retention (days) and a disk budget delete the oldest completed files first. The in-memory index holds only summaries plus file offsets and is capped.

## Security model

* Listens on `127.0.0.1` only (non-loopback addresses are rejected by config validation).
* Host header allow-list (DNS-rebinding defence), Origin check, SameSite session cookie, CSRF token on every state-changing request, JSON content-type enforcement, 1 MiB body cap, CSP/nosniff headers, payloads served only as `application/octet-stream` downloads, path-traversal-safe IDs.
* Operations that change your system (`/api/proxy/enable`, `/api/ca/install`, uninstall) require an explicit `confirm`, and the dashboard asks before sending it.
* The privileged capture agent has no network and no parsing code; the parser, proxy and web server run as you.
* Redaction defaults on. The only way to store secrets is `--unsafe-no-redaction` or `privacy.unsafeCaptureUnredacted` in `config.json`, with a warning.

## Process attribution

Via `libproc` (Windows: `iphlpapi` socket tables, same confidence model) (`proc_pidfdinfo` socket tables), polled every ~750 ms and on demand. Confidence is shown on every row:

* **exact** — the full 4-tuple was found in the kernel socket table (proxy clients are resolved this way).
* **correlated** — matched from a recent history window, or by local port for an unconnected UDP socket, only when unambiguous.
* **unknown** — otherwise. netmon never guesses.

Unprivileged netmon sees only your own processes' sockets; root processes (and other users) show as unknown unless you run netmon with elevated rights, which is deliberately not the default. DNS queries made through the system resolver are attributed to `mDNSResponder`, which is what actually sent them.

## Limitations (also shown in the dashboard)

* **Certificate pinning**: pinned apps refuse the netmon CA and are shown as metadata only. netmon will not bypass pinning.
* **Apps ignoring the system proxy** are visible only through passive metadata (addresses, SNI, ALPN, sizes, timing, certificate details for TLS 1.2).
* **TLS 1.3** encrypts certificates and the handshake after ServerHello: only SNI, ALPN, versions are visible. **ECH** hides the real SNI.
* **QUIC / HTTP/3** is encrypted end to end; netmon reads SNI/ALPN from QUIC v1 Initial packets and labels the rest. It does **not** block QUIC or downgrade protocols.
* **DoH/DoT** DNS is not observable; encrypted resolvers are flagged.
* **VPNs/tunnels**: the same traffic may appear on the tunnel (cleartext) and the physical interface (encrypted); tunnel traffic is labelled.
* IPv6 packets with extension headers are decoded to L3 only.
* Stopping the capture session does not stop the proxy forwarder.
* **Network Extension / PKTAP are not used.** A content filter (`NEFilterDataProvider`) needs the `com.apple.developer.networking.networkextension` entitlement, an Apple Developer ID–signed and notarised app bundle and a system-extension approval flow; a `go build` binary cannot carry that. PKTAP needs root and private headers; libproc gives comparable attribution without enlarging the privileged surface.
* Does not modify the firewall and does not block traffic.

## Troubleshooting

`./netmon doctor` is the first stop. Common cases: *capture unavailable* → start the agent (or install ChmodBPF); *CA not trusted* → `netmon ca install`; *internet broken after a crash* → `netmon proxy restore` (or System Settings → Network → your service → Details → Proxies).

## Development

```sh
cd frontend && npm install && VITE_MOCK=1 npm run dev   # UI against built-in mock data
make race && make bench
```

Layout: `cmd/netmon` (CLI) · `internal/{events,config,security,storage,statistics,stream,pipeline,platform/darwin,process,certificates,correlation,protocol,capture,proxy,app,api,webui}` · `frontend/` · `docs/ARCHITECTURE.md`, `docs/API.md`.
>>>>>>> 49b952a (mac and win build)
