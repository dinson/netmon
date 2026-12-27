# netmon – Architecture

## 1. Environment findings (macOS 15, arm64, Go 1.25)

| Capability | Finding | Decision |
|---|---|---|
| libpcap | Ships in the SDK (`pcap.h`, `libpcap.tbd`, v1.10.1). `gopacket/pcap` links via cgo with Command Line Tools only. | Use gopacket + libpcap. |
| BPF devices | `/dev/bpf*` are `root:wheel 0600`. An unprivileged process cannot capture. | **Privilege split**: a tiny `netmon capture-agent` (root) opens libpcap and forwards raw frames over a user-owned `0600` unix socket. Everything else (parsing, flows, proxy, API, UI) runs as the normal user. If `/dev/bpf*` is readable (ChmodBPF) the main process captures directly. |
| Process attribution | `libproc` (`proc_listpidinfo`/`proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`) gives the kernel's socket→pid table without root for same-user processes (root for others). | Primary mechanism, via cgo in `internal/platform/darwin`. A tuple table is refreshed on a short cadence plus on-demand for proxy clients. |
| PKTAP | `pktap` pseudo-interface embeds pid/comm per packet, but requires root and private-ish headers. | Evaluated, **not used**: libproc covers the need without extending the privileged surface. Documented as a future option. |
| Network Extension | `NEFilterDataProvider`/`NEAppProxyProvider` need the `com.apple.developer.networking.networkextension` entitlement, a Developer ID/Apple Developer Program signature, and a notarized host app with a system-extension install flow. Not available for a `go build` binary. | Not implemented; best alternative = libproc + PKTAP-free correlation. Documented in README. |
| `lsof` | Slow, shell-out. | Used by `netmon doctor` only as a diagnostic cross-check. |
| System proxy | `networksetup -setwebproxy/-setsecurewebproxy` per network service. | Wrapped in `internal/platform/darwin` behind a `Runner` interface; original settings persisted to `data/proxy-state.json` *before* any change; restored on shutdown, via `netmon proxy restore`, and by a detached watchdog process if the main process dies. |
| Trust store | `security add-trusted-cert` (login keychain, triggers macOS auth prompt). | Only ever run from explicit `netmon ca install` / UI confirm. |

### Windows port

`internal/platform` is the only package with OS-specific code; everything else is shared. Common logic (proxy state/restore, WinINET value handling, socket-table parsing, CA fingerprints) lives in files without build tags and is tested on every OS; thin per-OS files (`*_darwin.go`, `*_windows.go`, `*_other.go`) hold the system calls.

| Concern | macOS | Windows |
|---|---|---|
| Capture source | gopacket/libpcap (cgo) on `/dev/bpf*` | pure-Go raw sockets, `WSAIoctl(SIO_RCVALL)`, IPv4 only, link type RAW |
| Capture privilege | root agent, `LOCAL_PEERCRED` uid check | elevated agent, token file with NTFS ACL (unix sockets carry no peer credentials) |
| Socket to pid | libproc `PROC_PIDFDSOCKETINFO` | `GetExtendedTcpTable` / `GetExtendedUdpTable` |
| Process details | `proc_pidinfo`, bundle via `plutil`, `codesign` | `QueryFullProcessImageName`, version resource, Toolhelp32, Authenticode via PowerShell |
| System proxy | `networksetup` per service | HKCU Internet Settings values + `InternetSetOption` notification |
| Trust | `security add-trusted-cert` | `certutil -user -addstore Root` |
| Crash restore | detached watchdog (`Setsid`) | detached watchdog (`DETACHED_PROCESS`) |
| Secret files | `chmod 600` | `icacls /inheritance:r /grant:r` |

## 2. Component map

```
  capture-agent (root, optional)          netmon (user)
  libpcap ──raw frames──▶ unix sock ─┐
  libpcap (if /dev/bpf readable) ────┴▶ capture.Engine ──▶ flows, DNS, TLS, QUIC, HTTP hints ─┐
                                                                                              ▼
  proxy.Server (CONNECT/MITM/h2/ws) ─── http_transaction, websocket_message ───▶ pipeline.Pipeline
        │  client tuple ─▶ process.Resolver (libproc)                                  │ redact → seq → index/store → stats → SSE hub
        └─ upstream tuple ─▶ correlation.Linker ◀── flow table (capture)               ▼
                                                              storage.Session (JSONL+payloads+pcap) ─▶ api (REST/SSE) ─▶ React UI (embedded)
```

* **events** – the single normalized schema (`schemaVersion` 1). All sources emit `*events.Event` into a `Sink`.
* **pipeline** – bounded queue (non-blocking `Emit`, drop+count on overflow), a single worker: redaction → sequence → storage → statistics → stream hub.
* **storage** – per-session directory. Append-only JSONL, producer-side offset accounting, async writer goroutine, size rotation, optional gzip of completed files, partial-tail recovery, retention + disk budget janitor, payload side files, bounded in-memory *index* (summary + file offset) – never the full history.
* **capture** – frame decoding (gopacket layers), flow table keyed by 5-tuple+interface, minimal bidirectional TCP reassembly of the first bytes of each direction (enough for TLS handshakes and HTTP heads), DNS pairing, TLS/QUIC/WebSocket/HTTP detection, rotating PCAP via `pcapgo`.
* **proxy** – stdlib HTTP server + `x/net/http2`; own MITM (leaf certs minted from the local CA). No silent downgrades: h2 is offered to clients and used to upstreams when negotiated. Upstream TLS verification is always on.
* **process** – `Resolver` interface; darwin implementation = libproc snapshot table + history window, with confidence `exact | correlated | unknown`.
* **correlation** – links proxy upstream sockets to wire flows (same 4-tuple) so wire bytes are not double counted and flows inherit the true client process.
* **api** – `net/http` mux, Host/Origin validation, session cookie + CSRF token, uniform JSON errors, SSE.
* **security** – redaction, path safety, token helpers.

## 3. Byte accounting (no double counting)

* `byteBasis: "wire"` – flow events (`connection_close`, `network_flow`): L3 bytes seen on the interface.
* `byteBasis: "payload"` – proxy events: HTTP body bytes after TLS removal.
* Loopback legs to the proxy (client → 127.0.0.1:8888) are tagged `viaProxy` and excluded from totals.
* An `http_transaction` that is linked to a wire flow (`flowId` present) adds **no** bytes to totals; unlinked ones (capture off) add their payload bytes.

## 4. Known limits (surfaced in the dashboard)

Cert-pinned apps, apps ignoring the system proxy, QUIC/HTTP3, DoH/DoT, ECH, VPN overlays, and unattributed short-lived sockets cannot be fully inspected. They are labelled, never faked.

## 5. Implementation checklist

- [x] Phase 1 – event model, JSONL storage, capture, flows, REST+SSE, dashboard
- [x] Phase 2 – proxy, MITM, CA, inspection UI
- [x] Phase 3 – process attribution, DNS/TLS correlation, apps/destinations, filters, sessions
- [x] Phase 4 – tests (`-race`), benchmarks, hardening, packaging, docs
(see git-less progress in the final report; every item has code and tests where listed in README)
