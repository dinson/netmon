# netmon HTTP API contract (frontend ⇄ backend)

Base: same origin as the dashboard (`http://127.0.0.1:8080`). All responses JSON unless noted.
**Auth**: the page is opened with `/?token=…`; the server sets an HttpOnly session cookie and redirects to `/`. All `/api/*` calls just use `fetch(url, {credentials:"same-origin"})`.
**CSRF**: every non-GET request must send header `X-CSRF-Token: <value of cookie netmon_csrf>` (readable cookie) and `Content-Type: application/json`.
**401** (`code: "unauthorized"`) means the session is gone → show "run `netmon open` to reopen the dashboard".
**Errors**: `{"error":{"code":"invalid_argument","message":"...","details":{}}}` with 4xx/5xx.

Go source of truth for shapes: `internal/events/events.go` (full Event), `internal/events/summary.go` (Summary = table row), `internal/config/config.go` (settings).

## Endpoints

### GET /api/status
```
{ version, startedAt, uptimeSec, platform:{os,arch,macos},
  dashboard:"127.0.0.1:8080",
  session:{id,name,status,startedAt,eventCount}|null,
  capture:{ running, mode:"local"|"agent"|"off", interfaces:string[], error?:string, packetsSeen, packetsDropped, rawRecording:boolean, hint?:string },
  proxy:{ listening, addr, interceptHTTPS, systemProxyEnabled, services:string[], activeConnections },
  ca:{ exists, trusted, fingerprint?, notAfter?, path?, subject? },
  pipeline:{ queueLen, queueCap, droppedEvents, storageErrors, writerQueueLen, eventsTotal },
  privileges:{ isRoot, bpfReadable, agentSocketPresent },
  unsafeUnredacted:boolean, redaction:boolean, csrf:string }
```
### GET /api/interfaces
`[{name, flags:string[], addresses:string[], up, loopback, vpn, selected, kind:"wifi"|"ethernet"|"loopback"|"vpn"|"other"}]`
### GET /api/events
Query: `session`(id, default current) `limit`(1-1000, default 200) `cursor` `order`(desc default|asc) `sort`(ts|bytesSent|bytesRecv|durMs|status|app|host|dstPort|reqSize|respSize) `dir`(asc|desc) `q`(full-text over app/host/url/ips/method/status) `type`(csv of event types; default excludes connection_open) `source` `app` `pid` `domain` `ip` `cidr` `url` `method`(csv) `status`(csv: `200`,`4xx`,`500-599`) `protocol`(csv) `port` `iface` `direction` `contentType` `from` `to`(RFC3339 or unix-ms) `payload`(true|false) `minSize` `maxSize` `inspection`(csv of decrypted|plaintext|metadata_only|passthrough|rejected|none) `confidence`
Response: `{ events: Summary[], nextCursor:string ("" when no more), total:number, indexTruncated:boolean }`
Summary fields: see `Summary` (ts = unix ms; `inspection` ∈ decrypted|plaintext|metadata_only|passthrough|rejected|none; `reason` explains why payload isn't visible).
### GET /api/events/{id}?session=
Full `Event` JSON (events.go). Bodies: `http.request.body` / `http.response.body` are `Body` objects: small text in `inline`, otherwise `payloadRef` → fetch via payload endpoint.
### GET /api/events/{id}/payload?part=request|response|ws&session=
Raw bytes, always `Content-Type: application/octet-stream`, `Content-Disposition: attachment`. Read with `arrayBuffer()`; NEVER inject as HTML.
### GET /api/events/stream  (SSE)
Same filter query params as /api/events (type, app, …). Messages: `event: event` + `id: <seq>` + `data: <Summary JSON>`; `event: dropped` `data: {"count":n}` when this client was too slow; `event: reset` when Last-Event-ID is too old; comment heartbeats every 15s. Use `EventSource` (auto reconnect).
### GET /api/applications?session=
`[{key,name,bundleId,path,pids:number[],requests,connections,activeConnections,bytesSent,bytesReceived,domains:string[] (top 20),domainCount,protocols:{[proto]:count},firstSeen,lastSeen (unix ms),confidence:{exact,correlated,unknown}}]`
### GET /api/destinations?session=
`[{key,host,ips:string[],ports:number[],protocols:{[proto]:count},apps:string[],firstSeen,lastSeen,connections,requests,bytesSent,bytesReceived}]`
### GET /api/connections?active=true|false&limit=
Live flow table: `[{flowId,app,pid,confidence,host,srcIP,srcPort,dstIP,dstPort,transport,proto,iface,dir,state,startedAt,lastSeen,bytesSent,bytesRecv,packets,sni?,viaProxy}]`
### GET /api/statistics?session=
```
{ totals:{connections,httpRequests,activeConnections,uniqueIPs,uniqueDomains,bytesSent,bytesReceived,payloadBytesSent,payloadBytesReceived,http2xx,http3xx,http4xx,http5xx,httpErrorRate,decryptedConnections,encryptedConnections,plaintextConnections,dnsQueries,events},
  bucketSec:10, series:[{t (unix ms), bytesSent,bytesRecv,requests,connections}],
  protocols:[{name,count,bytes}], topApps:[{name,bytes,requests,connections}], topDomains:[{name,bytes,requests,connections}], topIPs:[{name,bytes,requests,connections}],
  coverage:{packetsSeen,packetsDropped,eventsDropped,storageErrors,queueUtilization (0-1),attributionExact,attributionCorrelated,attributionUnknown,captureRunning,proxyRunning},
  limitations:[{code,title,description,count}] }
```
### Sessions
`GET /api/sessions` → `[{id,name,status:"running"|"completed"|"interrupted",startedAt,endedAt?,durationSec,eventCount,sizeBytes,active}]`
`GET /api/sessions/{id}` → same + `config`, `files`.
`POST /api/sessions {name?}` → starts a NEW recording session (ends the current one). Returns the session.
`PATCH /api/sessions/{id} {name}` rename. `DELETE /api/sessions/{id}` (404/409 if active; UI must confirm first).
### Capture / proxy
`POST /api/capture/start {name?}` / `POST /api/capture/stop` → status object.
`POST /api/proxy/enable {confirm:true}` set macOS system HTTP/HTTPS proxy to netmon (original saved). `POST /api/proxy/disable` restore original.
`POST /api/https/enable` / `/api/https/disable` toggle HTTPS interception (needs CA).
`POST /api/ca/generate`, `POST /api/ca/install {confirm:true}` (macOS shows its own auth dialog), `POST /api/ca/uninstall {confirm:true}`, `GET /api/ca/cert` (PEM download).
### Settings
`GET /api/settings` → `Config` (config.go JSON). `PUT /api/settings` full Config → `{settings:Config, restartRequired:string[]}`.
### POST /api/export
Body `{session?, format:"jsonl"|"json"|"csv"|"har", filter:{…same keys as query params, as strings}}` → file download (`Content-Disposition`). Use `fetch` → `blob()`.
