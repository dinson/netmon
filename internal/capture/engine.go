package capture

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"netmon/internal/config"
	"netmon/internal/correlation"
	"netmon/internal/events"
	"netmon/internal/process"
	"netmon/internal/protocol"
)

type Deps struct {
	Sink        events.Sink
	Traffic     events.TrafficSink
	Resolver    *process.Resolver
	Linker      *correlation.Linker
	Log         *slog.Logger
	ProxyPort   func() int
	AgentSocket string                                // default agent socket path
	Source      func(opts SourceOptions) PacketSource // test hook
}

type Status struct {
	Running        bool     `json:"running"`
	Mode           string   `json:"mode"`
	Interfaces     []string `json:"interfaces"`
	Error          string   `json:"error,omitempty"`
	Hint           string   `json:"hint,omitempty"`
	PacketsSeen    uint64   `json:"packetsSeen"`
	PacketsDropped uint64   `json:"packetsDropped"`
	RawRecording   bool     `json:"rawRecording"`
	ActiveFlows    int      `json:"activeFlows"`
}

type dnsKey struct {
	client   netip.AddrPort
	id       uint16
	resolver netip.Addr
}

type dnsPending struct {
	ts     time.Time
	name   string
	qtype  string
	proc   *events.Process
	iface  string
	flowID string
}

type dnsEntry struct {
	name string
	exp  time.Time
}

type Engine struct {
	cfg  func() config.Config
	deps Deps
	log  *slog.Logger

	mu    sync.Mutex // guards everything below
	flows map[flowKey]*Flow
	byTup map[correlation.Tuple]*Flow
	local map[netip.Addr]bool
	pend  map[dnsKey]*dnsPending
	dnsC  map[netip.Addr]dnsEntry
	dec   *Decoder
	pkt   Packet

	src     PacketSource
	rec     *RawRecorder
	recDir  string
	running atomic.Bool
	status  Status
	cancel  context.CancelFunc
	done    chan struct{}
	attribQ chan *Flow

	packets atomic.Uint64
	lastErr atomic.Value
}

func NewEngine(cfg func() config.Config, d Deps) *Engine {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	return &Engine{cfg: cfg, deps: d, log: d.Log, flows: map[flowKey]*Flow{}, byTup: map[correlation.Tuple]*Flow{},
		pend: map[dnsKey]*dnsPending{}, dnsC: map[netip.Addr]dnsEntry{}, dec: NewDecoder(), attribQ: make(chan *Flow, 4096)}
}

// SetRawDir sets where PCAPNG files go (the active session's packets dir).
func (e *Engine) SetRawDir(dir string) { e.mu.Lock(); e.recDir = dir; e.mu.Unlock() }

func (e *Engine) isLocal(a netip.Addr) bool { return e.local[a.Unmap()] }

func (e *Engine) refreshLocal() {
	m := map[netip.Addr]bool{}
	for s := range LocalAddrs() {
		if a, err := netip.ParseAddr(s); err == nil {
			m[a.Unmap().WithZone("")] = true
		}
	}
	e.local = m
}

func (e *Engine) Running() bool { return e.running.Load() }

// Start begins capture; it returns an error when no packet source works.
func (e *Engine) Start(parent context.Context) error {
	if e.running.Load() {
		return errors.New("capture already running")
	}
	cfg := e.cfg()
	names := ResolveInterfaces(cfg.Capture.Interfaces)
	if len(names) == 0 {
		return e.fail(errors.New("no capture interfaces selected or available"), "")
	}
	opts := SourceOptions{Interfaces: names, Snaplen: cfg.Capture.Snaplen, Promisc: cfg.Capture.Promisc, BPF: cfg.Capture.BPFFilter}
	ctx, cancel := context.WithCancel(parent)
	in := make(chan *RawPacket, 16384)

	var src PacketSource
	var err error
	try := func(s PacketSource) bool {
		if err = s.Start(ctx, in); err != nil {
			s.Close()
			return false
		}
		src = s
		return true
	}
	if e.deps.Source != nil {
		try(e.deps.Source(opts))
	} else {
		if CanCaptureDirectly() {
			try(NewLocalSource(opts))
		}
		if src == nil {
			sock := cfg.Capture.AgentSocket
			if sock == "" {
				sock = e.deps.AgentSocket
			}
			if sock != "" {
				as := NewAgentSource(sock, opts)
				as.OnError = func(err error) { e.lastErr.Store(err.Error()) }
				try(as)
			}
		}
	}
	if src == nil {
		cancel()
		hint := PermissionHint
		if err == nil {
			err = errors.New("no packet source available")
		}
		return e.fail(err, hint)
	}

	e.mu.Lock()
	e.refreshLocal()
	e.src, e.cancel, e.done = src, cancel, make(chan struct{})
	if cfg.Capture.RawPackets.Enabled && e.recDir != "" {
		if rec, rerr := NewRawRecorder(e.recDir, cfg.Capture.RawPackets.MaxFileMB, cfg.Capture.RawPackets.MaxFiles, e.log); rerr == nil {
			e.rec = rec
		} else {
			e.log.Error("raw recorder", "err", rerr)
		}
	}
	e.status = Status{Running: true, Mode: src.Mode(), Interfaces: src.Interfaces(), RawRecording: e.rec != nil}
	done := e.done
	e.mu.Unlock()
	e.lastErr.Store("")
	e.running.Store(true)
	for i := 0; i < 2; i++ {
		go e.attribWorker(ctx)
	}
	go func() {
		defer close(done)
		e.loop(ctx, in)
	}()
	return nil
}

func (e *Engine) fail(err error, hint string) error {
	e.mu.Lock()
	e.status = Status{Running: false, Mode: "off", Error: err.Error(), Hint: hint}
	e.mu.Unlock()
	return err
}

// Stop ends capture and flushes all open flows.
func (e *Engine) Stop() {
	if !e.running.Swap(false) {
		return
	}
	e.cancel()
	e.src.Close()
	<-e.done
	e.mu.Lock()
	now := time.Now()
	for k, f := range e.flows {
		if !f.closed {
			e.finish(f, "capture_stopped", now)
		}
		delete(e.flows, k)
	}
	e.byTup = map[correlation.Tuple]*Flow{}
	if e.rec != nil {
		rec := e.rec
		e.rec = nil
		e.mu.Unlock()
		rec.Close()
		e.mu.Lock()
	}
	e.status.Running, e.status.Mode, e.status.RawRecording = false, "off", false
	e.mu.Unlock()
}

func (e *Engine) loop(ctx context.Context, in <-chan *RawPacket) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var n int
	for {
		select {
		case <-ctx.Done():
			return
		case rp := <-in:
			e.mu.Lock()
			e.handle(rp)
			e.mu.Unlock()
			e.packets.Add(1)
			n++
		case <-tick.C:
			e.mu.Lock()
			e.tick(time.Now())
			e.mu.Unlock()
		}
	}
}

func (e *Engine) handle(rp *RawPacket) {
	if e.rec != nil {
		e.rec.Write(rp)
	}
	if !e.dec.Decode(rp, &e.pkt) {
		return
	}
	e.onPacket(&e.pkt)
}

func (e *Engine) proxyPort() uint16 {
	if e.deps.ProxyPort != nil {
		return uint16(e.deps.ProxyPort())
	}
	return 0
}

func (e *Engine) onPacket(p *Packet) {
	src, dst := netip.AddrPortFrom(p.Src, p.SPort), netip.AddrPortFrom(p.Dst, p.DPort)
	k := makeKey(p.Iface, p.Proto, src, dst)
	f := e.flows[k]
	if f != nil && f.closed && p.Proto == ProtoTCP && p.Flags&FlagSYN != 0 && p.Flags&FlagACK == 0 {
		delete(e.flows, k) // port reuse after close
		f = nil
	}
	if f == nil {
		f = e.newFlow(p, k, src, dst)
	}
	dir := 1
	if src == f.init {
		dir = 0
	}
	ds := &f.d[dir]
	ds.packets++
	ds.bytes += int64(p.L3Len)
	ds.payload += int64(len(p.Payload))
	f.last = p.TS
	switch p.Proto {
	case ProtoTCP:
		e.tcp(f, p, dir)
	case ProtoUDP:
		e.udp(f, p, dir)
	}
}

func (e *Engine) newFlow(p *Packet, k flowKey, src, dst netip.AddrPort) *Flow {
	f := &Flow{id: events.NewIDAt(p.TS), key: k, iface: p.Iface, ipVer: p.IPVer, proto: p.Proto, first: p.TS, last: p.TS}
	f.init, f.resp = src, dst
	if p.Proto == ProtoTCP {
		switch {
		case p.Flags&FlagSYN != 0 && p.Flags&FlagACK == 0:
		case p.Flags&FlagSYN != 0 && p.Flags&FlagACK != 0:
			f.init, f.resp = dst, src
		default: // midstream: guess the client as the side with the ephemeral port
			f.midstream = true
			if dst.Port() >= 1024 && (src.Port() < 1024 || dst.Port() > src.Port()) {
				f.init, f.resp = dst, src
			}
		}
		f.state = "SYN_SENT"
		if f.midstream {
			f.state = "ESTABLISHED"
		}
	}
	li, lr := e.isLocal(f.init.Addr()), e.isLocal(f.resp.Addr())
	switch {
	case li && lr:
		f.local, f.remote, f.localSide, f.direction = f.init, f.resp, 0, "local"
	case lr:
		f.local, f.remote, f.localSide, f.direction = f.resp, f.init, 1, "inbound"
	default:
		f.local, f.remote, f.localSide, f.direction = f.init, f.resp, 0, "outbound"
	}
	if pp := e.proxyPort(); pp != 0 && li && lr && (f.init.Port() == pp || f.resp.Port() == pp) {
		f.viaProxy = true
	}
	f.rs[0], f.rs[1] = &reasm{limit: 4 << 10}, &reasm{limit: 32 << 10}
	e.flows[k] = f
	e.byTup[tupleOf(f)] = f
	if f.viaProxy {
		f.rs[0].done, f.rs[1].done = true, true
	}
	e.queueAttrib(f)
	if p.Proto == ProtoTCP {
		f.opened = true
		e.emitFlow(f, events.ConnectionOpen, p.TS)
	}
	return f
}

func tupleOf(f *Flow) correlation.Tuple {
	pr := "tcp"
	if f.proto == ProtoUDP {
		pr = "udp"
	}
	return correlation.NewTuple(pr, f.init, f.resp)
}

func (e *Engine) queueAttrib(f *Flow) {
	if f.proc != nil && f.proc.AttributionConfidence != events.ConfUnknown {
		return
	}
	f.procTries++
	f.procAt = time.Now()
	select {
	case e.attribQ <- f:
	default:
	}
}

func (e *Engine) attribWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-e.attribQ:
			e.mu.Lock()
			q, ok := e.queryFor(f)
			e.mu.Unlock()
			if !ok || e.deps.Resolver == nil {
				continue
			}
			m := e.deps.Resolver.Lookup(q)
			if m.Confidence == events.ConfUnknown {
				continue
			}
			pi := e.deps.Resolver.Describe(m)
			e.mu.Lock()
			if f.proc == nil || f.proc.AttributionConfidence == events.ConfUnknown || (f.proc.AttributionConfidence == events.ConfCorrelated && m.Confidence == events.ConfExact) {
				if !f.linked {
					f.proc = pi
				}
			}
			e.mu.Unlock()
		}
	}
}

// ---------- TCP ----------

func (e *Engine) tcp(f *Flow, p *Packet, dir int) {
	if f.viaProxy {
		return
	}
	switch {
	case p.Flags&FlagSYN != 0 && p.Flags&FlagACK == 0:
		f.rs[dir].syn(p.Seq)
	case p.Flags&FlagSYN != 0:
		f.rs[dir].syn(p.Seq)
		f.state = "SYN_RECEIVED"
	case p.Flags&FlagACK != 0 && (f.state == "SYN_RECEIVED" || f.state == "SYN_SENT") && len(p.Payload) == 0 && dir == 0 && !f.midstream:
		f.state = "ESTABLISHED"
	}
	if len(p.Payload) > 0 {
		if f.state == "SYN_SENT" || f.state == "SYN_RECEIVED" {
			f.state = "ESTABLISHED"
		}
		if r := f.rs[dir]; !r.done && r.add(p.Seq, p.Payload) {
			e.analyze(f, dir, p.TS)
		}
	}
	if p.Flags&FlagFIN != 0 {
		f.fin[dir] = true
		f.state = "FIN_WAIT"
		if f.fin[0] && f.fin[1] {
			f.state = "CLOSED"
			e.closeFlow(f, "fin", p.TS)
		}
	}
	if p.Flags&FlagRST != 0 {
		f.state = "RESET"
		e.closeFlow(f, "rst", p.TS)
	}
}

func (e *Engine) closeFlow(f *Flow, reason string, ts time.Time) {
	if f.closed {
		return
	}
	e.finish(f, reason, ts)
}

// analyze inspects the reassembled prefix of one direction.
func (e *Engine) analyze(f *Flow, dir int, ts time.Time) {
	r := f.rs[dir]
	if dir == 0 {
		if f.clientHello == nil && f.httpReq == nil && !f.httpDone[0] {
			if ch, st := protocol.ParseClientHello(r.buf); st == protocol.Done {
				f.clientHello = ch
				f.httpDone[0] = true
				r.done = true
				if ch.ServerName != "" && f.host == "" {
					f.host, f.hostSrc = ch.ServerName, "sni"
				}
			} else if st == protocol.NotThis {
				if hr, st2 := protocol.ParseHTTPRequestHead(r.buf); st2 == protocol.Done || (hr != nil && st2 == protocol.NeedMore && hr.Host != "") {
					f.httpReq = hr
					f.ws = hr.WebSocket
					if hr.Host != "" {
						f.host, f.hostSrc = strings.Split(hr.Host, ":")[0], "http_host"
					}
					f.httpDone[0], r.done = true, true
				} else if st2 == protocol.NotThis {
					f.notTLS = true
					f.httpDone[0], r.done = true, true
				}
			}
		}
		return
	}
	// server direction
	switch {
	case f.clientHello != nil && f.serverHello == nil || (f.serverHello != nil && !f.tlsDone):
		sh, st := protocol.ParseServerFlight(r.buf)
		if sh != nil {
			f.serverHello = sh
		}
		if st == protocol.Done {
			f.tlsDone, r.done = true, true
			e.emitTLS(f, ts)
		} else if st == protocol.NotThis {
			r.done = true
		}
	case f.httpReq != nil && f.httpResp == nil:
		if hr, st := protocol.ParseHTTPResponseHead(r.buf); st == protocol.Done {
			f.httpResp = hr
			if hr.Status == 101 && strings.EqualFold(hr.Upgrade, "websocket") {
				f.ws = true
			}
			r.done = true
		} else if st == protocol.NotThis {
			r.done = true
		}
	}
}

// ---------- UDP / DNS / QUIC ----------

func (e *Engine) udp(f *Flow, p *Packet, dir int) {
	if f.viaProxy || len(p.Payload) == 0 {
		return
	}
	if (p.DPort == 53 || p.SPort == 53) && f.appProto != "other" {
		f.appProto = "DNS"
		e.dns(f, p)
		return
	}
	if dir == 0 && f.quicPkts < 8 {
		if info, ok := protocol.DetectQUIC(p.Payload); ok {
			f.quic = info
			f.quicPkts++
			if f.quicCrypto == nil {
				f.quicCrypto = &protocol.QUICCrypto{}
			}
			if info.Version == 1 && f.clientHello == nil {
				if f.quicCrypto.AddInitial(p.Payload) {
					if ch, st := f.quicCrypto.ClientHello(); st == protocol.Done {
						f.clientHello = ch
						if ch.ServerName != "" && f.host == "" {
							f.host, f.hostSrc = ch.ServerName, "sni"
						}
						e.emitTLS(f, p.TS)
					}
				}
			}
		}
	}
}

func (e *Engine) dns(f *Flow, p *Packet) {
	var d layers.DNS
	if err := d.DecodeFromBytes(p.Payload, gopacket.NilDecodeFeedback); err != nil || len(d.Questions) == 0 {
		return
	}
	q := d.Questions[0]
	name := strings.ToLower(string(q.Name))
	qtype := q.Type.String()
	if !d.QR {
		client, resolver := netip.AddrPortFrom(p.Src, p.SPort), p.Dst
		pend := &dnsPending{ts: p.TS, name: name, qtype: qtype, iface: p.Iface, flowID: f.id}
		if e.deps.Resolver != nil {
			if qq, ok := e.queryFor(f); ok && src(f, p) {
				pend.proc = e.deps.Resolver.Describe(e.deps.Resolver.LookupCached(qq))
			}
		}
		if len(e.pend) < 20000 {
			e.pend[dnsKey{client, d.ID, resolver}] = pend
		}
		ev := e.base(events.DNSQuery, p.TS, f)
		ev.Process = pend.proc
		ev.DNS = &events.DNS{TransactionID: d.ID, QueryName: name, QueryType: qtype, Resolver: p.Dst.String()}
		ev.Network.Hostname, ev.Network.HostnameSource = name, "dns"
		ev.BytesSent = int64(p.L3Len)
		e.deps.Sink.Emit(ev)
		return
	}
	client, resolver := netip.AddrPortFrom(p.Dst, p.DPort), p.Src
	key := dnsKey{client, d.ID, resolver}
	pend := e.pend[key]
	delete(e.pend, key)
	ev := e.base(events.DNSResponse, p.TS, f)
	dd := &events.DNS{TransactionID: d.ID, QueryName: name, QueryType: qtype, ResponseCode: d.ResponseCode.String(), Resolver: p.Src.String()}
	if pend != nil {
		dd.LatencyMs = float64(p.TS.Sub(pend.ts).Microseconds()) / 1000
		ev.Process = pend.proc
	}
	for _, rr := range d.Answers {
		a := events.DNSAnswer{Name: string(rr.Name), Type: rr.Type.String(), TTL: rr.TTL}
		switch rr.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			a.Data = rr.IP.String()
			if ip, ok := netip.AddrFromSlice(rr.IP); ok {
				ttl := time.Duration(rr.TTL) * time.Second
				if ttl < 5*time.Minute {
					ttl = 5 * time.Minute
				}
				if ttl > time.Hour {
					ttl = time.Hour
				}
				if len(e.dnsC) < 50000 {
					e.dnsC[ip.Unmap()] = dnsEntry{name: name, exp: p.TS.Add(ttl)}
				}
			}
		case layers.DNSTypeCNAME:
			a.Data = string(rr.CNAME)
		case layers.DNSTypeMX:
			a.Data = string(rr.MX.Name)
		case layers.DNSTypeTXT:
			a.Data = strings.Join(bytesToStrings(rr.TXTs), " ")
		default:
			a.Data = "(" + rr.Type.String() + ")"
		}
		dd.Answers = append(dd.Answers, a)
	}
	ev.DNS = dd
	ev.Network.Hostname, ev.Network.HostnameSource = name, "dns"
	ev.BytesReceived = int64(p.L3Len)
	e.deps.Sink.Emit(ev)
}

func src(f *Flow, p *Packet) bool { return p.Src == f.local.Addr() && p.SPort == f.local.Port() }

func bytesToStrings(b [][]byte) []string {
	out := make([]string, len(b))
	for i, x := range b {
		out[i] = string(x)
	}
	return out
}

// ---------- ticking / expiry ----------

func (e *Engine) tick(now time.Time) {
	if int(now.Unix())%30 == 0 {
		e.refreshLocal()
	}
	for k, f := range e.flows {
		if f.closed {
			if now.Sub(f.closedAt) > 5*time.Second {
				delete(e.flows, k)
				if e.byTup[tupleOf(f)] == f {
					delete(e.byTup, tupleOf(f))
				}
			}
			continue
		}
		idle := now.Sub(f.last)
		limit := 10 * time.Minute
		switch f.proto {
		case ProtoUDP:
			limit = 60 * time.Second
			if f.appProto == "DNS" {
				limit = 10 * time.Second
			}
		case ProtoICMP, ProtoICMPv6:
			limit = 30 * time.Second
		case ProtoTCP:
			if f.state == "SYN_SENT" || f.state == "SYN_RECEIVED" {
				limit = 30 * time.Second
			}
		}
		if idle > limit {
			e.finish(f, "idle_timeout", f.last)
			continue
		}
		if (f.proc == nil || f.proc.AttributionConfidence == events.ConfUnknown) && f.procTries < 5 && now.Sub(f.procAt) > 900*time.Millisecond {
			e.queueAttrib(f)
		}
		if !f.linked {
			e.applyLink(f)
		}
	}
	for k, pd := range e.pend {
		if now.Sub(pd.ts) > 5*time.Second {
			delete(e.pend, k)
			ev := e.baseNoFlow(events.DNSResponse, now)
			ev.FlowID = pd.flowID
			ev.Process = pd.proc
			ev.DNS = &events.DNS{TransactionID: k.id, QueryName: pd.name, QueryType: pd.qtype, Unanswered: true, Resolver: k.resolver.String()}
			ev.Network = &events.Network{Interface: pd.iface, Direction: "outbound", Hostname: pd.name, HostnameSource: "dns", DestinationIP: k.resolver.String(), DestinationPort: 53, TransportProtocol: "UDP", ApplicationProtocol: "DNS"}
			e.deps.Sink.Emit(ev)
		}
	}
	if int(now.Unix())%60 == 0 {
		for ip, en := range e.dnsC {
			if now.After(en.exp) {
				delete(e.dnsC, ip)
			}
		}
	}
	if int(now.Unix())%5 == 0 {
		e.reportTraffic(now)
	}
}

func (e *Engine) reportTraffic(now time.Time) {
	if e.deps.Traffic == nil {
		return
	}
	for _, f := range e.flows {
		if f.viaProxy || strings.HasPrefix(f.iface, "lo") {
			continue
		}
		sb, _, _ := f.sent()
		rb, _, _ := f.recv()
		ds, dr := sb-f.repSent, rb-f.repRecv
		if ds == 0 && dr == 0 {
			continue
		}
		f.repSent, f.repRecv = sb, rb
		d := events.TrafficDelta{Time: now, Host: e.hostFor(f), IP: f.remote.Addr().String(), Port: int(f.remote.Port()),
			Protocol: f.appProtocol(), Interface: f.iface, Sent: ds, Recv: dr, Confidence: events.ConfUnknown}
		if pr := f.proc; pr != nil && pr.PID != 0 {
			d.App, d.PID, d.BundleID, d.Confidence = pr.DisplayName(), pr.PID, pr.BundleID, pr.AttributionConfidence
			d.AppPath = pr.AppPath
			switch {
			case pr.BundleID != "":
				d.AppKey = pr.BundleID
			case pr.Path != "":
				d.AppKey = pr.Path
			default:
				d.AppKey = pr.Name
			}
		}
		e.deps.Traffic.AddTraffic(d)
	}
}

func (e *Engine) applyLink(f *Flow) {
	if e.deps.Linker == nil {
		return
	}
	l, ok := e.deps.Linker.Get(tupleOf(f))
	if !ok {
		return
	}
	f.linked = true
	f.decrypted = l.Decrypted
	if l.Process != nil && l.Process.PID != 0 {
		cp := *l.Process
		cp.AttributionConfidence, cp.AttributionMethod = events.ConfCorrelated, "proxy_upstream_link"
		f.proc = &cp
	}
	if f.host == "" && l.Host != "" {
		f.host, f.hostSrc = l.Host, "proxy"
	}
}

func (e *Engine) hostFor(f *Flow) string {
	if f.host != "" {
		return f.host
	}
	if en, ok := e.dnsC[f.remote.Addr().Unmap()]; ok {
		return en.name
	}
	return ""
}

// ---------- event building ----------

func (e *Engine) baseNoFlow(t events.Type, ts time.Time) *events.Event {
	return &events.Event{Timestamp: ts.UTC(), EventType: t, CaptureSource: events.SourcePacket}
}

func (e *Engine) netOf(f *Flow) *events.Network {
	host, hs := f.host, f.hostSrc
	if host == "" {
		if en, ok := e.dnsC[f.remote.Addr().Unmap()]; ok {
			host, hs = en.name, "dns"
		}
	}
	return &events.Network{Interface: f.iface, Direction: f.direction, IPVersion: f.ipVer,
		SourceIP: f.local.Addr().String(), SourcePort: int(f.local.Port()),
		DestinationIP: f.remote.Addr().String(), DestinationPort: int(f.remote.Port()),
		Hostname: host, HostnameSource: hs, TransportProtocol: protoName(f.proto),
		ApplicationProtocol: f.appProtocol(), ViaProxy: f.viaProxy}
}

func (e *Engine) base(t events.Type, ts time.Time, f *Flow) *events.Event {
	ev := e.baseNoFlow(t, ts)
	ev.FlowID, ev.ConnectionID = f.id, f.id
	ev.Network = e.netOf(f)
	if f.proc != nil {
		cp := *f.proc
		ev.Process = &cp
	}
	return ev
}

func (e *Engine) emitTLS(f *Flow, ts time.Time) {
	if f.tlsEmitted || f.viaProxy {
		return
	}
	f.tlsEmitted = true
	ev := e.base(events.TLSHandshake, ts, f)
	ev.TLS = f.tlsInfo()
	if f.quic != nil {
		ev.Flow = &events.FlowInfo{StartedAt: f.first.UTC(), QUICVersion: f.quic.VersionName}
	}
	ev.Inspection = &events.Inspect{Reason: events.ReasonTLSNotIntercept}
	e.deps.Sink.Emit(ev)
}

func (e *Engine) inspection(f *Flow) *events.Inspect {
	in := &events.Inspect{}
	switch {
	case f.viaProxy:
		return in
	case f.decrypted:
		in.PayloadVisible, in.Decrypted = true, true
		return in
	case f.quic != nil:
		in.Reason = events.ReasonQUIC
	case f.clientHello != nil && f.remote.Port() == 853:
		in.Reason = events.ReasonDoT
	case f.clientHello != nil || f.serverHello != nil:
		in.Reason = events.ReasonTLSNotIntercept
	case f.httpReq != nil:
		in.Reason = events.ReasonPlainHTTP
	}
	if ch := f.clientHello; ch != nil && ch.ECH {
		in.Limitations = append(in.Limitations, events.ReasonECH)
	}
	if h := f.host; h != "" && dohHosts[h] {
		in.Limitations = append(in.Limitations, events.ReasonDoH)
	}
	if isVPNName(f.iface) {
		in.Limitations = append(in.Limitations, events.ReasonVPN)
	}
	return in
}

func (e *Engine) emitFlow(f *Flow, t events.Type, ts time.Time) {
	e.applyLink(f)
	ev := e.base(t, ts, f)
	sb, sp, spk := f.sent()
	rb, rp, rpk := f.recv()
	fi := &events.FlowInfo{StartedAt: f.first.UTC(), PacketsSent: spk, PacketsRecv: rpk, PayloadSent: sp, PayloadRecv: rp,
		TCPState: f.state, WebSocket: f.ws}
	if f.proto != ProtoTCP {
		fi.TCPState = ""
	}
	if f.httpReq != nil {
		fi.HTTPMethod, fi.HTTPHost, fi.HTTPPath, fi.UserAgent = f.httpReq.Method, f.httpReq.Host, f.httpReq.Path, f.httpReq.UserAgent
	}
	if f.httpResp != nil {
		fi.HTTPStatus = f.httpResp.Status
	}
	if f.quic != nil {
		fi.QUICVersion = f.quic.VersionName
	}
	ev.Flow = fi
	ev.TLS = f.tlsInfo()
	ev.ByteBasis = events.BasisWire
	if t != events.ConnectionOpen {
		fi.EndedAt = ts.UTC()
		fi.CloseReason = f.closeReason
		ev.DurationMs = float64(ts.Sub(f.first).Microseconds()) / 1000
		ev.BytesSent, ev.BytesReceived = sb, rb
		ev.Inspection = e.inspection(f)
	}
	e.deps.Sink.Emit(ev)
}

// finish emits the terminal event of a flow.
func (e *Engine) finish(f *Flow, reason string, ts time.Time) {
	if f.closed {
		return
	}
	f.closed, f.closedAt, f.closeReason = true, time.Now(), reason
	if f.proc == nil || f.proc.AttributionConfidence == events.ConfUnknown {
		if e.deps.Resolver != nil {
			if q, ok := e.queryFor(f); ok {
				if m := e.deps.Resolver.LookupCached(q); m.Confidence != events.ConfUnknown {
					f.proc = e.deps.Resolver.Describe(m)
				}
			}
		}
	}
	if f.clientHello != nil && !f.tlsEmitted {
		e.emitTLS(f, ts)
	}
	if f.viaProxy && f.proto == ProtoTCP {
		e.emitFlow(f, events.ConnectionClose, ts)
		return
	}
	switch {
	case f.proto == ProtoTCP:
		e.emitFlow(f, events.ConnectionClose, ts)
	case f.appProto == "DNS" || f.viaProxy:
		// represented by dns_query/dns_response events
	default:
		e.emitFlow(f, events.NetworkFlow, ts)
	}
}

// ---------- views ----------

func (e *Engine) Status() Status {
	e.mu.Lock()
	st := e.status
	st.ActiveFlows = len(e.flows)
	src := e.src
	e.mu.Unlock()
	st.Running = e.running.Load()
	if src != nil && st.Running {
		s := src.Stats()
		st.PacketsSeen = e.packets.Load()
		st.PacketsDropped = s.KernelDropped + s.QueueDropped
	}
	if v, _ := e.lastErr.Load().(string); v != "" && st.Error == "" {
		st.Error = v
	}
	return st
}

type ConnView struct {
	FlowID     string `json:"flowId"`
	App        string `json:"app,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Confidence string `json:"confidence"`
	Host       string `json:"host,omitempty"`
	SrcIP      string `json:"srcIP"`
	SrcPort    int    `json:"srcPort"`
	DstIP      string `json:"dstIP"`
	DstPort    int    `json:"dstPort"`
	Transport  string `json:"transport"`
	Proto      string `json:"proto"`
	Iface      string `json:"iface"`
	Dir        string `json:"dir"`
	State      string `json:"state,omitempty"`
	StartedAt  int64  `json:"startedAt"`
	LastSeen   int64  `json:"lastSeen"`
	BytesSent  int64  `json:"bytesSent"`
	BytesRecv  int64  `json:"bytesRecv"`
	Packets    int64  `json:"packets"`
	SNI        string `json:"sni,omitempty"`
	ViaProxy   bool   `json:"viaProxy,omitempty"`
}

func (e *Engine) Connections(activeOnly bool, limit int) []ConnView {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ConnView, 0, len(e.flows))
	for _, f := range e.flows {
		if activeOnly && f.closed {
			continue
		}
		sb, _, sp := f.sent()
		rb, _, rp := f.recv()
		cv := ConnView{FlowID: f.id, Confidence: string(events.ConfUnknown), Host: e.hostFor(f), SrcIP: f.local.Addr().String(), SrcPort: int(f.local.Port()),
			DstIP: f.remote.Addr().String(), DstPort: int(f.remote.Port()), Transport: protoName(f.proto), Proto: f.appProtocol(),
			Iface: f.iface, Dir: f.direction, State: f.state, StartedAt: f.first.UnixMilli(), LastSeen: f.last.UnixMilli(),
			BytesSent: sb, BytesRecv: rb, Packets: sp + rp, ViaProxy: f.viaProxy}
		if f.closed {
			cv.State = "CLOSED"
		}
		if f.proc != nil {
			cv.App, cv.PID, cv.Confidence = f.proc.DisplayName(), f.proc.PID, string(f.proc.AttributionConfidence)
		}
		if f.clientHello != nil {
			cv.SNI = f.clientHello.ServerName
		}
		out = append(out, cv)
	}
	// most recently active first
	sortConn(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sortConn(c []ConnView) {
	sort.Slice(c, func(i, j int) bool { return c[i].LastSeen > c[j].LastSeen })
}

// ActiveCount returns the number of open flows.
func (e *Engine) ActiveCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, f := range e.flows {
		if !f.closed && !f.viaProxy {
			n++
		}
	}
	return n
}

// FlowID implements correlation.FlowLookup.
func (e *Engine) FlowID(t correlation.Tuple) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f, ok := e.byTup[t]; ok {
		return f.id, true
	}
	return "", false
}
