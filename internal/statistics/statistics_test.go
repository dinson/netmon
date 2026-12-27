package statistics

import (
	"testing"
	"time"

	"netmon/internal/events"
)

func httpEv(flow, conn string, sent, recv int64, status int) *events.Event {
	return &events.Event{EventType: events.HTTPTransaction, CaptureSource: events.SourceHTTPS, Timestamp: time.Now(), FlowID: flow, ConnectionID: conn,
		Process: &events.Process{PID: 1, Name: "curl", AttributionConfidence: events.ConfExact},
		Network: &events.Network{Hostname: "a.example.com", DestinationIP: "1.2.3.4", DestinationPort: 443, ApplicationProtocol: "HTTPS"},
		HTTP:    &events.HTTP{Response: &events.HTTPMessage{StatusCode: status}}, Inspection: &events.Inspect{Decrypted: true, PayloadVisible: true},
		BytesSent: sent, BytesReceived: recv, ByteBasis: events.BasisPayload}
}

func TestNoDoubleCountingOfLinkedProxyTraffic(t *testing.T) {
	a := New()
	// wire bytes arrive as deltas from the passive capture
	a.AddTraffic(events.TrafficDelta{Time: time.Now(), App: "curl", AppKey: "curl", Host: "a.example.com", IP: "1.2.3.4", Interface: "en0", Sent: 1000, Recv: 9000, Protocol: "HTTPS"})
	// 5 proxied transactions that the correlator linked to that same flow: payload only
	for i := 0; i < 5; i++ {
		a.Observe(httpEv("flow1", "c1", 400, 1500, 200))
	}
	// 1 unlinked transaction (capture off for it): its payload is the only measure
	a.Observe(httpEv("", "c2", 100, 200, 404))
	s := a.Snapshot(-1)
	if s.Totals.BytesSent != 1100 || s.Totals.BytesReceived != 9200 {
		t.Fatalf("wire+unlinked totals wrong: sent=%d recv=%d", s.Totals.BytesSent, s.Totals.BytesReceived)
	}
	if s.Totals.PayloadBytesSent != 2100 || s.Totals.HTTPRequests != 6 || s.Totals.HTTP4xx != 1 {
		t.Fatalf("%+v", s.Totals)
	}
	if s.Totals.Connections != 1 || s.Totals.DecryptedConns != 1 { // only the unlinked proxy connection is counted from the proxy side
		t.Fatalf("connections=%d decrypted=%d", s.Totals.Connections, s.Totals.DecryptedConns)
	}
	if got := s.Totals.HTTPErrorRate; got < 0.16 || got > 0.17 {
		t.Fatalf("error rate %v", got)
	}
}

func TestLoopbackAndProxyLegsExcluded(t *testing.T) {
	a := New()
	a.AddTraffic(events.TrafficDelta{Time: time.Now(), Interface: "lo0", Sent: 5000, Recv: 5000})
	a.Observe(&events.Event{EventType: events.ConnectionOpen, CaptureSource: events.SourcePacket, Timestamp: time.Now(),
		Network: &events.Network{ViaProxy: true, Interface: "lo0"}})
	s := a.Snapshot(-1)
	if s.Totals.BytesSent != 0 || s.Totals.Connections != 0 {
		t.Fatalf("%+v", s.Totals)
	}
}

func TestPersistRestoreAndUnknownAttribution(t *testing.T) {
	a := New()
	a.Observe(&events.Event{EventType: events.ConnectionClose, CaptureSource: events.SourcePacket, Timestamp: time.Now(),
		Network:    &events.Network{DestinationIP: "9.9.9.9", DestinationPort: 443, ApplicationProtocol: "QUIC", Interface: "en0"},
		Inspection: &events.Inspect{Reason: events.ReasonQUIC}, BytesSent: 10})
	b := New()
	b.Restore(a.Save())
	s := b.Snapshot(-1)
	var quic, unknown int64
	for _, l := range s.Limitations {
		switch l.Code {
		case events.ReasonQUIC:
			quic = l.Count
		case "unknown_process":
			unknown = l.Count
		}
	}
	if quic != 1 || unknown != 1 {
		t.Fatalf("limitations quic=%d unknown=%d (unknown processes must be counted, never guessed)", quic, unknown)
	}
	if apps := b.Applications(); len(apps) != 1 || apps[0]["name"] != "(unknown process)" {
		t.Fatalf("%v", apps)
	}
}

func BenchmarkObserve(bm *testing.B) {
	a := New()
	e := httpEv("f", "c", 10, 20, 200)
	for i := 0; i < bm.N; i++ {
		a.Observe(e)
	}
}
