package platform

import (
	"context"
	"path/filepath"
	"testing"
)

// memStore emulates the HKCU Internet Settings values; Write replaces them all.
type memStore struct {
	cur    WinProxy
	writes int
	failAt int
}

func (m *memStore) Read(context.Context) (WinProxy, error) { return m.cur, nil }
func (m *memStore) Write(_ context.Context, p WinProxy) error {
	m.writes++
	if m.failAt > 0 && m.writes == m.failAt {
		return context.DeadlineExceeded
	}
	m.cur = p
	return nil
}

func original() WinProxy {
	return WinProxy{Enable: u32(1), Server: str("corp.proxy:3128"), Override: str("*.corp;10.*"), AutoConfigURL: str("http://pac/wpad.dat")}
}

func TestWindowsEnableRestoreRoundTrip(t *testing.T) {
	st := &memStore{cur: original()}
	sp := newSysProxyWith(winBackend{store: st}, filepath.Join(t.TempDir(), "state.json"))
	ctx := context.Background()
	svcs, err := sp.Enable(ctx, nil, "127.0.0.1", 8888)
	if err != nil || len(svcs) != 1 || svcs[0] != WinService {
		t.Fatalf("%v %v", svcs, err)
	}
	if *st.cur.Server != "http=127.0.0.1:8888;https=127.0.0.1:8888" || *st.cur.Enable != 1 || st.cur.AutoConfigURL != nil {
		t.Fatalf("not applied: %s", st.cur)
	}
	if *st.cur.Override != "*.corp;10.*;<local>" {
		t.Fatalf("override: %s", *st.cur.Override)
	}
	// a second Enable must keep the ORIGINAL originals, not netmon's own values
	if _, err := sp.Enable(ctx, nil, "127.0.0.1", 8888); err != nil {
		t.Fatal(err)
	}
	if err := sp.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	o := original()
	if *st.cur.Server != *o.Server || *st.cur.Enable != 1 || *st.cur.Override != *o.Override || st.cur.AutoConfigURL == nil || *st.cur.AutoConfigURL != *o.AutoConfigURL {
		t.Fatalf("not restored: %s", st.cur)
	}
	if sp.IsActive() {
		t.Fatal("still active")
	}
}

func TestWindowsRestoreDeletesValuesThatDidNotExist(t *testing.T) {
	st := &memStore{cur: WinProxy{}} // fresh profile: no proxy values at all
	sp := newSysProxyWith(winBackend{store: st}, filepath.Join(t.TempDir(), "state.json"))
	if _, err := sp.Enable(context.Background(), nil, "127.0.0.1", 9999); err != nil {
		t.Fatal(err)
	}
	if st.cur.Server == nil || *st.cur.Override != "<local>" {
		t.Fatalf("%s", st.cur)
	}
	if err := sp.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st.cur.Enable != nil || st.cur.Server != nil || st.cur.Override != nil || st.cur.AutoConfigURL != nil {
		t.Fatalf("values should be gone again: %s", st.cur)
	}
}

func TestWindowsApplyFailureRollsBack(t *testing.T) {
	st := &memStore{cur: original(), failAt: 1}
	sp := newSysProxyWith(winBackend{store: st}, filepath.Join(t.TempDir(), "state.json"))
	if _, err := sp.Enable(context.Background(), nil, "127.0.0.1", 8888); err == nil {
		t.Fatal("expected failure")
	}
	if *st.cur.Server != "corp.proxy:3128" {
		t.Fatalf("unexpected change: %s", st.cur)
	}
}

func TestParseWinServer(t *testing.T) {
	w, s := parseWinServer("corp.proxy:3128")
	if w.Server != "corp.proxy" || w.Port != 3128 || s.Port != 3128 {
		t.Fatalf("%+v %+v", w, s)
	}
	w, s = parseWinServer("http=a:80;https=b:8443;ftp=c:21;socks=d:1080")
	if w.Server != "a" || w.Port != 80 || s.Server != "b" || s.Port != 8443 {
		t.Fatalf("%+v %+v", w, s)
	}
	w, _ = parseWinServer("[::1]:8080")
	if w.Server != "[::1]" || w.Port != 8080 {
		t.Fatalf("%+v", w)
	}
	if w, _ := parseWinServer("garbage"); w.Enabled {
		t.Fatal("garbage must not parse")
	}
}

func TestEnsureLocalBypass(t *testing.T) {
	for in, want := range map[string]string{"": "<local>", "a;b": "a;b;<local>", "a;<LOCAL>": "a;<LOCAL>"} {
		if got := ensureLocalBypass(&in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
	if ensureLocalBypass(nil) != "<local>" {
		t.Fail()
	}
}
