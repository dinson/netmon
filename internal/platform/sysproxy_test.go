//go:build darwin

package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeNS emulates networksetup with in-memory state.
type fakeNS struct {
	mu       sync.Mutex
	web      map[string]ProxySetting
	secure   map[string]ProxySetting
	failOn   string
	calls    []string
	services []string
}

func newFake() *fakeNS {
	return &fakeNS{web: map[string]ProxySetting{"Wi-Fi": {Enabled: true, Server: "corp.proxy", Port: 3128}, "Ethernet": {}},
		secure: map[string]ProxySetting{"Wi-Fi": {Enabled: false, Server: "old.sec", Port: 8443}, "Ethernet": {}}, services: []string{"Wi-Fi", "Ethernet"}}
}

func fmtProxy(p ProxySetting) string {
	en := "No"
	if p.Enabled {
		en = "Yes"
	}
	return fmt.Sprintf("Enabled: %s\nServer: %s\nPort: %d\nAuthenticated Proxy Enabled: 0\n", en, p.Server, p.Port)
}

func (f *fakeNS) Run(_ context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	if f.failOn != "" && args[0] == f.failOn && len(f.calls) > 6 {
		return "", fmt.Errorf("boom")
	}
	svc := ""
	if len(args) > 1 {
		svc = args[1]
	}
	switch args[0] {
	case "-listallnetworkservices":
		return "An asterisk (*) denotes that a network service is disabled.\n" + strings.Join(f.services, "\n") + "\n*Disabled One\n", nil
	case "-getwebproxy":
		return fmtProxy(f.web[svc]), nil
	case "-getsecurewebproxy":
		return fmtProxy(f.secure[svc]), nil
	case "-getproxybypassdomains":
		return "*.local\n169.254/16\n", nil
	case "-setwebproxy":
		p := f.web[svc]
		p.Server, p.Port = args[2], atoi(args[3])
		p.Enabled = true
		f.web[svc] = p
	case "-setsecurewebproxy":
		p := f.secure[svc]
		p.Server, p.Port = args[2], atoi(args[3])
		p.Enabled = true
		f.secure[svc] = p
	case "-setwebproxystate":
		p := f.web[svc]
		p.Enabled = args[2] == "on"
		f.web[svc] = p
	case "-setsecurewebproxystate":
		p := f.secure[svc]
		p.Enabled = args[2] == "on"
		f.secure[svc] = p
	}
	return "", nil
}

func atoi(s string) int { var n int; fmt.Sscanf(s, "%d", &n); return n }

func TestEnableRestoreRoundTrip(t *testing.T) {
	f := newFake()
	sp := NewSysProxy(f, filepath.Join(t.TempDir(), "state.json"))
	ctx := context.Background()
	changed, err := sp.Enable(ctx, nil, "127.0.0.1", 8888)
	if err != nil || len(changed) != 2 {
		t.Fatalf("%v %v", changed, err)
	}
	if !f.web["Wi-Fi"].Enabled || f.web["Wi-Fi"].Server != "127.0.0.1" || !f.secure["Ethernet"].Enabled {
		t.Fatal("proxy not applied")
	}
	// state file must exist and hold the ORIGINAL values
	st, err := sp.LoadState()
	if err != nil || !st.Active || st.Originals[0].Web.Server != "corp.proxy" || st.Originals[0].Bypass[0] != "*.local" {
		t.Fatalf("state: %+v %v", st, err)
	}
	// calling Enable again must not overwrite the originals with netmon's own settings
	if _, err := sp.Enable(ctx, nil, "127.0.0.1", 8888); err != nil {
		t.Fatal(err)
	}
	if err := sp.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if w := f.web["Wi-Fi"]; !w.Enabled || w.Server != "corp.proxy" || w.Port != 3128 {
		t.Fatalf("web not restored: %+v", w)
	}
	if s := f.secure["Wi-Fi"]; s.Enabled || s.Server != "old.sec" {
		t.Fatalf("secure not restored: %+v", s)
	}
	if e := f.web["Ethernet"]; e.Enabled {
		t.Fatalf("ethernet must be off again: %+v", e)
	}
	if sp.IsActive() {
		t.Fatal("state should be inactive")
	}
}

func TestEnableFailureRollsBack(t *testing.T) {
	f := newFake()
	f.failOn = "-setsecurewebproxy" // fails on the second service
	sp := NewSysProxy(f, filepath.Join(t.TempDir(), "state.json"))
	if _, err := sp.Enable(context.Background(), nil, "127.0.0.1", 8888); err == nil {
		t.Fatal("expected failure")
	}
	f.failOn = ""
	if w := f.web["Wi-Fi"]; w.Server != "corp.proxy" || !w.Enabled {
		t.Fatalf("not rolled back: %+v", w)
	}
}

func TestRestoreIfOwnerDead(t *testing.T) {
	f := newFake()
	path := filepath.Join(t.TempDir(), "state.json")
	sp := NewSysProxy(f, path)
	if _, err := sp.Enable(context.Background(), nil, "127.0.0.1", 8888); err != nil {
		t.Fatal(err)
	}
	st, _ := sp.LoadState()
	st.OwnerPID = 999999 // crashed owner
	_ = sp.saveState(st)
	did, err := sp.RestoreIfOwnerDead(context.Background())
	if err != nil || !did || f.web["Wi-Fi"].Server != "corp.proxy" {
		t.Fatalf("did=%v err=%v %+v", did, err, f.web["Wi-Fi"])
	}
	// live owner: must not touch anything
	_, _ = sp.Enable(context.Background(), nil, "127.0.0.1", 8888)
	st, _ = sp.LoadState()
	st.OwnerPID = os.Getppid()
	_ = sp.saveState(st)
	if did, _ := sp.RestoreIfOwnerDead(context.Background()); did {
		t.Fatal("must not restore while owner is alive")
	}
}
