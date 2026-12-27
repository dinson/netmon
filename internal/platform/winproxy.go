package platform

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// WinProxy is the subset of the per-user WinINET proxy configuration
// (HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings) that netmon
// touches. A nil field means "value not present" and is deleted again on restore.
// The logic lives in a file without build tags so it is unit-tested on every OS.
type WinProxy struct {
	Enable        *uint32 `json:"enable,omitempty"`        // ProxyEnable
	Server        *string `json:"server,omitempty"`        // ProxyServer
	Override      *string `json:"override,omitempty"`      // ProxyOverride (bypass list)
	AutoConfigURL *string `json:"autoConfigUrl,omitempty"` // AutoConfigURL (PAC)
}

// winStore reads and writes the raw values. Write must delete nil values and
// notify running applications that the settings changed.
type winStore interface {
	Read(ctx context.Context) (WinProxy, error)
	Write(ctx context.Context, p WinProxy) error
}

// WinService is the single pseudo "network service" on Windows: the proxy
// configuration is per user, not per adapter.
const WinService = "Windows (current user)"

type winBackend struct{ store winStore }

func u32(v uint32) *uint32 { return &v }
func str(v string) *string { return &v }

func (winBackend) Services(context.Context) ([]string, error) { return []string{WinService}, nil }

func (b winBackend) Read(ctx context.Context, svc string) (ServiceProxy, error) {
	p, err := b.store.Read(ctx)
	if err != nil {
		return ServiceProxy{Service: svc}, err
	}
	sp := ServiceProxy{Service: svc, Win: &p}
	on := p.Enable != nil && *p.Enable != 0
	if p.Server != nil {
		sp.Web, sp.Secure = parseWinServer(*p.Server)
		sp.Web.Enabled = sp.Web.Enabled && on
		sp.Secure.Enabled = sp.Secure.Enabled && on
	}
	if p.Override != nil {
		for _, o := range strings.Split(*p.Override, ";") {
			if o = strings.TrimSpace(o); o != "" {
				sp.Bypass = append(sp.Bypass, o)
			}
		}
	}
	return sp, nil
}

// Apply routes HTTP and HTTPS through host:port. Any PAC script is removed for
// the duration (it would take precedence); it is put back on restore.
func (b winBackend) Apply(ctx context.Context, svc, host string, port int) error {
	cur, err := b.store.Read(ctx)
	if err != nil {
		return err
	}
	addr := host + ":" + strconv.Itoa(port)
	n := cur
	n.Enable = u32(1)
	n.Server = str("http=" + addr + ";https=" + addr)
	n.AutoConfigURL = nil
	n.Override = str(ensureLocalBypass(cur.Override))
	return b.store.Write(ctx, n)
}

func (b winBackend) Put(ctx context.Context, o ServiceProxy) error {
	if o.Win == nil {
		return errors.New("recorded state has no Windows proxy values")
	}
	return b.store.Write(ctx, *o.Win)
}

func ensureLocalBypass(cur *string) string {
	if cur == nil || strings.TrimSpace(*cur) == "" {
		return "<local>"
	}
	for _, e := range strings.Split(*cur, ";") {
		if strings.EqualFold(strings.TrimSpace(e), "<local>") {
			return *cur
		}
	}
	return *cur + ";<local>"
}

// parseWinServer understands both "host:port" (all protocols) and
// "http=h:p;https=h:p;ftp=...;socks=...".
func parseWinServer(v string) (web, secure ProxySetting) {
	hp := func(s string) ProxySetting {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://")
		i := strings.LastIndex(s, ":")
		if i < 0 {
			return ProxySetting{}
		}
		port, err := strconv.Atoi(strings.TrimSuffix(s[i+1:], "/"))
		if err != nil {
			return ProxySetting{}
		}
		return ProxySetting{Enabled: true, Server: s[:i], Port: port}
	}
	if !strings.Contains(v, "=") {
		p := hp(v)
		return p, p
	}
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "http":
			web = hp(strings.TrimSpace(val))
		case "https":
			secure = hp(strings.TrimSpace(val))
		}
	}
	return web, secure
}

func (p WinProxy) String() string {
	g := func(s *string) string {
		if s == nil {
			return "<unset>"
		}
		return *s
	}
	en := "<unset>"
	if p.Enable != nil {
		en = fmt.Sprint(*p.Enable)
	}
	return fmt.Sprintf("enable=%s server=%s override=%s pac=%s", en, g(p.Server), g(p.Override), g(p.AutoConfigURL))
}
