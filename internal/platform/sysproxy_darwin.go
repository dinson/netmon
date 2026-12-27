//go:build darwin

package platform

import (
	"context"
	"strconv"
	"strings"
)

const ns = "/usr/sbin/networksetup"

// nsBackend drives the macOS system proxy through networksetup.
type nsBackend struct{ R Runner }

func defaultBackend(r Runner) proxyBackend {
	if r == nil {
		r = ExecRunner{}
	}
	return nsBackend{R: r}
}

// Services lists enabled network services.
func (b nsBackend) Services(ctx context.Context) ([]string, error) {
	out, err := b.R.Run(ctx, ns, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var res []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if i == 0 || line == "" || strings.HasPrefix(line, "*") { // header / disabled
			continue
		}
		res = append(res, line)
	}
	return res, nil
}

func parseProxy(out string) ProxySetting {
	var p ProxySetting
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Enabled":
			p.Enabled = strings.EqualFold(v, "yes")
		case "Server":
			p.Server = v
		case "Port":
			p.Port, _ = strconv.Atoi(v)
		}
	}
	return p
}

// Read returns the current configuration of a service.
func (b nsBackend) Read(ctx context.Context, svc string) (ServiceProxy, error) {
	sp := ServiceProxy{Service: svc}
	out, err := b.R.Run(ctx, ns, "-getwebproxy", svc)
	if err != nil {
		return sp, err
	}
	sp.Web = parseProxy(out)
	if out, err = b.R.Run(ctx, ns, "-getsecurewebproxy", svc); err != nil {
		return sp, err
	}
	sp.Secure = parseProxy(out)
	if out, err = b.R.Run(ctx, ns, "-getproxybypassdomains", svc); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "There aren't any") {
				sp.Bypass = append(sp.Bypass, l)
			}
		}
	}
	return sp, nil
}

// Apply points the web and secure web proxy of svc at host:port.
func (b nsBackend) Apply(ctx context.Context, svc, host string, port int) error {
	p := strconv.Itoa(port)
	for _, args := range [][]string{
		{"-setwebproxy", svc, host, p},
		{"-setsecurewebproxy", svc, host, p},
		{"-setwebproxystate", svc, "on"},
		{"-setsecurewebproxystate", svc, "on"},
	} {
		if _, err := b.R.Run(ctx, ns, args...); err != nil {
			return err
		}
	}
	return nil
}

func applySetting(ctx context.Context, r Runner, cmdSet, cmdState, svc string, p ProxySetting) error {
	if p.Server != "" && p.Port > 0 {
		if _, err := r.Run(ctx, ns, cmdSet, svc, p.Server, strconv.Itoa(p.Port)); err != nil {
			return err
		}
	}
	state := "off"
	if p.Enabled {
		state = "on"
	}
	_, err := r.Run(ctx, ns, cmdState, svc, state)
	return err
}

// Put restores one service to a recorded configuration.
func (b nsBackend) Put(ctx context.Context, o ServiceProxy) error {
	if err := applySetting(ctx, b.R, "-setwebproxy", "-setwebproxystate", o.Service, o.Web); err != nil {
		return err
	}
	return applySetting(ctx, b.R, "-setsecurewebproxy", "-setsecurewebproxystate", o.Service, o.Secure)
}
