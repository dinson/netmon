//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func defaultBackend(Runner) proxyBackend { return winBackend{store: registryStore{}} }

// registryStore reads/writes the per-user WinINET settings. No elevation is needed.
type registryStore struct{}

func (registryStore) Read(context.Context) (WinProxy, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE)
	if err != nil {
		return WinProxy{}, fmt.Errorf("open %s: %w", inetKey, err)
	}
	defer k.Close()
	var p WinProxy
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		p.Enable = u32(uint32(v))
	} else if !errors.Is(err, registry.ErrNotExist) {
		return p, err
	}
	for name, dst := range map[string]**string{"ProxyServer": &p.Server, "ProxyOverride": &p.Override, "AutoConfigURL": &p.AutoConfigURL} {
		v, _, err := k.GetStringValue(name)
		switch {
		case err == nil:
			s := v
			*dst = &s
		case !errors.Is(err, registry.ErrNotExist):
			return p, err
		}
	}
	return p, nil
}

func (registryStore) Write(_ context.Context, p WinProxy) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open %s: %w", inetKey, err)
	}
	defer k.Close()
	if p.Enable != nil {
		if err := k.SetDWordValue("ProxyEnable", *p.Enable); err != nil {
			return err
		}
	} else if err := delValue(k, "ProxyEnable"); err != nil {
		return err
	}
	for name, v := range map[string]*string{"ProxyServer": p.Server, "ProxyOverride": p.Override, "AutoConfigURL": p.AutoConfigURL} {
		if v != nil {
			if err := k.SetStringValue(name, *v); err != nil {
				return err
			}
		} else if err := delValue(k, name); err != nil {
			return err
		}
	}
	notifyProxyChanged()
	return nil
}

func delValue(k registry.Key, name string) error {
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// notifyProxyChanged tells WinINET consumers (Chrome, Edge, .NET, ...) to reload.
func notifyProxyChanged() {
	dll := windows.NewLazySystemDLL("wininet.dll")
	set := dll.NewProc("InternetSetOptionW")
	if set.Find() != nil {
		return
	}
	const settingsChanged, refresh = 39, 37
	for _, opt := range []uintptr{settingsChanged, refresh} {
		_, _, _ = syscall.SyscallN(set.Addr(), 0, opt, 0, 0)
	}
}
