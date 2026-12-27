package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ProxySetting is one protocol's proxy configuration for a network service.
type ProxySetting struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
}

type ServiceProxy struct {
	Service string       `json:"service"`
	Web     ProxySetting `json:"web"`
	Secure  ProxySetting `json:"secure"`
	Bypass  []string     `json:"bypass"`
	// Win holds the raw per-user WinINET values on Windows.
	Win *WinProxy `json:"win,omitempty"`
}

// ProxyState is persisted to disk BEFORE any system proxy is modified so the
// original configuration can always be restored (shutdown, CLI, watchdog).
type ProxyState struct {
	Active    bool           `json:"active"`
	OwnerPID  int            `json:"ownerPid"`
	ProxyAddr string         `json:"proxyAddr"`
	ChangedAt time.Time      `json:"changedAt"`
	Originals []ServiceProxy `json:"originals"`
}

// proxyBackend reads and writes the OS proxy configuration. macOS: networksetup
// per network service. Windows: the per-user WinINET settings (one pseudo service).
type proxyBackend interface {
	Services(ctx context.Context) ([]string, error)
	Read(ctx context.Context, svc string) (ServiceProxy, error)
	// Apply points the HTTP and HTTPS proxy of svc at host:port.
	Apply(ctx context.Context, svc, host string, port int) error
	// Put restores a previously recorded configuration.
	Put(ctx context.Context, original ServiceProxy) error
}

// SysProxy manages the OS system proxy with a persisted original state.
type SysProxy struct {
	R         Runner // used by the macOS backend; kept for tests
	StatePath string
	be        proxyBackend
}

func NewSysProxy(r Runner, statePath string) *SysProxy {
	return &SysProxy{R: r, StatePath: statePath, be: defaultBackend(r)}
}

// NewSysProxyWith builds a SysProxy over an explicit backend (tests).
func newSysProxyWith(be proxyBackend, statePath string) *SysProxy {
	return &SysProxy{StatePath: statePath, be: be}
}

// Services lists the configurable network services.
func (s *SysProxy) Services(ctx context.Context) ([]string, error) { return s.be.Services(ctx) }

// Read returns the current configuration of a service.
func (s *SysProxy) Read(ctx context.Context, svc string) (ServiceProxy, error) {
	return s.be.Read(ctx, svc)
}

func (s *SysProxy) LoadState() (ProxyState, error) {
	var st ProxyState
	b, err := os.ReadFile(s.StatePath)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

func (s *SysProxy) saveState(st ProxyState) error {
	if err := os.MkdirAll(filepath.Dir(s.StatePath), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := s.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.StatePath)
}

// Enable points the web and secure web proxy of the given services (all enabled
// services if empty) at host:port. The original settings are saved first. If a
// previous run left an active state, the *original* originals are kept.
func (s *SysProxy) Enable(ctx context.Context, services []string, host string, port int) ([]string, error) {
	if len(services) == 0 {
		var err error
		if services, err = s.Services(ctx); err != nil {
			return nil, err
		}
	}
	st, err := s.LoadState()
	if err != nil || !st.Active {
		st = ProxyState{}
		for _, svc := range services {
			sp, err := s.Read(ctx, svc)
			if err != nil {
				return nil, fmt.Errorf("reading proxy settings of %q: %w", svc, err)
			}
			st.Originals = append(st.Originals, sp)
		}
	} else { // already modified earlier: keep existing originals, add new services
		known := map[string]bool{}
		for _, o := range st.Originals {
			known[o.Service] = true
		}
		for _, svc := range services {
			if !known[svc] {
				if sp, err := s.Read(ctx, svc); err == nil {
					st.Originals = append(st.Originals, sp)
				}
			}
		}
	}
	st.Active, st.OwnerPID, st.ProxyAddr, st.ChangedAt = true, os.Getpid(), fmt.Sprintf("%s:%d", host, port), time.Now().UTC()
	if err := s.saveState(st); err != nil { // saved BEFORE modification
		return nil, err
	}
	var changed []string
	for _, svc := range services {
		if err := s.be.Apply(ctx, svc, host, port); err != nil {
			_ = s.Restore(ctx) // roll back what we changed
			return changed, err
		}
		changed = append(changed, svc)
	}
	return changed, nil
}

// Restore puts every recorded original setting back and clears the state.
func (s *SysProxy) Restore(ctx context.Context) error {
	st, err := s.LoadState()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Active {
		return nil
	}
	var firstErr error
	for _, o := range st.Originals {
		if err := s.be.Put(ctx, o); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return firstErr // keep the state so a retry is possible
	}
	st.Active = false
	return s.saveState(st)
}

// IsActive reports whether netmon currently owns the system proxy settings.
func (s *SysProxy) IsActive() bool {
	st, err := s.LoadState()
	return err == nil && st.Active
}

// RestoreIfOwnerDead restores the original settings when the process that
// changed them no longer exists (crash recovery).
func (s *SysProxy) RestoreIfOwnerDead(ctx context.Context) (bool, error) {
	st, err := s.LoadState()
	if err != nil || !st.Active {
		return false, nil
	}
	if st.OwnerPID > 0 && st.OwnerPID != os.Getpid() {
		if ProcessAlive(st.OwnerPID) {
			return false, nil
		}
	}
	return true, s.Restore(ctx)
}

// Watch blocks until pid exits, then restores the proxy. It is the body of the
// detached `netmon proxy-watchdog` process that survives a crash or SIGKILL of
// the main process.
func (s *SysProxy) Watch(ctx context.Context, pid int, poll time.Duration) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
		if !ProcessAlive(pid) {
			return s.Restore(ctx)
		}
		if !s.IsActive() { // someone restored already
			return nil
		}
	}
}
