// Package app wires every component together and owns the recording lifecycle.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"netmon/internal/capture"
	"netmon/internal/certificates"
	"netmon/internal/config"
	"netmon/internal/correlation"
	"netmon/internal/events"
	"netmon/internal/pipeline"
	"netmon/internal/platform"
	"netmon/internal/process"
	"netmon/internal/proxy"
	"netmon/internal/security"
	"netmon/internal/statistics"
	"netmon/internal/storage"
	"netmon/internal/stream"
)

const Version = "1.0.0"

type App struct {
	Cfg     *config.Store
	DataDir string
	Log     *slog.Logger
	Started time.Time

	Store  *storage.Manager
	Pipe   *pipeline.Pipeline
	Hub    *stream.Hub
	Red    *security.Redactor
	Res    *process.Resolver
	Linker *correlation.Linker
	Engine *capture.Engine
	Proxy  *proxy.Server
	Sys    *platform.SysProxy
	Trust  *platform.Trust

	mu       sync.Mutex
	ca       *certificates.Authority
	agg      *statistics.Aggregator
	hist     map[string]*statistics.Aggregator
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	proxyErr string
	trustAt  time.Time
	trusted  bool
	inKC     bool
}

type Options struct {
	DataDir  string
	Config   config.Config
	Log      *slog.Logger
	Override func(*config.Config) // CLI flags applied on top of the file config
}

func New(o Options) (*App, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	cfgPath := filepath.Join(o.DataDir, "config.json")
	store := config.NewStore(cfgPath, o.Config)
	a := &App{Cfg: store, DataDir: o.DataDir, Log: o.Log, Started: time.Now(), hist: map[string]*statistics.Aggregator{}}
	cfg := store.Get()
	mgr, err := storage.NewManager(o.DataDir, a.storageOpts, o.Log)
	if err != nil {
		return nil, err
	}
	a.Store = mgr
	a.Red = security.NewRedactor(cfg.Privacy.Redact && !cfg.Privacy.UnsafeCaptureUnredacted, cfg.Privacy.ExtraRedactKeys)
	a.Hub = stream.NewHub(1024, 16)
	a.Pipe = pipeline.New(cfg.Storage.EventQueueSize, a.Red, a.Hub, o.Log)
	a.Res = process.NewResolver(750 * time.Millisecond)
	a.Linker = correlation.NewLinker(50000, 10*time.Minute)
	a.Sys = platform.NewSysProxy(nil, filepath.Join(o.DataDir, "proxy-state.json"))
	a.Trust = platform.NewTrust(nil)
	certDir := filepath.Join(o.DataDir, "certificates")
	if ca, err := certificates.Load(certDir); err == nil {
		a.ca = ca
	}
	a.Engine = capture.NewEngine(store.Get, capture.Deps{Sink: a.Pipe, Traffic: a.Pipe, Resolver: a.Res, Linker: a.Linker, Log: o.Log,
		AgentSocket: capture.DefaultAgentSocket(o.DataDir),
		ProxyPort:   func() int { return a.Proxy.Port() }})
	a.Proxy = proxy.New(proxy.Deps{Config: store.Get, CA: a.CurrentCA, Sink: a.Pipe, Resolver: a.Res, Linker: a.Linker,
		Flows: a.Engine, Red: a.Red, Log: o.Log,
		Payloads: func() proxy.PayloadStore {
			if s := a.Store.Active(); s != nil {
				return s
			}
			return nil
		}})
	return a, nil
}

func (a *App) storageOpts() storage.Options {
	c := a.Cfg.Get()
	return storage.Options{MaxFileBytes: int64(c.Storage.MaxFileMB) << 20, Compress: c.Storage.CompressCompleted,
		IndexCap: c.Storage.MaxIndexEntries, QueueSize: 4096, Logger: a.Log}
}

func (a *App) CertDir() string { return filepath.Join(a.DataDir, "certificates") }

func (a *App) CurrentCA() *certificates.Authority {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ca
}

// Run starts the background services. It returns once they are running.
func (a *App) Run(ctx context.Context) error {
	a.ctx, a.cancel = context.WithCancel(ctx)
	if restored, err := a.Sys.RestoreIfOwnerDead(a.ctx); restored {
		if err != nil {
			a.Log.Error("could not restore system proxy left by a crashed run", "err", err)
		} else {
			a.Log.Warn("restored system proxy settings left behind by a previous crashed run")
		}
	}
	a.spawn(func() { a.Res.Run(a.ctx) })
	a.spawn(func() { a.Pipe.Run(a.ctx) })
	a.spawn(func() {
		a.Store.Janitor(a.ctx, func() storage.Limits {
			c := a.Cfg.Get()
			return storage.Limits{RetentionDays: c.Storage.RetentionDays, MaxDiskBytes: int64(c.Storage.MaxDiskMB) << 20}
		})
	})
	a.spawn(a.statsSaver)
	if a.Cfg.Get().Proxy.Enabled {
		if err := a.Proxy.Start(a.ctx); err != nil {
			a.proxyErr = err.Error()
			a.Log.Error("proxy failed to start", "err", err)
		}
	}
	return nil
}

func (a *App) spawn(f func()) {
	a.wg.Add(1)
	go func() { defer a.wg.Done(); f() }()
}

func (a *App) statsSaver() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
			a.saveStats()
		}
	}
}

func (a *App) saveStats() {
	a.mu.Lock()
	agg := a.agg
	a.mu.Unlock()
	if s := a.Store.Active(); s != nil && agg != nil {
		_ = s.SaveJSON("stats.json", agg.Save())
	}
}

// StartRecording begins a new session and (re)starts passive capture.
func (a *App) StartRecording(name string) (*storage.Session, error) {
	a.StopRecording()
	cfg := a.Cfg.Get()
	sess, err := a.Store.Start(name, cfg)
	if err != nil {
		return nil, err
	}
	agg := statistics.New()
	a.mu.Lock()
	a.agg = agg
	a.mu.Unlock()
	a.Pipe.SetTarget(&pipeline.Target{Session: sess, Stats: agg})
	a.Engine.SetRawDir(sess.PacketsDir())
	if cfg.Capture.Enabled {
		if err := a.Engine.Start(a.ctx); err != nil {
			a.Log.Warn("passive capture unavailable", "err", err)
			a.Pipe.Emit(&events.Event{EventType: events.CaptureError, CaptureSource: events.SourceSystem,
				Error: &events.ErrorInfo{Component: "capture", Message: err.Error()}})
		}
	}
	return sess, nil
}

// StopRecording stops capture and completes the active session. The proxy keeps
// forwarding traffic (it must not break connectivity if the system proxy is set).
func (a *App) StopRecording() {
	if a.Store.Active() == nil {
		a.Engine.Stop()
		return
	}
	a.Engine.Stop()
	a.drainPipeline()
	a.saveStats()
	a.Pipe.SetTarget(nil)
	_ = a.Store.StopActive()
}

func (a *App) drainPipeline() {
	for i := 0; i < 100 && a.Pipe.QueueLen() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
}

func (a *App) Recording() bool { return a.Store.Active() != nil }

// Stats returns the aggregator for a session id ("" = active).
func (a *App) Stats(id string) (*statistics.Aggregator, error) {
	if act := a.Store.Active(); act != nil && (id == "" || id == act.ID()) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.agg, nil
	}
	if id == "" {
		return statistics.New(), nil
	}
	a.mu.Lock()
	if g, ok := a.hist[id]; ok {
		a.mu.Unlock()
		return g, nil
	}
	a.mu.Unlock()
	s, err := a.Store.Open(id)
	if err != nil {
		return nil, err
	}
	agg := statistics.New()
	var st statistics.State
	if err := s.LoadJSON("stats.json", &st); err == nil {
		agg.Restore(st)
	} else if err := s.Scan(context.Background(), func(e *events.Event) bool { agg.ObserveReplay(e); return true }); err != nil {
		return nil, err
	}
	a.mu.Lock()
	if len(a.hist) > 4 {
		a.hist = map[string]*statistics.Aggregator{}
	}
	a.hist[id] = agg
	a.mu.Unlock()
	return agg, nil
}

// ApplyConfig is called after settings changed; it applies what can be live.
func (a *App) ApplyConfig(old, cur config.Config) []string {
	a.Red.Configure(cur.Privacy.Redact && !cur.Privacy.UnsafeCaptureUnredacted, cur.Privacy.ExtraRedactKeys)
	var restart []string
	if old.Listen != cur.Listen {
		restart = append(restart, "listen")
	}
	if old.Proxy.Listen != cur.Proxy.Listen || old.Proxy.MaxConnections != cur.Proxy.MaxConnections || old.Proxy.Enabled != cur.Proxy.Enabled {
		restart = append(restart, "proxy.listen / proxy.enabled / proxy.maxConcurrentConnections")
	}
	if fmt.Sprint(old.Capture) != fmt.Sprint(cur.Capture) {
		restart = append(restart, "capture.* (restart capture)")
	}
	if old.Storage.MaxFileMB != cur.Storage.MaxFileMB || old.Storage.CompressCompleted != cur.Storage.CompressCompleted ||
		old.Storage.MaxIndexEntries != cur.Storage.MaxIndexEntries || old.Storage.EventQueueSize != cur.Storage.EventQueueSize {
		restart = append(restart, "storage.* (applies to the next session / restart)")
	}
	return restart
}

// ---------- CA ----------

func (a *App) GenerateCA(force bool) (*certificates.Authority, error) {
	ca, err := certificates.Generate(a.CertDir(), force)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.ca, a.trustAt = ca, time.Time{}
	a.mu.Unlock()
	return ca, nil
}

func (a *App) RemoveCA() error {
	a.mu.Lock()
	a.ca, a.trustAt = nil, time.Time{}
	a.mu.Unlock()
	return certificates.Remove(a.CertDir())
}

// TrustStatus returns (inKeychain, trusted), cached for a few seconds.
func (a *App) TrustStatus() (bool, bool) {
	a.mu.Lock()
	ca := a.ca
	if ca == nil {
		a.mu.Unlock()
		return false, false
	}
	if time.Since(a.trustAt) < 10*time.Second {
		kc, tr := a.inKC, a.trusted
		a.mu.Unlock()
		return kc, tr
	}
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kc, tr := a.Trust.InKeychain(ctx, ca.Path()), a.Trust.IsTrusted(ctx, ca.Path())
	a.mu.Lock()
	a.inKC, a.trusted, a.trustAt = kc, tr, time.Now()
	a.mu.Unlock()
	return kc, tr
}

func (a *App) InvalidateTrust() { a.mu.Lock(); a.trustAt = time.Time{}; a.mu.Unlock() }

// ---------- system proxy ----------

func (a *App) EnableSystemProxy(ctx context.Context) ([]string, error) {
	if !a.Proxy.Listening() {
		return nil, errors.New("the netmon proxy is not listening")
	}
	cfg := a.Cfg.Get()
	port := a.Proxy.Port()
	svcs, err := a.Sys.Enable(ctx, cfg.Proxy.NetworkServices, "127.0.0.1", port)
	if err != nil {
		return svcs, err
	}
	a.spawnWatchdog()
	return svcs, nil
}

func (a *App) DisableSystemProxy(ctx context.Context) error { return a.Sys.Restore(ctx) }

// spawnWatchdog starts a detached helper that restores the proxy if this
// process dies without cleaning up (crash, SIGKILL).
func (a *App) spawnWatchdog() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "proxy-watchdog", "--pid", strconv.Itoa(os.Getpid()), "--data", a.DataDir)
	platform.Detach(cmd)
	if err := cmd.Start(); err != nil {
		a.Log.Warn("could not start proxy watchdog", "err", err)
		return
	}
	go func() { _ = cmd.Wait() }()
}

// Shutdown stops everything cleanly and restores the system proxy.
func (a *App) Shutdown() {
	a.StopRecording()
	if a.Sys.IsActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := a.Sys.Restore(ctx); err != nil {
			a.Log.Error("failed to restore system proxy; run `netmon proxy restore`", "err", err)
		} else {
			a.Log.Info("system proxy settings restored")
		}
		cancel()
	}
	a.Proxy.Stop()
	if a.cancel != nil {
		a.cancel()
	}
	a.wg.Wait()
	_ = a.Store.Close()
}

func (a *App) ProxyError() string { return a.proxyErr }
