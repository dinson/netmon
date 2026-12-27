package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"netmon/internal/platform"
	"os"
	"os/signal"
	"syscall"
	"time"

	"netmon/internal/api"
	"netmon/internal/app"
	"netmon/internal/webui"
)

func cmdStart(args []string) error {
	fs, data := newFlags("start")
	listen := fs.String("listen", "", "dashboard address (loopback only; default from config: 127.0.0.1:8080)")
	proxyListen := fs.String("proxy-listen", "", "proxy address (loopback only; default 127.0.0.1:8888)")
	noCapture := fs.Bool("no-capture", false, "disable passive packet capture")
	noProxy := fs.Bool("no-proxy", false, "do not start the HTTP/HTTPS proxy")
	intercept := fs.Bool("intercept-https", false, "decrypt HTTPS through the proxy (requires a trusted CA)")
	sysProxy := fs.Bool("system-proxy", false, "configure the "+osName+" system proxy (asks for approval, restored on exit)")
	yes := fs.Bool("yes", false, "answer yes to approval prompts (use with care)")
	open := fs.Bool("open", false, "open the dashboard in the default browser")
	noRecord := fs.Bool("no-record", false, "start without beginning a recording session")
	name := fs.String("session-name", "", "name of the initial session")
	unsafe := fs.Bool("unsafe-no-redaction", false, "DANGEROUS: store secrets (tokens, cookies, passwords) unredacted")
	level := fs.String("log-level", "info", "debug|info|warn|error")
	_ = fs.Parse(args)

	log := logger(*level)
	cfg, err := loadConfig(*data)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *proxyListen != "" {
		cfg.Proxy.Listen = *proxyListen
	}
	if *noCapture {
		cfg.Capture.Enabled = false
	}
	if *noProxy {
		cfg.Proxy.Enabled = false
	}
	if *intercept {
		cfg.Proxy.InterceptHTTPS = true
	}
	if *unsafe {
		fmt.Fprintln(os.Stderr, "\n  WARNING: --unsafe-no-redaction stores Authorization headers, cookies, tokens and passwords in clear text on disk.")
		cfg.Privacy.UnsafeCaptureUnredacted = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if ri, err := readRuntime(*data); err == nil {
		return fmt.Errorf("netmon is already running (pid %d, %s); use `netmon open`", ri.PID, ri.Addr)
	}

	a, err := app.New(app.Options{DataDir: *data, Config: cfg, Log: log})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := a.Run(ctx); err != nil {
		return err
	}
	srv := api.New(a, webui.FS())
	addr, err := srv.Start(ctx, cfg.Listen)
	if err != nil {
		a.Shutdown()
		return fmt.Errorf("dashboard: %w", err)
	}
	ri := runtimeInfo{PID: os.Getpid(), Addr: addr, Token: srv.BearerToken(), Started: time.Now().Format(time.RFC3339)}
	b, _ := json.Marshal(ri)
	if err := os.WriteFile(runtimePath(*data), b, 0o600); err != nil {
		log.Warn("could not write runtime file", "err", err)
	} else if err := platform.RestrictToUser(runtimePath(*data)); err != nil {
		log.Warn("could not restrict runtime file to the current user", "err", err)
	}
	defer os.Remove(runtimePath(*data))

	if !*noRecord {
		if _, err := a.StartRecording(*name); err != nil {
			log.Error("could not start session", "err", err)
		}
	}
	if *sysProxy {
		if !a.Proxy.Listening() {
			log.Error("--system-proxy ignored: proxy is not listening")
		} else if confirm(fmt.Sprintf("\nnetmon will set the %s HTTP and HTTPS proxy to %s.\nYour current settings are saved first and restored when netmon exits (or via `netmon proxy restore`).\nProceed?", osName, a.Proxy.Addr()), *yes) {
			if svcs, err := a.EnableSystemProxy(ctx); err != nil {
				log.Error("could not enable system proxy", "err", err)
			} else {
				log.Info("system proxy enabled", "services", svcs)
			}
		}
	}

	capState := "Disabled"
	if cfg.Capture.Enabled {
		cs := a.Engine.Status()
		switch {
		case cs.Running:
			capState = fmt.Sprintf("Active (%s, %v)", cs.Mode, cs.Interfaces)
		case *noRecord:
			capState = "Idle (no session)"
		default:
			capState = "UNAVAILABLE - " + cs.Error
		}
	}
	httpsState := "Off (enable with `netmon https enable` after `netmon ca install`)"
	if cfg.Proxy.InterceptHTTPS {
		if a.CurrentCA() == nil {
			httpsState = "Requested but no CA (run `netmon ca generate`)"
		} else if _, trusted := a.TrustStatus(); !trusted {
			httpsState = "On, but the CA is NOT trusted yet (run `netmon ca install`)"
		} else {
			httpsState = "Active"
		}
	}
	proxyState := "Disabled"
	if a.Proxy.Listening() {
		proxyState = a.Proxy.Addr()
	}
	fmt.Printf("\nDashboard: http://%s\nHTTP proxy: %s\nPacket capture: %s\nHTTPS inspection: %s\nStorage: %s/\n", addr, proxyState, capState, httpsState, *data)
	if cs := a.Engine.Status(); cfg.Capture.Enabled && !cs.Running && cs.Hint != "" {
		fmt.Printf("\n  Hint: %s\n", cs.Hint)
	}
	launch := fmt.Sprintf("http://%s/?token=%s", addr, srv.NewLaunchToken())
	fmt.Printf("\nSign-in link (single use): %s\nPress Ctrl+C to stop.\n\n", launch)
	if *open {
		openBrowser(launch)
	}

	<-ctx.Done()
	log.Info("shutting down")
	done := make(chan struct{})
	go func() { a.Shutdown(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		log.Error("shutdown timed out")
	}
	_ = http.ErrServerClosed
	return nil
}
