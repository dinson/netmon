package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"netmon/internal/capture"
	"netmon/internal/certificates"
	"netmon/internal/config"
	"netmon/internal/platform"
	"netmon/internal/process"
	"netmon/internal/storage"
)

func cmdOpen(args []string) error {
	fs, data := newFlags("open")
	_ = fs.Parse(args)
	ri, err := readRuntime(*data)
	if err != nil {
		return fmt.Errorf("%v (start it with `netmon start`)", err)
	}
	b, code, err := apiCall(ri, "POST", "/api/auth/launch", nil)
	if err != nil || code != 200 {
		return fmt.Errorf("could not get a sign-in token: %v %s", err, string(b))
	}
	var t struct{ Token string }
	_ = json.Unmarshal(b, &t)
	u := fmt.Sprintf("http://%s/?token=%s", ri.Addr, t.Token)
	fmt.Println("Opening", "http://"+ri.Addr)
	openBrowser(u)
	return nil
}

func cmdStatus(args []string) error {
	fs, data := newFlags("status")
	_ = fs.Parse(args)
	ri, err := readRuntime(*data)
	if err != nil {
		fmt.Println("netmon is not running")
		return nil
	}
	b, code, err := apiCall(ri, "GET", "/api/status", nil)
	if err != nil || code != 200 {
		return fmt.Errorf("status failed: %v %s", err, string(b))
	}
	var st map[string]any
	_ = json.Unmarshal(b, &st)
	get := func(path ...string) any {
		var cur any = st
		for _, p := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = m[p]
		}
		return cur
	}
	fmt.Printf("netmon %v  pid %d  dashboard http://%s\n", get("version"), ri.PID, ri.Addr)
	if s := get("session"); s != nil {
		fmt.Printf("session:   %v (%v events)\n", get("session", "name"), get("session", "eventCount"))
	} else {
		fmt.Println("session:   none (not recording)")
	}
	fmt.Printf("capture:   running=%v mode=%v packets=%v dropped=%v %v\n", get("capture", "running"), get("capture", "mode"), get("capture", "packetsSeen"), get("capture", "packetsDropped"), orStr(get("capture", "error")))
	fmt.Printf("proxy:     listening=%v addr=%v https-interception=%v system-proxy=%v\n", get("proxy", "listening"), get("proxy", "addr"), get("proxy", "interceptHTTPS"), get("proxy", "systemProxyEnabled"))
	fmt.Printf("ca:        exists=%v trusted=%v\n", get("ca", "exists"), get("ca", "trusted"))
	fmt.Printf("pipeline:  queue=%v/%v dropped=%v storageErrors=%v\n", get("pipeline", "queueLen"), get("pipeline", "queueCap"), get("pipeline", "droppedEvents"), get("pipeline", "storageErrors"))
	return nil
}

func orStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func cmdInterfaces(args []string) error {
	fs, data := newFlags("interfaces")
	_ = fs.Parse(args)
	cfg, _ := loadConfig(*data)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tUP\tCAPTURE\tADDRESSES")
	for _, i := range capture.ListInterfaces(cfg.Capture.Interfaces) {
		kind := i.Kind
		if i.Port != "" {
			kind += " (" + i.Port + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%v\t%v\t%s\n", i.Name, kind, i.Up, i.Selected, strings.Join(i.Addresses, ", "))
	}
	return tw.Flush()
}

// ---------- proxy ----------

func cmdProxy(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: netmon proxy enable|disable|restore")
	}
	sub, rest := args[0], args[1:]
	fs, data := newFlags("proxy " + sub)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	_ = fs.Parse(rest)
	sp := platform.NewSysProxy(nil, filepath.Join(*data, "proxy-state.json"))
	switch sub {
	case "enable":
		ri, err := readRuntime(*data)
		if err != nil {
			return errors.New("netmon must be running (`netmon start`): the system proxy must point at a live proxy, otherwise your internet access would break")
		}
		if !confirm("This changes your "+osName+" HTTP and HTTPS proxy settings to point at netmon.\nOriginal settings are saved first and restored by `netmon proxy disable`, on exit, or `netmon proxy restore`.\nProceed?", *yes) {
			return errors.New("cancelled")
		}
		b, code, err := apiCall(ri, "POST", "/api/proxy/enable", map[string]bool{"confirm": true})
		if err != nil || code != 200 {
			return fmt.Errorf("enable failed: %v %s", err, apiErrMsg(b))
		}
		fmt.Println("System proxy enabled. Run `netmon proxy disable` to restore your original settings.")
	case "disable":
		if ri, err := readRuntime(*data); err == nil {
			b, code, err := apiCall(ri, "POST", "/api/proxy/disable", nil)
			if err != nil || code != 200 {
				return fmt.Errorf("disable failed: %v %s", err, apiErrMsg(b))
			}
			fmt.Println("Original proxy settings restored.")
			return nil
		}
		fallthrough
	case "restore":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if !sp.IsActive() {
			fmt.Println("Nothing to restore: netmon is not holding any changed proxy settings.")
			return nil
		}
		if err := sp.Restore(ctx); err != nil {
			return err
		}
		fmt.Println("Original proxy settings restored.")
	default:
		return fmt.Errorf("unknown proxy command %q", sub)
	}
	return nil
}

func cmdWatchdog(args []string) error {
	fs, data := newFlags("proxy-watchdog")
	pid := fs.Int("pid", 0, "pid to watch")
	_ = fs.Parse(args)
	if *pid <= 0 {
		return errors.New("--pid required")
	}
	sp := platform.NewSysProxy(nil, filepath.Join(*data, "proxy-state.json"))
	return sp.Watch(context.Background(), *pid, time.Second)
}

func cmdHTTPS(args []string) error {
	if len(args) == 0 || (args[0] != "enable" && args[0] != "disable") {
		return errors.New("usage: netmon https enable|disable")
	}
	on := args[0] == "enable"
	fs, data := newFlags("https")
	_ = fs.Parse(args[1:])
	if ri, err := readRuntime(*data); err == nil {
		p := "/api/https/disable"
		if on {
			p = "/api/https/enable"
		}
		b, code, err := apiCall(ri, "POST", p, nil)
		if err != nil || code != 200 {
			return fmt.Errorf("failed: %v %s", err, apiErrMsg(b))
		}
	} else {
		if on && !certificates.Exists(filepath.Join(*data, "certificates")) {
			return errors.New("no CA yet: run `netmon ca generate` and `netmon ca install` first")
		}
		cfg, err := loadConfig(*data)
		if err != nil {
			return err
		}
		cfg.Proxy.InterceptHTTPS = on
		if err := config.NewStore(filepath.Join(*data, "config.json"), cfg).Save(); err != nil {
			return err
		}
	}
	if on {
		fmt.Println("HTTPS interception enabled. Clients that trust the netmon CA will be decrypted; pinned apps will fail or be tunnelled according to your exclusions.")
	} else {
		fmt.Println("HTTPS interception disabled (CONNECT tunnels pass through untouched).")
	}
	return nil
}

// ---------- CA ----------

func cmdCA(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: netmon ca generate|install|uninstall|delete|path")
	}
	sub := args[0]
	fs, data := newFlags("ca " + sub)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	force := fs.Bool("force", false, "overwrite an existing CA (generate)")
	_ = fs.Parse(args[1:])
	dir := filepath.Join(*data, "certificates")
	ctx := context.Background()
	trust := platform.NewTrust(nil)
	switch sub {
	case "generate":
		ca, err := certificates.Generate(dir, *force)
		if err != nil {
			return err
		}
		fmt.Printf("Generated CA\n  certificate: %s\n  private key: %s (mode 0600, never leaves this machine)\n  SHA-256:     %s\nNothing is trusted yet. Next: `netmon ca install`.\n", ca.Path(), certificates.KeyPath(dir), ca.Fingerprint())
	case "path":
		fmt.Println(certificates.CertPath(dir))
	case "install":
		ca, err := certificates.Load(dir)
		if err != nil {
			return err
		}
		if !confirm(fmt.Sprintf("This adds the netmon CA (%s...) to your %s as a TRUSTED ROOT.\nAnyone with the CA private key (%s) could impersonate any website to this computer,\nso keep it private and run `netmon ca uninstall` when you are done.\n%s Proceed?", ca.Fingerprint()[:16], trustStore, certificates.KeyPath(dir), trustPrompt), *yes) {
			return errors.New("cancelled")
		}
		if err := trust.Install(ctx, ca.Path()); err != nil {
			return err
		}
		fmt.Println("CA installed and trusted for this user. Enable decryption with `netmon https enable`.")
	case "uninstall":
		ca, err := certificates.Load(dir)
		if err != nil {
			return err
		}
		if !confirm("Remove the netmon CA from your "+trustStore+"?", *yes) {
			return errors.New("cancelled")
		}
		if ri, err := readRuntime(*data); err == nil {
			_, _, _ = apiCall(ri, "POST", "/api/https/disable", nil)
		}
		if err := trust.Uninstall(ctx, ca.Path()); err != nil {
			return err
		}
		fmt.Println("CA removed from the trust store. HTTPS interception should now be disabled (`netmon https disable`).")
	case "delete":
		if !confirm("Delete the CA certificate and private key files?", *yes) {
			return errors.New("cancelled")
		}
		return certificates.Remove(dir)
	default:
		return fmt.Errorf("unknown ca command %q", sub)
	}
	return nil
}

// ---------- sessions / export ----------

func openManager(data string) (*storage.Manager, error) {
	return storage.NewManager(data, func() storage.Options { return storage.Options{IndexCap: 100000} }, nil)
}

func cmdSessions(args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: netmon sessions list")
	}
	fs, data := newFlags("sessions list")
	_ = fs.Parse(args[1:])
	m, err := openManager(*data)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tSTARTED\tDURATION\tEVENTS\tSIZE")
	for _, s := range m.List() {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", s.ID, s.Name, s.Status, s.StartedAt.Local().Format("2006-01-02 15:04:05"),
			(time.Duration(s.DurationSec) * time.Second).String(), s.EventCount, humanBytes(s.SizeBytes))
	}
	return tw.Flush()
}

func humanBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for x := n / u; x >= u; x /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func cmdExport(args []string) error {
	fs, data := newFlags("export")
	session := fs.String("session", "latest", "session id or 'latest'")
	format := fs.String("format", "jsonl", "jsonl|json|csv|har")
	out := fs.String("out", "-", "output file ('-' = stdout)")
	var filters multi
	fs.Var(&filters, "filter", "filter key=value (repeatable), same keys as the API: type, app, domain, status, method, from, to, q ...")
	_ = fs.Parse(args)
	m, err := openManager(*data)
	if err != nil {
		return err
	}
	id := *session
	if id == "latest" {
		l := m.List()
		if len(l) == 0 {
			return errors.New("no sessions found")
		}
		id = l[0].ID
	}
	sess, err := m.Open(id)
	if err != nil {
		return err
	}
	if err := sess.WaitIndex(); err != nil {
		return err
	}
	q := url.Values{}
	for _, f := range filters {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return fmt.Errorf("bad --filter %q (want key=value)", f)
		}
		q.Set(k, v)
	}
	flt, err := storage.ParseFilter(q)
	if err != nil {
		return err
	}
	if len(flt.Types) == 0 && flt.Flow == "" {
		flt.Types = map[events_Type]bool{}
		for _, t := range allTypes {
			flt.Types[t] = true
		}
	}
	var w io.Writer = os.Stdout
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	n, err := storage.Export(context.Background(), sess, flt, *format, w)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "exported %d events from %s\n", n, id)
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// ---------- capture agent ----------

func cmdAgent(args []string) error {
	fs, data := newFlags("capture-agent")
	sock := fs.String("socket", "", "unix socket path (default <data>/agent-<uid>.sock, Windows: <data>/agent.sock)")
	uid := fs.Int("uid", -1, "uid allowed to connect (macOS; default $SUDO_UID)")
	_ = fs.Parse(args)
	owner := *uid
	path := *sock
	abs, _ := filepath.Abs(*data)
	if runtime.GOOS == "windows" {
		// No uid concept: the agent authenticates clients with a token file only this user can read.
		if path == "" {
			path = capture.DefaultAgentSocket(abs)
		}
	} else {
		if owner < 0 {
			if s := os.Getenv("SUDO_UID"); s != "" {
				owner, _ = strconv.Atoi(s)
			}
		}
		if owner <= 0 {
			return errors.New("cannot determine the owning user; run via `sudo netmon capture-agent` or pass --uid")
		}
		if path == "" {
			path = filepath.Join(abs, "agent-"+strconv.Itoa(owner)+".sock")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("netmon capture agent: serving %s (Ctrl+C to stop)\n", path)
	return capture.RunAgent(ctx, path, owner, logger("info"))
}

// ---------- doctor ----------

type check struct{ ok, warn bool }

func cmdDoctor(args []string) error {
	fs, data := newFlags("doctor")
	_ = fs.Parse(args)
	cfg, cerr := loadConfig(*data)
	bad := 0
	res := func(ok bool, name, detail, fix string) {
		mark := "  ok  "
		if !ok {
			mark = " FAIL "
			bad++
		}
		fmt.Printf("[%s] %s", mark, name)
		if detail != "" {
			fmt.Printf(": %s", detail)
		}
		fmt.Println()
		if !ok && fix != "" {
			fmt.Printf("         -> %s\n", fix)
		}
	}
	note := func(name, detail string) { fmt.Printf("[ info ] %s: %s\n", name, detail) }

	note("OS", runtime.GOOS+" "+platform.OSVersion())
	note("netmon", versionString())
	note("capture backend", capture.CaptureBackend())
	res(cerr == nil, "configuration", *data+"/config.json", fmt.Sprint(cerr))
	if fi, err := os.Stat(*data); err == nil {
		if runtime.GOOS == "windows" {
			note("data directory", *data+" (access follows the NTFS ACL of the parent folder; secrets are restricted per file)")
		} else {
			res(fi.Mode().Perm()&0o077 == 0, "data directory permissions", fi.Mode().Perm().String(), "chmod 700 "+*data)
		}
	} else {
		note("data directory", "not created yet ("+*data+")")
	}

	// capture privileges
	direct := capture.CanCaptureDirectly()
	sock := capture.DefaultAgentSocket(*data)
	agentUp := false
	if c, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		c.Close()
		agentUp = true
	}
	switch {
	case direct && runtime.GOOS == "windows":
		res(true, "packet capture access", "this shell is elevated; netmon can capture directly", "")
	case direct:
		res(true, "packet capture access", "/dev/bpf readable by this user", "")
	case agentUp:
		res(true, "packet capture access", "capture agent reachable at "+sock, "")
	case runtime.GOOS == "windows":
		res(false, "packet capture access", "not elevated and no capture agent is running",
			"in PowerShell started with \"Run as administrator\": "+agentCmd(*data))
	default:
		res(false, "packet capture access", "/dev/bpf* is root-only and no capture agent is running",
			"in another terminal run: "+agentCmd(*data)+"   (or install a ChmodBPF launch daemon; see README)")
	}
	sel := capture.ResolveInterfaces(cfg.Capture.Interfaces)
	res(len(sel) > 0, "capture interfaces", strings.Join(sel, ", "), "check `netmon interfaces` and capture.interfaces in config.json")
	for _, i := range capture.ListInterfaces(cfg.Capture.Interfaces) {
		global := false
		for _, a := range i.Addresses {
			if !strings.HasPrefix(a, "fe80") {
				global = true
			}
		}
		if i.VPN && i.Up && global {
			note("VPN interface", i.Name+" is up: traffic may appear twice (clear on the tunnel, encrypted on the physical interface) and has limited visibility")
		}
	}

	// process attribution
	socks, err := platform.ScanSockets()
	res(err == nil && len(socks) > 0, "process attribution ("+attributionBackend()+")", fmt.Sprintf("%d sockets visible", len(socks)), fmt.Sprint(err))
	r := process.NewResolver(time.Second)
	r.Refresh()
	if !platform.IsElevated() {
		if runtime.GOOS == "windows" {
			note("process attribution", "running unelevated: some system/protected processes cannot be inspected and show only their name")
		} else {
			note("process attribution", "running unprivileged: sockets of other users' (root/system) processes are not visible, so some flows will be 'unknown'")
		}
	}
	if out, err := lsofOutput(); err == nil {
		n := strings.Count(string(out), "\np") + 1
		note("lsof cross-check", fmt.Sprintf("%d processes with established TCP sockets (diagnostic only; netmon does not shell out per connection)", n))
	}

	// ports
	for name, addr := range map[string]string{"dashboard": cfg.Listen, "proxy": cfg.Proxy.Listen} {
		if ri, err := readRuntime(*data); err == nil {
			note(name+" port", "netmon is already running (pid "+strconv.Itoa(ri.PID)+")")
			break
		}
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			ln.Close()
		}
		res(err == nil, name+" address "+addr, "available", fmt.Sprint(err))
	}

	// CA
	dir := filepath.Join(*data, "certificates")
	if certificates.Exists(dir) {
		ca, err := certificates.Load(dir)
		res(err == nil, "CA certificate", fmt.Sprint(map[bool]string{true: ca.Fingerprint()[:16] + "...", false: "unreadable"}[err == nil]), "regenerate with `netmon ca generate --force`")
		if err == nil {
			if fi, e := os.Stat(certificates.KeyPath(dir)); e == nil {
				res(fi.Mode().Perm() == 0o600, "CA private key permissions", fi.Mode().Perm().String(), "chmod 600 "+certificates.KeyPath(dir))
			}
			tr := platform.NewTrust(nil)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			inKC, trusted := tr.InKeychain(ctx, ca.Path()), tr.IsTrusted(ctx, ca.Path())
			cancel()
			note("CA in "+trustStore, fmt.Sprint(inKC))
			if cfg.Proxy.InterceptHTTPS {
				res(trusted, "CA trusted by "+osName, fmt.Sprint(trusted), "run `netmon ca install` ("+trustPrompt+")")
			} else {
				note("CA trusted by "+osName, fmt.Sprint(trusted))
			}
		}
	} else {
		note("CA", "not generated (needed only for HTTPS inspection): `netmon ca generate`")
		if cfg.Proxy.InterceptHTTPS {
			res(false, "HTTPS interception config", "interception is on but no CA exists", "run `netmon ca generate && netmon ca install`")
		}
	}

	// system proxy
	sp := platform.NewSysProxy(nil, filepath.Join(*data, "proxy-state.json"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if st, err := sp.LoadState(); err == nil && st.Active {
		alive := platform.ProcessAlive(st.OwnerPID)
		res(alive, "system proxy ownership", fmt.Sprintf("netmon pid %d changed the system proxy to %s", st.OwnerPID, st.ProxyAddr),
			"the owning process is gone: run `netmon proxy restore`")
	} else {
		note("system proxy", "not modified by netmon")
	}
	svcs, err := sp.Services(ctx)
	res(err == nil, "network services", strings.Join(svcs, ", "), fmt.Sprint(err))
	for _, s := range svcs {
		if p, err := sp.Read(ctx, s); err == nil {
			if p.Web.Enabled || p.Secure.Enabled {
				note("proxy on "+s, fmt.Sprintf("web=%v %s:%d secure=%v %s:%d", p.Web.Enabled, p.Web.Server, p.Web.Port, p.Secure.Enabled, p.Secure.Server, p.Secure.Port))
			}
		}
	}
	// tools
	var missing []string
	for _, t := range requiredTools() {
		if _, err := os.Stat(t); err != nil {
			missing = append(missing, t)
		}
	}
	sort.Strings(missing)
	res(len(missing) == 0, "system tools", strings.Join(missing, ", "), toolsFix)
	_ = http.StatusOK
	if bad > 0 {
		fmt.Printf("\n%d problem(s) found.\n", bad)
		return errors.New("doctor found problems")
	}
	fmt.Println("\nAll checks passed.")
	return nil
}
