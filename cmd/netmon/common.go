package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"netmon/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"netmon/internal/app"
	"netmon/internal/config"
)

func versionString() string { return app.Version }

func defaultData() string {
	if d := os.Getenv("NETMON_DATA"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		// An elevated shell may start in C:\Windows\System32, so a relative ./data would differ
		// between the dashboard and the capture agent. Use a stable per-user location.
		if d, err := os.UserCacheDir(); err == nil { // %LOCALAPPDATA%
			return filepath.Join(d, "netmon", "data")
		}
	}
	return "./data"
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	data := fs.String("data", defaultData(), "data directory")
	return fs, data
}

// runtimeInfo is written by `netmon start` so that other commands can talk to it.
type runtimeInfo struct {
	PID     int    `json:"pid"`
	Addr    string `json:"addr"`
	Token   string `json:"token"`
	Started string `json:"startedAt"`
}

func runtimePath(data string) string { return filepath.Join(data, "runtime.json") }

func readRuntime(data string) (*runtimeInfo, error) {
	b, err := os.ReadFile(runtimePath(data))
	if err != nil {
		return nil, err
	}
	var ri runtimeInfo
	if err := json.Unmarshal(b, &ri); err != nil {
		return nil, err
	}
	if !platform.ProcessAlive(ri.PID) {
		return nil, errors.New("netmon is not running (stale runtime file)")
	}
	return &ri, nil
}

func apiCall(ri *runtimeInfo, method, path string, body any) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+ri.Addr+path, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+ri.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := &http.Client{Timeout: 4 * time.Minute}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b, resp.StatusCode, nil
}

func apiErrMsg(b []byte) string {
	var e struct {
		Error struct{ Message string } `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error.Message != "" {
		return e.Error.Message
	}
	return strings.TrimSpace(string(b))
}

func confirm(prompt string, yes bool) bool {
	if yes {
		return true
	}
	fmt.Print(prompt + " [y/N]: ")
	s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "y" || s == "yes"
}

func loadConfig(data string) (config.Config, error) {
	return config.Load(filepath.Join(data, "config.json"))
}

func logger(level string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

func openBrowser(url string) { _ = platform.OpenURL(url) }
