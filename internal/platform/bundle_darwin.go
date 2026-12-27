//go:build darwin

package platform

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// BundleOf finds the outermost .app bundle containing exe and reads its
// Info.plist (through plutil, which understands binary plists). Results should
// be cached by the caller: this shells out.
func BundleOf(exe string) BundleInfo {
	i := strings.Index(exe, ".app/")
	if i < 0 {
		return BundleInfo{}
	}
	app := exe[:i+4]
	bi := BundleInfo{AppPath: app, AppName: strings.TrimSuffix(filepath.Base(app), ".app")}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", filepath.Join(app, "Contents", "Info.plist")).Output()
	if err != nil {
		return bi
	}
	var m map[string]any
	if json.Unmarshal(out, &m) != nil {
		return bi
	}
	if v, ok := m["CFBundleIdentifier"].(string); ok {
		bi.BundleID = v
	}
	if v, ok := m["CFBundleDisplayName"].(string); ok && v != "" {
		bi.AppName = v
	} else if v, ok := m["CFBundleName"].(string); ok && v != "" {
		bi.AppName = v
	}
	return bi
}

// CodeSign inspects the signature of path with `codesign -dv`.
func CodeSign(path string) Signature {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", "--verbose=2", path).CombinedOutput()
	var s Signature
	if err != nil && !strings.Contains(string(out), "Identifier=") {
		return s
	}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "Identifier":
			s.Identifier, s.Signed = v, true
		case "TeamIdentifier":
			if v != "not set" {
				s.TeamID = v
			}
		case "Authority":
			if s.Authority == "" {
				s.Authority = v
			}
		}
	}
	s.Platform = s.Authority == "Software Signing" || strings.HasPrefix(path, "/usr/") || strings.HasPrefix(path, "/System/")
	return s
}

// OSVersion returns e.g. "15.7.2".
func OSVersion() string {
	out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// HardwarePorts maps device names (en0) to port names ("Wi-Fi", "Ethernet").
func HardwarePorts() map[string]string {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallhardwareports").Output()
	m := map[string]string{}
	if err != nil {
		return m
	}
	var port string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "Hardware Port: "); ok {
			port = v
		} else if v, ok := strings.CutPrefix(l, "Device: "); ok && port != "" {
			m[v] = port
		}
	}
	return m
}
