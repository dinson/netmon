package capture

import (
	"net"
	"runtime"
	"sort"
	"strings"

	"netmon/internal/platform"
)

type InterfaceInfo struct {
	Name      string   `json:"name"`
	Flags     []string `json:"flags"`
	Addresses []string `json:"addresses"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	VPN       bool     `json:"vpn"`
	Selected  bool     `json:"selected"`
	Kind      string   `json:"kind"` // wifi|ethernet|loopback|vpn|other
	Port      string   `json:"port,omitempty"`
}

func hasAnyPrefix(n string, prefixes ...string) bool {
	l := strings.ToLower(n)
	for _, p := range prefixes {
		if strings.HasPrefix(l, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func hasAnyWord(n string, words ...string) bool {
	l := strings.ToLower(n)
	for _, w := range words {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// isVPNName recognises tunnel adapters by name (macOS utunN..., Windows adapter
// friendly names such as "WireGuard", "OpenVPN TAP", "Tailscale").
func isVPNName(n string) bool {
	if runtime.GOOS == "windows" {
		return hasAnyWord(n, "vpn", "wireguard", "tailscale", "tap-windows", "tap0", "openvpn", "wintun", "zerotier", "nordlynx", "proton", "ppp", "ras ")
	}
	return hasAnyPrefix(n, "utun", "ipsec", "ppp", "tun", "tap", "wg")
}

// isIgnoredAuto lists virtual/system adapters that "auto" does not capture on.
func isIgnoredAuto(n string) bool {
	if runtime.GOOS == "windows" {
		return hasAnyWord(n, "vethernet", "hyper-v", "vmware", "virtualbox", "bluetooth", "wi-fi direct", "teredo", "isatap", "6to4", "wan miniport", "loopback pseudo")
	}
	return hasAnyPrefix(n, "awdl", "llw", "ap", "anpi", "gif", "stf", "bridge", "p2p", "XHC", "vmenet", "vlan")
}

func isWiFiName(n, port string) bool {
	return strings.Contains(strings.ToLower(port), "wi-fi") || (runtime.GOOS == "windows" && hasAnyWord(n, "wi-fi", "wifi", "wireless", "wlan"))
}

func isEthernetName(n string) bool {
	if runtime.GOOS == "windows" {
		return hasAnyWord(n, "ethernet", "local area connection")
	}
	return strings.HasPrefix(n, "en")
}

func globalAddr(a net.Addr) (string, bool) {
	ipn, ok := a.(*net.IPNet)
	if !ok {
		return "", false
	}
	return ipn.IP.String(), !ipn.IP.IsLinkLocalUnicast() && !ipn.IP.IsLoopback() && !ipn.IP.IsMulticast()
}

// ListInterfaces describes system interfaces and marks which `selected`
// (or "auto") would capture.
func ListInterfaces(selected []string) []InterfaceInfo {
	ifs, _ := net.Interfaces()
	ports := platform.HardwarePorts()
	auto := len(selected) == 0 || (len(selected) == 1 && selected[0] == "auto")
	want := map[string]bool{}
	for _, s := range selected {
		want[s] = true
	}
	var out []InterfaceInfo
	for _, i := range ifs {
		info := InterfaceInfo{Name: i.Name, Up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0,
			Loopback: i.Flags&net.FlagLoopback != 0, VPN: isVPNName(i.Name), Port: ports[i.Name]}
		for _, f := range []struct {
			f net.Flags
			n string
		}{{net.FlagUp, "up"}, {net.FlagBroadcast, "broadcast"}, {net.FlagLoopback, "loopback"}, {net.FlagPointToPoint, "pointtopoint"}, {net.FlagMulticast, "multicast"}, {net.FlagRunning, "running"}} {
			if i.Flags&f.f != 0 {
				info.Flags = append(info.Flags, f.n)
			}
		}
		hasGlobal := false
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if s, g := globalAddr(a); s != "" {
				info.Addresses = append(info.Addresses, s)
				hasGlobal = hasGlobal || g
			}
		}
		switch {
		case info.Loopback:
			info.Kind = "loopback"
		case info.VPN:
			info.Kind = "vpn"
		case isWiFiName(i.Name, info.Port):
			info.Kind = "wifi"
		case isEthernetName(i.Name):
			info.Kind = "ethernet"
		default:
			info.Kind = "other"
		}
		if auto {
			info.Selected = info.Up && !isIgnoredAuto(i.Name) && (info.Loopback || hasGlobal)
		} else {
			info.Selected = want[i.Name]
		}
		out = append(out, info)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// ResolveInterfaces returns the names to capture on.
func ResolveInterfaces(selected []string) []string {
	var names []string
	for _, i := range ListInterfaces(selected) {
		if i.Selected {
			names = append(names, i.Name)
		}
	}
	return names
}

// LocalAddrs returns every address configured on this machine.
func LocalAddrs() map[string]bool {
	m := map[string]bool{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				m[ipn.IP.String()] = true
			}
		}
	}
	return m
}
