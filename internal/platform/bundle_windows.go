//go:build windows

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// BundleOf reads the version resource of the executable (ProductName /
// FileDescription) so that "chrome.exe" shows up as "Google Chrome".
func BundleOf(exe string) BundleInfo {
	bi := BundleInfo{AppPath: exe, AppName: strings.TrimSuffix(filepath.Base(exe), filepath.Ext(exe))}
	if name := versionString(exe, "ProductName"); name != "" {
		bi.AppName = name
	} else if d := versionString(exe, "FileDescription"); d != "" {
		bi.AppName = d
	}
	return bi
}

func versionString(path, key string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return ""
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return ""
	}
	var tr *[2]uint16
	var l uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &l) != nil || l < 4 {
		return ""
	}
	sub := fmt.Sprintf(`\StringFileInfo\%04x%04x\%s`, tr[0], tr[1], key)
	var v *uint16
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), sub, unsafe.Pointer(&v), &l) != nil || l == 0 || v == nil {
		return ""
	}
	return strings.TrimSpace(windows.UTF16PtrToString(v))
}

// CodeSign inspects the Authenticode signature with PowerShell. It is slow
// (hundreds of ms) and therefore only called asynchronously and cached.
func CodeSign(path string) Signature {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script := `$s=Get-AuthenticodeSignature -LiteralPath $args[0]; ` +
		`[pscustomobject]@{status=[string]$s.Status;subject=$(if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''});issuer=$(if($s.SignerCertificate){$s.SignerCertificate.Issuer}else{''})} | ConvertTo-Json -Compress`
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, path).Output()
	var sig Signature
	if err != nil {
		return sig
	}
	var r struct{ Status, Subject, Issuer string }
	if json.Unmarshal(out, &r) != nil || r.Subject == "" {
		return sig
	}
	sig.Signed = r.Status == "Valid"
	sig.Identifier = cn(r.Subject)
	sig.Authority = cn(r.Issuer)
	sysDir, _ := windows.GetSystemDirectory()
	sig.Platform = strings.Contains(r.Subject, "Microsoft Windows") || (sysDir != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(sysDir)+`\`))
	return sig
}

func cn(dn string) string {
	for _, part := range strings.Split(dn, ", ") {
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return dn
}

// OSVersion returns e.g. "10.0.22631".
func OSVersion() string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

// HardwarePorts: Windows interface names are already friendly ("Wi-Fi", "Ethernet").
func HardwarePorts() map[string]string { return map[string]string{} }
