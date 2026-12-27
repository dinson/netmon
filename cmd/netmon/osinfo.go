package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Wording that differs between macOS and Windows.
var (
	osName      = map[string]string{"windows": "Windows", "darwin": "macOS"}[runtime.GOOS]
	trustStore  = map[string]string{"windows": "current user's Trusted Root Certification Authorities store", "darwin": "login keychain"}[runtime.GOOS]
	trustPrompt = map[string]string{"windows": "Windows will show its own security warning that you must confirm.", "darwin": "macOS will ask for your approval."}[runtime.GOOS]
)

func init() {
	if osName == "" {
		osName = runtime.GOOS
		trustStore = "system trust store"
		trustPrompt = ""
	}
}

func agentCmd(data string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`netmon capture-agent --data "%s"   (in PowerShell started with "Run as administrator")`, data)
	}
	return "sudo netmon capture-agent --data " + data
}

func attributionBackend() string {
	if runtime.GOOS == "windows" {
		return "iphlpapi"
	}
	return "libproc"
}

const toolsFixDarwin = "install Xcode command line tools / check macOS install"

func requiredTools() []string {
	if runtime.GOOS == "windows" {
		sys := os.Getenv("SystemRoot")
		return []string{filepath.Join(sys, "System32", "certutil.exe"), filepath.Join(sys, "System32", "icacls.exe"), filepath.Join(sys, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")}
	}
	return []string{"/usr/sbin/networksetup", "/usr/bin/security", "/usr/bin/codesign", "/usr/bin/plutil"}
}

var toolsFix = map[bool]string{true: "check your Windows installation (System32 tools missing)", false: toolsFixDarwin}[runtime.GOOS == "windows"]

// lsofOutput is a macOS-only diagnostic cross-check.
func lsofOutput() ([]byte, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.New("not available")
	}
	return exec.Command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "p").Output()
}
