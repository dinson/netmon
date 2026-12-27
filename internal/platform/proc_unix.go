//go:build !windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// ProcessAlive reports whether a process with this pid exists.
func ProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Detach makes cmd survive the death of this process (new session).
func Detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// IsElevated reports whether this process runs as root.
func IsElevated() bool { return os.Geteuid() == 0 }

// RestrictToUser makes a secret file readable by the current user only.
func RestrictToUser(path string) error { return os.Chmod(path, 0o600) }

// OpenURL opens a URL in the default browser.
func OpenURL(url string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", url).Start()
	}
	return exec.Command("xdg-open", url).Start()
}

// Umask sets the process umask and returns the previous one.
func Umask(m int) int { return syscall.Umask(m) }
