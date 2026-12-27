//go:build windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"syscall"

	"golang.org/x/sys/windows"
)

// ProcessAlive reports whether a process with this pid exists and has not exited.
func ProcessAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED) // exists but belongs to someone else
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// Detach makes cmd survive the death of this process and hides its console window.
func Detach(cmd *exec.Cmd) {
	const detachedProcess = 0x00000008
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | detachedProcess, HideWindow: true}
}

// IsElevated reports whether this process runs with an elevated (Administrator) token.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// RestrictToUser removes inherited permissions from path and grants full
// control to the current user only (chmod 0600 is meaningless on NTFS).
func RestrictToUser(path string) error {
	u, err := user.Current()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	out, err := exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*"+u.Uid+":(F)").CombinedOutput()
	if err != nil {
		return errors.New("icacls: " + err.Error() + ": " + string(out))
	}
	return nil
}

// OpenURL opens a URL in the default browser.
func OpenURL(url string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

// Umask is a no-op on Windows.
func Umask(int) int { return 0 }
