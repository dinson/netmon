package capture

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"runtime"
	"strings"

	"netmon/internal/platform"
)

// AgentElevationMessage is shown when the agent is started without privileges.
var AgentElevationMessage = func() string {
	if runtime.GOOS == "windows" {
		return "capture-agent must run elevated: open PowerShell with \"Run as administrator\" and run `netmon capture-agent`"
	}
	return "capture-agent must run as root (sudo netmon capture-agent)"
}()

func agentTokenPath(socket string) string { return socket + ".token" }

// prepareAgentAuth creates the shared secret on Windows, where unix sockets
// carry no peer credentials. On macOS the kernel's LOCAL_PEERCRED is used instead.
func prepareAgentAuth(socket string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	p := agentTokenPath(socket)
	if err := os.WriteFile(p, []byte(tok), 0o600); err != nil {
		return "", err
	}
	return tok, platform.RestrictToUser(p)
}

func readAgentToken(socket string) string {
	b, err := os.ReadFile(agentTokenPath(socket))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
