//go:build darwin

package platform

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

const securityBin = "/usr/bin/security"

// LoginKeychain returns the path of the current user's login keychain.
func LoginKeychain() string {
	home, _ := os.UserHomeDir()
	if u, err := user.Current(); err == nil && home == "" {
		home = u.HomeDir
	}
	return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
}

// Install adds the certificate as a trusted root for the current user.
func (t *Trust) Install(ctx context.Context, pemPath string) error {
	_, err := t.R.Run(ctx, securityBin, "add-trusted-cert", "-r", "trustRoot", "-k", LoginKeychain(), pemPath)
	return err
}

// Uninstall removes trust settings and the certificate.
func (t *Trust) Uninstall(ctx context.Context, pemPath string) error {
	sha, err := CertSHA1(pemPath)
	if err != nil {
		return err
	}
	_, _ = t.R.Run(ctx, securityBin, "remove-trusted-cert", pemPath) // may fail if not trusted
	_, err = t.R.Run(ctx, securityBin, "delete-certificate", "-Z", sha, LoginKeychain())
	return err
}

// IsTrusted reports whether the certificate chain validates for SSL using the
// user's trust settings.
func (t *Trust) IsTrusted(ctx context.Context, pemPath string) bool {
	_, err := t.R.Run(ctx, securityBin, "verify-cert", "-c", pemPath, "-p", "ssl", "-q")
	return err == nil
}

// InKeychain reports whether a certificate with the same SHA-1 is stored.
func (t *Trust) InKeychain(ctx context.Context, pemPath string) bool {
	sha, err := CertSHA1(pemPath)
	if err != nil {
		return false
	}
	out, err := t.R.Run(ctx, securityBin, "find-certificate", "-a", "-Z", LoginKeychain())
	return err == nil && strings.Contains(strings.ToUpper(out), sha)
}
