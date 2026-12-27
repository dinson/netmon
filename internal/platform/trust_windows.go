//go:build windows

package platform

import (
	"context"
	"strings"
)

// On Windows the CA goes into the *current user's* Trusted Root store
// (no Administrator rights). Windows shows its own "Security Warning" dialog
// asking you to confirm; nothing is trusted silently. Firefox keeps its own
// store and is not affected.

// Install adds the certificate as a trusted root for the current user.
func (t *Trust) Install(ctx context.Context, pemPath string) error {
	_, err := t.R.Run(ctx, "certutil", "-user", "-addstore", "-f", "Root", pemPath)
	return err
}

// Uninstall removes the certificate from the current user's Root store.
func (t *Trust) Uninstall(ctx context.Context, pemPath string) error {
	sha, err := CertSHA1(pemPath)
	if err != nil {
		return err
	}
	_, err = t.R.Run(ctx, "certutil", "-user", "-delstore", "Root", sha)
	return err
}

// IsTrusted reports whether the certificate is in the user's Trusted Root store
// (a certificate there is trusted for TLS by Schannel-based clients).
func (t *Trust) IsTrusted(ctx context.Context, pemPath string) bool {
	return t.InKeychain(ctx, pemPath)
}

// InKeychain reports whether the certificate is in the current user's Root store.
func (t *Trust) InKeychain(ctx context.Context, pemPath string) bool {
	sha, err := CertSHA1(pemPath)
	if err != nil {
		return false
	}
	out, err := t.R.Run(ctx, "certutil", "-user", "-store", "Root", sha)
	return err == nil && strings.Contains(strings.ToUpper(strings.ReplaceAll(out, " ", "")), sha)
}
