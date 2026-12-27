//go:build !darwin && !windows

package platform

import (
	"context"
	"errors"
)

var errTrust = errors.New("trust store management is only supported on macOS and Windows")

func (t *Trust) Install(context.Context, string) error   { return errTrust }
func (t *Trust) Uninstall(context.Context, string) error { return errTrust }
func (t *Trust) IsTrusted(context.Context, string) bool  { return false }
func (t *Trust) InKeychain(context.Context, string) bool { return false }
