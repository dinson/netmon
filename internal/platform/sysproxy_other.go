//go:build !darwin && !windows

package platform

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("system proxy configuration is only supported on macOS and Windows")

type unsupportedBackend struct{}

func defaultBackend(Runner) proxyBackend { return unsupportedBackend{} }

func (unsupportedBackend) Services(context.Context) ([]string, error) { return nil, errUnsupported }
func (unsupportedBackend) Read(context.Context, string) (ServiceProxy, error) {
	return ServiceProxy{}, errUnsupported
}
func (unsupportedBackend) Apply(context.Context, string, string, int) error { return errUnsupported }
func (unsupportedBackend) Put(context.Context, ServiceProxy) error          { return errUnsupported }
