//go:build !cgo && !windows

package capture

import (
	"context"
	"errors"
)

const PermissionHint = "This build has no packet capture support (built without cgo). Rebuild with CGO_ENABLED=1."

func CaptureBackend() string   { return "none (built without cgo)" }
func CanCaptureDirectly() bool { return false }

// LocalSource is unavailable in builds without libpcap.
type LocalSource struct{ OnError func(iface string, err error) }

func NewLocalSource(SourceOptions) *LocalSource { return &LocalSource{} }
func (s *LocalSource) Mode() string             { return "none" }
func (s *LocalSource) Interfaces() []string     { return nil }
func (s *LocalSource) Stats() SourceStats       { return SourceStats{} }
func (s *LocalSource) Close()                   {}
func (s *LocalSource) Start(context.Context, chan<- *RawPacket) error {
	return errors.New(PermissionHint)
}
