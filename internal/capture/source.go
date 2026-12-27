package capture

import (
	"context"
	"errors"
)

// SourceOptions configure a packet source.
type SourceOptions struct {
	Interfaces []string `json:"interfaces"`
	Snaplen    int      `json:"snaplen"`
	Promisc    bool     `json:"promisc"`
	BPF        string   `json:"bpf"`
	Token      string   `json:"token,omitempty"` // capture-agent authentication (Windows)
}

type SourceStats struct {
	Received      uint64 `json:"received"`
	KernelDropped uint64 `json:"kernelDropped"`
	QueueDropped  uint64 `json:"queueDropped"`
}

// PacketSource produces raw packets.
type PacketSource interface {
	// Start opens the interfaces and begins delivering packets to out. It
	// returns an error only if no interface could be opened.
	Start(ctx context.Context, out chan<- *RawPacket) error
	Stats() SourceStats
	Interfaces() []string
	Mode() string
	Close()
}

// ErrPermission is returned when the OS refuses packet capture (macOS: /dev/bpf*, Windows: not elevated).
var ErrPermission = errors.New("permission denied opening packet capture device")
