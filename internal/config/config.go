// Package config holds the persisted application configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type RawPacketConfig struct {
	Enabled   bool `json:"enabled"`
	MaxFileMB int  `json:"maxFileMB"`
	MaxFiles  int  `json:"maxFiles"`
}

type CaptureConfig struct {
	Enabled     bool            `json:"enabled"`
	Interfaces  []string        `json:"interfaces"` // ["auto"] or explicit names
	Snaplen     int             `json:"snaplen"`
	Promisc     bool            `json:"promiscuous"`
	BPFFilter   string          `json:"bpfFilter"`
	AgentSocket string          `json:"agentSocket"`
	RawPackets  RawPacketConfig `json:"rawPackets"`
}

type ProxyConfig struct {
	Enabled          bool     `json:"enabled"`
	Listen           string   `json:"listen"`
	InterceptHTTPS   bool     `json:"interceptHTTPS"`
	ExcludeDomains   []string `json:"excludeDomains"`
	ExcludeProcesses []string `json:"excludeProcesses"`
	UpstreamProxy    string   `json:"upstreamProxy"`
	MaxConnections   int      `json:"maxConcurrentConnections"`
	NetworkServices  []string `json:"networkServices"` // empty = all enabled services
}

type StorageConfig struct {
	MaxFileMB         int  `json:"maxFileMB"`
	MaxDiskMB         int  `json:"maxDiskMB"`
	RetentionDays     int  `json:"retentionDays"`
	CompressCompleted bool `json:"compressCompleted"`
	EventQueueSize    int  `json:"eventQueueSize"`
	MaxIndexEntries   int  `json:"maxIndexEntries"`
	InlineBodyMaxKB   int  `json:"inlineBodyMaxKB"`
}

type PayloadConfig struct {
	MaxRequestBodyKB  int `json:"maxRequestBodyKB"`
	MaxResponseBodyKB int `json:"maxResponseBodyKB"`
	MaxDecompressedKB int `json:"maxDecompressedKB"`
}

type PrivacyConfig struct {
	Redact                  bool     `json:"redact"`
	ExtraRedactKeys         []string `json:"extraRedactKeys"`
	UnsafeCaptureUnredacted bool     `json:"unsafeCaptureUnredacted"`
}

type Config struct {
	Listen  string        `json:"listen"`
	Capture CaptureConfig `json:"capture"`
	Proxy   ProxyConfig   `json:"proxy"`
	Storage StorageConfig `json:"storage"`
	Payload PayloadConfig `json:"payload"`
	Privacy PrivacyConfig `json:"privacy"`
}

func Default() Config {
	return Config{
		Listen: "127.0.0.1:8080",
		Capture: CaptureConfig{
			Enabled: true, Interfaces: []string{"auto"}, Snaplen: 2048,
			RawPackets: RawPacketConfig{Enabled: false, MaxFileMB: 100, MaxFiles: 10},
		},
		Proxy: ProxyConfig{
			Enabled: true, Listen: "127.0.0.1:8888", InterceptHTTPS: false,
			ExcludeDomains: []string{}, ExcludeProcesses: []string{}, MaxConnections: 512,
			NetworkServices: []string{},
		},
		Storage: StorageConfig{MaxFileMB: 64, MaxDiskMB: 4096, RetentionDays: 14, CompressCompleted: true,
			EventQueueSize: 20000, MaxIndexEntries: 100000, InlineBodyMaxKB: 32},
		Payload: PayloadConfig{MaxRequestBodyKB: 1024, MaxResponseBodyKB: 4096, MaxDecompressedKB: 16384},
		Privacy: PrivacyConfig{Redact: true, ExtraRedactKeys: []string{}},
	}
}

// Validate normalises and checks the configuration.
func (c *Config) Validate() error {
	if err := validLoopbackAddr("listen", c.Listen); err != nil {
		return err
	}
	if err := validLoopbackAddr("proxy.listen", c.Proxy.Listen); err != nil {
		return err
	}
	if len(c.Capture.Interfaces) == 0 {
		c.Capture.Interfaces = []string{"auto"}
	}
	if c.Capture.Snaplen < 128 || c.Capture.Snaplen > 65535 {
		return fmt.Errorf("capture.snaplen must be 128..65535")
	}
	if c.Capture.RawPackets.MaxFileMB < 1 || c.Capture.RawPackets.MaxFiles < 1 {
		return fmt.Errorf("capture.rawPackets limits must be >= 1")
	}
	if c.Proxy.MaxConnections < 1 || c.Proxy.MaxConnections > 100000 {
		return fmt.Errorf("proxy.maxConcurrentConnections must be 1..100000")
	}
	if c.Proxy.UpstreamProxy != "" && !strings.Contains(c.Proxy.UpstreamProxy, "://") {
		return fmt.Errorf("proxy.upstreamProxy must be a URL such as http://host:port")
	}
	s := c.Storage
	if s.MaxFileMB < 1 || s.MaxDiskMB < 16 || s.RetentionDays < 0 || s.EventQueueSize < 100 || s.MaxIndexEntries < 1000 || s.InlineBodyMaxKB < 0 {
		return fmt.Errorf("storage limits out of range")
	}
	p := c.Payload
	if p.MaxRequestBodyKB < 0 || p.MaxResponseBodyKB < 0 || p.MaxDecompressedKB < 1 {
		return fmt.Errorf("payload limits out of range")
	}
	if c.Proxy.ExcludeDomains == nil {
		c.Proxy.ExcludeDomains = []string{}
	}
	if c.Proxy.ExcludeProcesses == nil {
		c.Proxy.ExcludeProcesses = []string{}
	}
	if c.Proxy.NetworkServices == nil {
		c.Proxy.NetworkServices = []string{}
	}
	if c.Privacy.ExtraRedactKeys == nil {
		c.Privacy.ExtraRedactKeys = []string{}
	}
	return nil
}

// validLoopbackAddr insists on loopback binding: the dashboard and the proxy
// must never be exposed to the LAN.
func validLoopbackAddr(name, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	if port == "" {
		return fmt.Errorf("%s: missing port", name)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s: must bind to a loopback address (got %q); netmon never listens on the network", name, host)
	}
	return nil
}

// Store is a concurrency-safe holder for the live configuration.
type Store struct {
	mu   sync.RWMutex
	cfg  Config
	path string
}

func NewStore(path string, cfg Config) *Store { return &Store{cfg: cfg, path: path} }

func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return clone(s.cfg)
}

func (s *Store) Set(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	return s.Save()
}

// Update applies fn to a copy and stores the validated result.
func (s *Store) Update(fn func(*Config)) (Config, error) {
	c := s.Get()
	fn(&c)
	if err := s.Set(c); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (s *Store) Save() error {
	if s.path == "" {
		return nil
	}
	s.mu.RLock()
	b, err := json.MarshalIndent(s.cfg, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func clone(c Config) Config {
	b, _ := json.Marshal(c)
	var out Config
	_ = json.Unmarshal(b, &out)
	return out
}

// Load reads path (if present) on top of defaults.
func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}
