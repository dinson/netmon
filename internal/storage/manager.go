package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"netmon/internal/platform"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"netmon/internal/security"
)

type Limits struct {
	RetentionDays int
	MaxDiskBytes  int64
}

// Manager owns the data directory and the sessions inside it.
type Manager struct {
	root string // data dir
	sess string // data/sessions
	log  *slog.Logger
	opts func() Options

	mu      sync.Mutex
	active  *Session
	readers map[string]*Session
	order   []string // LRU of reader ids
}

func NewManager(dataDir string, opts func() Options, log *slog.Logger) (*Manager, error) {
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{root: dataDir, sess: filepath.Join(dataDir, "sessions"), log: log, opts: opts, readers: map[string]*Session{}}
	for _, d := range []string{dataDir, m.sess, filepath.Join(dataDir, "certificates")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		_ = os.Chmod(d, 0o700)
	}
	m.recoverInterrupted()
	return m, nil
}

func (m *Manager) DataDir() string { return m.root }

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return platform.ProcessAlive(pid)
}

// recoverInterrupted marks sessions left "running" by a dead process as
// interrupted and trims a partially written last record.
func (m *Manager) recoverInterrupted() {
	ents, _ := os.ReadDir(m.sess)
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		meta, err := readMeta(filepath.Join(m.sess, e.Name()))
		if err != nil || meta.Status != StatusRunning || pidAlive(meta.OwnerPID) {
			continue
		}
		dir := filepath.Join(m.sess, e.Name())
		s := newSession(dir, meta, Options{IndexCap: 1000})
		paths, nums := s.filePaths()
		if len(nums) > 0 {
			last := paths[nums[len(nums)-1]]
			if filepath.Ext(last) == ".jsonl" {
				if n, err := recoverTail(last); err != nil {
					m.log.Warn("recover tail failed", "session", meta.ID, "err", err)
				} else if n > 0 {
					m.log.Warn("truncated partial record", "session", meta.ID, "bytes", n)
				}
			}
		}
		meta.Status = StatusInterrupted
		if fi, err := os.Stat(dir); err == nil && meta.EndedAt.IsZero() {
			meta.EndedAt = fi.ModTime().UTC()
		}
		b, _ := json.MarshalIndent(meta, "", "  ")
		_ = atomicWrite(filepath.Join(dir, "metadata.json"), b)
	}
}

func readMeta(dir string) (Meta, error) {
	var meta Meta
	b, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return meta, err
	}
	return meta, json.Unmarshal(b, &meta)
}

func newSessionID() string {
	var r [3]byte
	_, _ = rand.Read(r[:])
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(r[:])
}

// Start ends any active session and begins a new one.
func (m *Manager) Start(name string, cfgSnapshot any) (*Session, error) {
	m.mu.Lock()
	prev := m.active
	m.active = nil
	m.mu.Unlock()
	if prev != nil {
		_ = prev.Close(StatusCompleted)
	}
	id := newSessionID()
	if name == "" {
		name = "Session " + time.Now().Format("2006-01-02 15:04")
	}
	raw, _ := json.Marshal(cfgSnapshot)
	meta := Meta{ID: id, Name: name, Status: StatusRunning, StartedAt: time.Now().UTC(), OwnerPID: os.Getpid(), SchemaVersion: 1, Config: raw}
	s, err := createSession(m.sess, meta, m.opts())
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.active = s
	m.mu.Unlock()
	return s, nil
}

func (m *Manager) Active() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// StopActive completes the active session.
func (m *Manager) StopActive() error {
	m.mu.Lock()
	s := m.active
	m.active = nil
	m.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.Close(StatusCompleted)
}

// Open returns a session for reading: the active one or a historical one.
func (m *Manager) Open(id string) (*Session, error) {
	if !security.ValidID(id) {
		return nil, fmt.Errorf("invalid session id")
	}
	m.mu.Lock()
	if m.active != nil && m.active.meta.ID == id {
		s := m.active
		m.mu.Unlock()
		return s, nil
	}
	if s, ok := m.readers[id]; ok {
		m.touch(id)
		m.mu.Unlock()
		return s, nil
	}
	m.mu.Unlock()
	dir := filepath.Join(m.sess, id)
	meta, err := readMeta(dir)
	if err != nil {
		return nil, ErrNotFound
	}
	o := m.opts()
	s := newSession(dir, meta, o)
	s.readOnly = true
	s.indexReady = make(chan struct{})
	go func() {
		s.indexErr = s.buildIndex()
		close(s.indexReady)
	}()
	m.mu.Lock()
	m.readers[id] = s
	m.order = append(m.order, id)
	for len(m.order) > 3 {
		delete(m.readers, m.order[0])
		m.order = m.order[1:]
	}
	m.mu.Unlock()
	return s, nil
}

func (m *Manager) touch(id string) {
	for i, x := range m.order {
		if x == id {
			m.order = append(append(m.order[:i:i], m.order[i+1:]...), id)
			return
		}
	}
}

type Info struct {
	Meta
	DurationSec float64 `json:"durationSec"`
	SizeBytes   int64   `json:"sizeBytes"`
	Active      bool    `json:"active"`
}

func (m *Manager) info(meta Meta, dir string, active bool) Info {
	end := meta.EndedAt
	if end.IsZero() {
		end = time.Now()
	}
	return Info{Meta: meta, DurationSec: end.Sub(meta.StartedAt).Seconds(), SizeBytes: dirSize(dir), Active: active}
}

func (m *Manager) List() []Info {
	ents, _ := os.ReadDir(m.sess)
	m.mu.Lock()
	act := m.active
	m.mu.Unlock()
	var out []Info
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(m.sess, e.Name())
		meta, err := readMeta(dir)
		if err != nil {
			continue
		}
		isActive := act != nil && act.meta.ID == meta.ID
		if isActive {
			meta = act.Meta()
		}
		out = append(out, m.info(meta, dir, isActive))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

func (m *Manager) Get(id string) (Info, error) {
	if !security.ValidID(id) {
		return Info{}, fmt.Errorf("invalid session id")
	}
	dir := filepath.Join(m.sess, id)
	m.mu.Lock()
	act := m.active
	m.mu.Unlock()
	if act != nil && act.meta.ID == id {
		return m.info(act.Meta(), dir, true), nil
	}
	meta, err := readMeta(dir)
	if err != nil {
		return Info{}, ErrNotFound
	}
	return m.info(meta, dir, false), nil
}

func (m *Manager) Rename(id, name string) error {
	s, err := m.Open(id)
	if err != nil {
		return err
	}
	if s.readOnly {
		s.mu.Lock()
		s.meta.Name = name
		s.mu.Unlock()
	}
	return s.Rename(name)
}

var ErrActive = errors.New("session is active")

func (m *Manager) Delete(id string) error {
	if !security.ValidID(id) {
		return fmt.Errorf("invalid session id")
	}
	m.mu.Lock()
	if m.active != nil && m.active.meta.ID == id {
		m.mu.Unlock()
		return ErrActive
	}
	delete(m.readers, id)
	for i, x := range m.order {
		if x == id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	dir := filepath.Join(m.sess, id)
	if _, err := os.Stat(dir); err != nil {
		return ErrNotFound
	}
	var err error
	for i := 0; i < 20; i++ { // Windows: files held open by a reader cannot be deleted yet
		if err = os.RemoveAll(dir); err == nil || runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// SaveActiveMeta persists counters of the active session (periodic).
func (m *Manager) SaveActiveMeta() {
	if s := m.Active(); s != nil {
		_ = s.saveMeta()
	}
}

// Close completes the active session.
func (m *Manager) Close() error { return m.StopActive() }

// TotalSize returns bytes used under the sessions directory.
func (m *Manager) TotalSize() int64 { return dirSize(m.sess) }

// Enforce applies retention and the disk budget. It returns the number of
// sessions removed and files trimmed.
func (m *Manager) Enforce(l Limits) (removedSessions, trimmedFiles int) {
	list := m.List() // newest first
	if l.RetentionDays > 0 {
		cutoff := time.Now().Add(-time.Duration(l.RetentionDays) * 24 * time.Hour)
		for _, in := range list {
			if in.Active || in.EndedAt.IsZero() || !in.EndedAt.Before(cutoff) {
				continue
			}
			if m.Delete(in.ID) == nil {
				removedSessions++
			}
		}
	}
	if l.MaxDiskBytes <= 0 {
		return
	}
	for m.TotalSize() > l.MaxDiskBytes {
		list = m.List()
		deleted := false
		for i := len(list) - 1; i >= 0; i-- { // oldest completed first
			if !list[i].Active {
				if m.Delete(list[i].ID) == nil {
					removedSessions++
					deleted = true
					break
				}
			}
		}
		if deleted {
			continue
		}
		if a := m.Active(); a != nil && a.trimOldest() {
			trimmedFiles++
			continue
		}
		m.log.Warn("disk budget exceeded and nothing left to trim", "limit", l.MaxDiskBytes)
		return
	}
	return
}

// Janitor periodically saves metadata and enforces limits until ctx ends.
func (m *Manager) Janitor(ctx context.Context, limits func() Limits) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.SaveActiveMeta()
			n++
			if n%4 == 1 {
				if rs, tf := m.Enforce(limits()); rs+tf > 0 {
					m.log.Info("storage janitor", "sessionsRemoved", rs, "filesTrimmed", tf)
				}
			}
		}
	}
}
