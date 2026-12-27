// Package storage implements the file based event store: one directory per
// capture session holding append-only JSONL files, payload side files and raw
// packet captures, plus a bounded in-memory index.
package storage

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netmon/internal/events"
	"netmon/internal/security"
)

const (
	StatusRunning     = "running"
	StatusCompleted   = "completed"
	StatusInterrupted = "interrupted"
)

type Meta struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Status        string          `json:"status"`
	StartedAt     time.Time       `json:"startedAt"`
	EndedAt       time.Time       `json:"endedAt,omitzero"`
	EventCount    int64           `json:"eventCount"`
	LastSeq       uint64          `json:"lastSeq"`
	OwnerPID      int             `json:"ownerPid,omitempty"`
	SchemaVersion int             `json:"schemaVersion"`
	Config        json.RawMessage `json:"config,omitempty"`
}

type Options struct {
	MaxFileBytes int64
	Compress     bool
	IndexCap     int
	QueueSize    int
	Logger       *slog.Logger
}

type wItem struct {
	file  int
	data  []byte
	flush chan struct{}
}

type Session struct {
	dir      string
	opts     Options
	log      *slog.Logger
	readOnly bool

	mu   sync.Mutex // meta
	meta Meta

	appendMu sync.Mutex
	fileNo   int
	curSize  int64
	closed   bool

	idx *Index
	ch  chan wItem
	wg  sync.WaitGroup // writer + compressors

	storageErrors atomic.Int64
	indexReady    chan struct{} // closed when a read-only index is built
	indexErr      error
}

var eventFileRe = regexp.MustCompile(`^events-(\d{4,})\.jsonl(\.gz)?$`)

func eventFileName(n int) string { return fmt.Sprintf("events-%04d.jsonl", n) }

func (s *Session) ID() string           { return s.meta.ID }
func (s *Session) Dir() string          { return s.dir }
func (s *Session) PacketsDir() string   { return filepath.Join(s.dir, "packets") }
func (s *Session) PayloadsDir() string  { return filepath.Join(s.dir, "payloads") }
func (s *Session) Index() *Index        { return s.idx }
func (s *Session) StorageErrors() int64 { return s.storageErrors.Load() }
func (s *Session) QueueLen() int        { return len(s.ch) }
func (s *Session) Meta() Meta {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.meta
}

func newSession(dir string, meta Meta, o Options) *Session {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 4096
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 64 << 20
	}
	return &Session{dir: dir, opts: o, log: o.Logger, meta: meta, idx: NewIndex(o.IndexCap), fileNo: 1}
}

// createSession makes a new writable session directory.
func createSession(root string, meta Meta, o Options) (*Session, error) {
	dir := filepath.Join(root, meta.ID)
	for _, d := range []string{dir, filepath.Join(dir, "payloads"), filepath.Join(dir, "packets")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	s := newSession(dir, meta, o)
	s.ch = make(chan wItem, s.opts.QueueSize)
	if err := s.saveMeta(); err != nil {
		return nil, err
	}
	s.wg.Add(1)
	go s.writer()
	return s, nil
}

func (s *Session) saveMeta() error {
	s.mu.Lock()
	b, err := json.MarshalIndent(s.meta, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.dir, "metadata.json"), b)
}

func atomicWrite(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Append serialises e, assigns its file offset, indexes it and queues the
// bytes for the writer goroutine. It blocks only when the writer queue is full
// (back-pressure towards the pipeline, which drops at ingress).
func (s *Session) Append(e *events.Event) error {
	if s.readOnly {
		return errors.New("session is read-only")
	}
	line, err := json.Marshal(e)
	if err != nil {
		s.storageErrors.Add(1)
		return err
	}
	line = append(line, '\n')
	sum := events.Summarize(e)

	s.appendMu.Lock()
	if s.closed {
		s.appendMu.Unlock()
		return errors.New("session closed")
	}
	if s.curSize > 0 && s.curSize+int64(len(line)) > s.opts.MaxFileBytes {
		s.fileNo++
		s.curSize = 0
	}
	sum.File, sum.Off, sum.Len = s.fileNo, s.curSize, len(line)
	s.curSize += int64(len(line))
	s.idx.Add(sum)
	file := s.fileNo
	s.ch <- wItem{file: file, data: line}
	s.appendMu.Unlock()

	s.mu.Lock()
	s.meta.EventCount++
	s.meta.LastSeq = e.Seq
	s.mu.Unlock()
	return nil
}

// Flush forces buffered bytes to disk and waits for completion.
func (s *Session) Flush() {
	if s.readOnly {
		return
	}
	s.appendMu.Lock()
	if s.closed {
		s.appendMu.Unlock()
		return
	}
	done := make(chan struct{})
	s.ch <- wItem{flush: done}
	s.appendMu.Unlock()
	<-done
}

func (s *Session) writer() {
	defer s.wg.Done()
	var (
		f   *os.File
		bw  *bufio.Writer
		cur int
	)
	closeCur := func() {
		if f == nil {
			return
		}
		if err := bw.Flush(); err != nil {
			s.storageErrors.Add(1)
		}
		_ = f.Close()
		path := f.Name()
		f, bw = nil, nil
		if s.opts.Compress {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				if err := gzipFile(path); err != nil {
					s.storageErrors.Add(1)
					s.log.Error("compress failed", "file", path, "err", err)
				}
			}()
		}
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case it, ok := <-s.ch:
			if !ok {
				closeCur()
				return
			}
			if it.flush != nil {
				if bw != nil {
					if err := bw.Flush(); err != nil {
						s.storageErrors.Add(1)
					}
				}
				close(it.flush)
				continue
			}
			if it.file != cur || f == nil {
				closeCur()
				var err error
				f, err = os.OpenFile(filepath.Join(s.dir, eventFileName(it.file)), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					s.storageErrors.Add(1)
					s.log.Error("open events file", "err", err)
					f = nil
					continue
				}
				bw = bufio.NewWriterSize(f, 64<<10)
				cur = it.file
			}
			if _, err := bw.Write(it.data); err != nil {
				s.storageErrors.Add(1)
			}
		case <-tick.C:
			if bw != nil {
				if err := bw.Flush(); err != nil {
					s.storageErrors.Add(1)
				}
			}
		}
	}
}

func gzipFile(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := path + ".gz.tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err = io.Copy(zw, in); err == nil {
		err = zw.Close()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path+".gz"); err != nil {
		return err
	}
	return removeRetry(path)
}

// Close flushes, finalises metadata and releases the writer.
func (s *Session) Close(status string) error {
	if s.readOnly {
		return nil
	}
	s.appendMu.Lock()
	if s.closed {
		s.appendMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.ch)
	s.appendMu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	s.meta.Status = status
	s.meta.EndedAt = time.Now().UTC()
	s.mu.Unlock()
	return s.saveMeta()
}

func (s *Session) Rename(name string) error {
	s.mu.Lock()
	s.meta.Name = name
	s.mu.Unlock()
	return s.saveMeta()
}

// ---------- reading ----------

func (s *Session) filePaths() (map[int]string, []int) {
	ents, _ := os.ReadDir(s.dir)
	m := map[int]string{}
	var nums []int
	for _, e := range ents {
		if mm := eventFileRe.FindStringSubmatch(e.Name()); mm != nil {
			n, _ := strconv.Atoi(mm[1])
			if _, dup := m[n]; !dup || mm[2] == "" { // prefer plain if both exist
				if !dup {
					nums = append(nums, n)
				}
				m[n] = filepath.Join(s.dir, e.Name())
			}
		}
	}
	sort.Ints(nums)
	return m, nums
}

func openEventFile(dir string, n int) (io.ReadCloser, error) {
	plain := filepath.Join(dir, eventFileName(n))
	f, err := os.Open(plain)
	if err == nil {
		return f, nil
	}
	g, gerr := os.Open(plain + ".gz")
	if gerr != nil {
		// compression may have just replaced the plain file
		if f2, err2 := os.Open(plain); err2 == nil {
			return f2, nil
		}
		return nil, err
	}
	zr, err := gzip.NewReader(g)
	if err != nil {
		g.Close()
		return nil, err
	}
	return &gzReadCloser{zr, g}, nil
}

type gzReadCloser struct {
	*gzip.Reader
	f *os.File
}

func (g *gzReadCloser) Close() error { g.Reader.Close(); return g.f.Close() }

func (s *Session) readAt(file int, off int64, n int) ([]byte, error) {
	if !s.readOnly {
		s.Flush()
	}
	plain := filepath.Join(s.dir, eventFileName(file))
	if f, err := os.Open(plain); err == nil {
		defer f.Close()
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, off); err != nil {
			return nil, err
		}
		return buf, nil
	}
	r, err := openEventFile(s.dir, file)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	defer r.Close()
	if _, err := io.CopyN(io.Discard, r, off); err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

var ErrNotFound = errors.New("event not found")

// Get loads the full event by ID.
func (s *Session) Get(id string) (*events.Event, error) {
	if err := s.waitIndex(); err != nil {
		return nil, err
	}
	sum, ok := s.idx.Lookup(id)
	if !ok {
		return nil, ErrNotFound
	}
	b, err := s.readAt(sum.File, sum.Off, sum.Len)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	var e events.Event
	if err := json.Unmarshal(bytes.TrimSpace(b), &e); err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Session) waitIndex() error {
	if s.indexReady == nil {
		return nil
	}
	<-s.indexReady
	return s.indexErr
}

// WaitIndex blocks until a read-only session's index is built.
func (s *Session) WaitIndex() error { return s.waitIndex() }

// scanLines streams every line of every events file with its offset.
func scanLines(ctx context.Context, dir string, nums []int, fn func(file int, off int64, line []byte) bool) error {
	for _, n := range nums {
		r, err := openEventFile(dir, n)
		if err != nil {
			continue
		}
		br := bufio.NewReaderSize(r, 256<<10)
		var off int64
		for {
			if ctx.Err() != nil {
				r.Close()
				return ctx.Err()
			}
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				complete := line[len(line)-1] == '\n'
				if complete && len(bytes.TrimSpace(line)) > 0 {
					if !fn(n, off, line) {
						r.Close()
						return nil
					}
				}
				off += int64(len(line))
			}
			if err != nil {
				break
			}
		}
		r.Close()
	}
	return nil
}

// Scan streams every stored event in order (used by export and statistics
// rebuilds). Corrupt lines are skipped. It never loads the whole history.
func (s *Session) Scan(ctx context.Context, fn func(*events.Event) bool) error {
	s.Flush()
	_, nums := s.filePaths()
	return scanLines(ctx, s.dir, nums, func(file int, off int64, line []byte) bool {
		var e events.Event
		if json.Unmarshal(line, &e) != nil {
			return true
		}
		return fn(&e)
	})
}

// buildIndex scans the session files to populate the bounded index.
func (s *Session) buildIndex() error {
	_, nums := s.filePaths()
	var seq uint64
	err := scanLines(context.Background(), s.dir, nums, func(file int, off int64, line []byte) bool {
		var e events.Event
		if json.Unmarshal(line, &e) != nil {
			return true
		}
		if e.Seq == 0 {
			seq++
			e.Seq = seq
		} else if e.Seq > seq {
			seq = e.Seq
		} else {
			seq++
			e.Seq = seq
		}
		sum := events.Summarize(&e)
		sum.File, sum.Off, sum.Len = file, off, len(line)
		s.idx.Add(sum)
		return true
	})
	s.mu.Lock()
	s.meta.EventCount = s.idx.Total()
	s.mu.Unlock()
	return err
}

// ---------- payloads and aux files ----------

var payloadNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var payloadRefRe = regexp.MustCompile(`^payloads/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// WritePayload stores data under payloads/ and returns the reference to put in
// the event.
func (s *Session) WritePayload(name string, data []byte) (string, error) {
	if !payloadNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid payload name %q", name)
	}
	path := filepath.Join(s.PayloadsDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		s.storageErrors.Add(1)
		return "", err
	}
	return "payloads/" + name, nil
}

// OpenPayload opens a payload by reference, rejecting path traversal.
func (s *Session) OpenPayload(ref string) (*os.File, error) {
	if !payloadRefRe.MatchString(ref) {
		return nil, security.ErrUnsafePath
	}
	p, err := security.SafeJoin(s.dir, ref)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, security.ErrUnsafePath
	}
	return os.Open(p)
}

func (s *Session) SaveJSON(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.dir, name), b)
}

func (s *Session) LoadJSON(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// SizeBytes is the total on-disk size of the session directory.
func (s *Session) SizeBytes() int64 { return dirSize(s.dir) }

func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, e := d.Info(); e == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// trimOldest deletes the oldest closed events file (and payloads that belong to
// it). Returns false when nothing can be removed.
func (s *Session) trimOldest() bool {
	s.appendMu.Lock()
	cur := s.fileNo
	s.appendMu.Unlock()
	paths, nums := s.filePaths()
	if len(nums) == 0 || nums[0] >= cur {
		return false
	}
	n := nums[0]
	lastID := s.idx.DropFilesUpTo(n)
	_ = removeRetry(paths[n])
	if lastID != "" {
		ents, _ := os.ReadDir(s.PayloadsDir())
		for _, e := range ents {
			name := e.Name()
			if len(name) >= 26 && name[:26] <= lastID {
				_ = removeRetry(filepath.Join(s.PayloadsDir(), name))
			}
		}
	}
	return true
}

// recoverTail truncates a trailing partial JSON line (crash during write).
func recoverTail(path string) (truncated int64, err error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return 0, err
	}
	size := fi.Size()
	buf := make([]byte, 1)
	if _, err := f.ReadAt(buf, size-1); err != nil {
		return 0, err
	}
	if buf[0] == '\n' {
		return 0, nil
	}
	// scan backwards for the last newline
	const chunk = 64 << 10
	pos := size
	for pos > 0 {
		start := pos - chunk
		if start < 0 {
			start = 0
		}
		b := make([]byte, pos-start)
		if _, err := f.ReadAt(b, start); err != nil && err != io.EOF {
			return 0, err
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			keep := start + int64(i) + 1
			return size - keep, f.Truncate(keep)
		}
		pos = start
	}
	return size, f.Truncate(0)
}

var _ = strings.TrimSpace

func jsonIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// removeRetry deletes a file, retrying briefly. On Windows a file that a reader
// (an API query, an export) has open cannot be deleted until it is closed.
func removeRetry(path string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.Remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}
