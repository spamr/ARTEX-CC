// Package audit writes the audit streams: one JSON lines file per stream,
// append-only, rotated by rename, and fanned out to optional sinks.
package audit

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/jsonl"
)

const (
	DefaultMaxSize   = 100 << 20
	DefaultMaxLine   = 16 << 10
	DefaultHeartbeat = 60 * time.Second

	dirMode  = 0o750
	fileMode = 0o640
)

var ErrClosed = errors.New("audit log closed")

// Sink receives every record after it is in the JSONL file, which stays the
// source of truth. Write is called from the producer's goroutine, so a sink
// that talks to the network must queue rather than block.
type Sink interface {
	Write(rec *Record) error
	Close() error
}

type Options struct {
	Dir      string
	Resource Resource
	// MaxSize rotates a stream's file before a write would take it past this
	// many bytes. Files also rotate on the first write of a new UTC day.
	MaxSize   int64
	MaxLine   int
	Heartbeat time.Duration
	Sinks     []Sink
	// Detectors run on every record but alerts and heartbeats; Correlations
	// apply to every alert, whether a detector or Log.Alert raised it.
	Detectors    []Detector
	Correlations []Correlation

	now func() time.Time
}

// Log is the set of audit streams. It is safe for concurrent use.
type Log struct {
	opts    Options
	files   map[Stream]*file
	detect  *detections
	started time.Time
	stop    chan struct{}
	stopped sync.Once
	beat    sync.WaitGroup
	gzips   sync.WaitGroup
}

type file struct {
	log    *Log
	stream Stream
	path   string

	mu          sync.Mutex
	f           *os.File
	size        int64
	day         string
	seq         uint64
	closed      bool
	compressing map[string]bool

	events, dropped, writeErrors uint64
}

// Open creates the audit directory and every stream's active file, even when
// empty, so tailers can attach before the first event, and starts the
// heartbeat.
func Open(opts Options) (*Log, error) {
	if opts.MaxSize <= 0 {
		opts.MaxSize = DefaultMaxSize
	}
	if opts.MaxLine <= 0 {
		opts.MaxLine = DefaultMaxLine
	}
	if opts.Heartbeat <= 0 {
		opts.Heartbeat = DefaultHeartbeat
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.Resource.InstanceID == "" {
		opts.Resource.InstanceID = NewULID(opts.now())
	}
	if err := os.MkdirAll(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	l := &Log{opts: opts, files: map[Stream]*file{}, detect: newDetections(opts), started: opts.now(), stop: make(chan struct{})}
	for _, s := range Streams {
		f := &file{log: l, stream: s, path: filepath.Join(opts.Dir, string(s)+".jsonl"), compressing: map[string]bool{}}
		if err := f.open(l.started); err != nil {
			_ = l.closeFiles()
			return nil, err
		}
		l.files[s] = f
	}
	l.beat.Add(1)
	go l.heartbeat()
	return l, nil
}

func (l *Log) Dir() string { return l.opts.Dir }

// InstanceID is the service.instance.id every record carries.
func (l *Log) InstanceID() string { return l.opts.Resource.InstanceID }

// Emit writes ev to stream's file as one line, then hands the record to the
// sinks and the detectors. A sink error is logged; only a failed file write
// is returned.
func (l *Log) Emit(stream Stream, ev Event) error {
	f, ok := l.files[stream]
	if !ok {
		return fmt.Errorf("unknown audit stream %q", stream)
	}
	rec, err := f.write(ev)
	if err != nil {
		return err
	}
	for _, s := range l.opts.Sinks {
		if err := s.Write(rec); err != nil {
			slog.Warn("audit sink write failed", "stream", stream, "err", err)
		}
	}
	if ev.Name != EventAlert && ev.Name != EventHeartbeat {
		l.runDetectors(rec)
	}
	return nil
}

// Close stops the heartbeat, writes the alert repeats not yet written, closes
// the files, waits for pending compression
// and closes the sinks. Calls after the first do nothing.
func (l *Log) Close() error {
	var err error
	l.stopped.Do(func() {
		close(l.stop)
		l.beat.Wait()
		l.flushAlerts(true)
		err = l.closeFiles()
		l.gzips.Wait()
		for _, s := range l.opts.Sinks {
			err = errors.Join(err, s.Close())
		}
	})
	return err
}

func (l *Log) closeFiles() error {
	var err error
	for _, f := range l.files {
		f.mu.Lock()
		f.closed = true
		if f.f != nil {
			err = errors.Join(err, f.f.Close())
			f.f = nil
		}
		f.mu.Unlock()
	}
	return err
}

func (l *Log) heartbeat() {
	defer l.beat.Done()
	t := time.NewTicker(l.opts.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
		}
		l.flushAlerts(false)
		now := l.opts.now()
		for _, s := range Streams {
			f := l.files[s]
			f.mu.Lock()
			attrs := map[string]any{
				"artex.heartbeat.interval_s":         int64(l.opts.Heartbeat / time.Second),
				"artex.heartbeat.uptime_s":           int64(now.Sub(l.started) / time.Second),
				"artex.heartbeat.events_total":       f.events,
				"artex.heartbeat.dropped_total":      f.dropped,
				"artex.heartbeat.write_errors_total": f.writeErrors,
			}
			f.mu.Unlock()
			_ = l.Emit(s, Event{Time: now, Name: EventHeartbeat, Body: "heartbeat", Attrs: attrs})
		}
	}
}

func (f *file) open(now time.Time) error {
	fd, err := os.OpenFile(f.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, fileMode)
	if err != nil {
		return fmt.Errorf("open audit file: %w", err)
	}
	st, err := fd.Stat()
	if err != nil {
		fd.Close()
		return fmt.Errorf("stat audit file: %w", err)
	}
	f.f = fd
	f.size = st.Size()
	f.day = dayOf(now)
	if f.size > 0 {
		f.day = dayOf(st.ModTime())
	}
	return nil
}

func (f *file) write(ev Event) (*Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		f.dropped++
		return nil, ErrClosed
	}
	now := f.log.opts.now()
	if ev.Time.IsZero() {
		ev.Time = now
	}
	f.seq++
	rec := &Record{Event: ev, Stream: f.stream, UID: NewULID(ev.Time), Seq: f.seq}
	rec.Line = encodeCapped(rec, &f.log.opts.Resource, f.log.opts.MaxLine)

	if f.f != nil && f.size > 0 && (f.size+int64(len(rec.Line)) > f.log.opts.MaxSize || dayOf(now) != f.day) {
		if err := f.rotate(now); err != nil {
			slog.Error("audit rotation failed", "stream", f.stream, "err", err)
		}
	}
	if f.f == nil {
		if err := f.open(now); err != nil {
			f.writeErrors++
			return nil, err
		}
	}
	if f.size == 0 {
		f.day = dayOf(now)
	}
	n, err := jsonl.Append(f.f, rec.Line)
	f.size += int64(n)
	if err != nil {
		f.writeErrors++
		return nil, fmt.Errorf("write audit %s: %w", f.stream, err)
	}
	if ev.Name != EventHeartbeat {
		f.events++
	}
	return rec, nil
}

// rotate renames the active file to a name outside the *.jsonl glob and opens
// a new one. The generation just rotated stays uncompressed, so a tailer still
// reading it can finish; older ones are gzipped.
func (f *file) rotate(now time.Time) error {
	// End a cut line, so that reading the files one after the other does not
	// join it with the first record of the next one.
	_, _ = jsonl.Append(f.f, nil)
	if err := f.f.Close(); err != nil {
		return err
	}
	f.f = nil
	name := rotatedName(f.path, now)
	if err := os.Rename(f.path, name); err != nil {
		return err
	}
	older, _ := filepath.Glob(f.path + ".*")
	for _, p := range older {
		if p == name || strings.HasSuffix(p, ".gz") || strings.HasSuffix(p, ".tmp") || f.compressing[p] {
			continue
		}
		f.compressing[p] = true
		f.log.gzips.Add(1)
		go f.compress(p)
	}
	return f.open(now)
}

func rotatedName(path string, now time.Time) string {
	base := path + "." + now.UTC().Format("20060102T150405Z")
	name := base
	for i := 1; exists(name) || exists(name+".gz"); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func (f *file) compress(p string) {
	defer f.log.gzips.Done()
	if err := gzipFile(p); err != nil {
		slog.Error("audit compression failed", "file", p, "err", err)
	}
	f.mu.Lock()
	delete(f.compressing, p)
	f.mu.Unlock()
}

func gzipFile(p string) error {
	src, err := os.Open(p)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := p + ".gz.tmp"
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fileMode)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(dst)
	_, err = io.Copy(zw, src)
	err = errors.Join(err, zw.Close(), dst.Sync(), dst.Close())
	if err == nil {
		err = os.Rename(tmp, p+".gz")
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Remove(p)
}

func dayOf(t time.Time) string {
	return t.UTC().Format("20060102")
}
