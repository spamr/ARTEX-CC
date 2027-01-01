package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTest(t *testing.T, opts Options) *Log {
	t.Helper()
	if opts.Dir == "" {
		opts.Dir = filepath.Join(t.TempDir(), "audit")
	}
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	var r io.Reader
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	r = fh
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(fh)
		if err != nil {
			t.Fatal(err)
		}
		r = zr
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		t.Fatalf("%s does not end with a newline", path)
	}
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatalf("line is not one JSON object: %v: %.200q", err, line)
	}
	return m
}

func TestOpenCreatesActiveFiles(t *testing.T) {
	l := openTest(t, Options{})
	for _, s := range Streams {
		p := filepath.Join(l.Dir(), string(s)+".jsonl")
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if st.Size() != 0 {
			t.Errorf("%s: size %d, want empty", s, st.Size())
		}
		if mode := st.Mode().Perm(); mode&^fileMode != 0 {
			t.Errorf("%s: mode %v, want at most %v", s, mode, os.FileMode(fileMode))
		}
	}
	matches, _ := filepath.Glob(filepath.Join(l.Dir(), "*.jsonl"))
	if len(matches) != len(Streams) {
		t.Errorf("*.jsonl matched %v", matches)
	}
}

func TestRecordFields(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 123, time.UTC)
	l := openTest(t, Options{Resource: Resource{ServiceVersion: "1.2.3", InstanceID: "inst", EngagementID: 7}, now: func() time.Time { return now }})
	err := l.Emit(StreamAgent, Event{Severity: SeverityWarn, Name: "artex.tool_call", Body: "<x> & y", Attrs: map[string]any{
		"gen_ai.tool.name": "insert_asset",
		"artex.seq":        999,
		"artex.in_scope":   true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	l.Emit(StreamAgent, Event{Name: "artex.tool_call"})
	lines := readLines(t, filepath.Join(l.Dir(), "agent.jsonl"))
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	if !bytes.HasPrefix(lines[0], []byte(`{"time":"2026-11-28T10:00:00.000000123Z",`)) {
		t.Errorf("line does not start with the timestamp: %s", lines[0])
	}
	m := decode(t, lines[0])
	want := map[string]any{
		"severity_number":      float64(13),
		"severity_text":        "WARN",
		"event_name":           "artex.tool_call",
		"body":                 "<x> & y",
		"artex.seq":            float64(1),
		"artex.schema_version": SchemaVersion,
		"artex.stream":         "agent",
		"service.name":         "artex-cc",
		"service.version":      "1.2.3",
		"service.instance.id":  "inst",
		"artex.engagement_id":  float64(7),
		"gen_ai.tool.name":     "insert_asset",
		"artex.in_scope":       true,
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	if _, ok := m["artex.truncated"]; ok {
		t.Error("artex.truncated set on a short event")
	}
	uid, _ := m["log.record.uid"].(string)
	if len(uid) != 26 || strings.Trim(uid, crockford) != "" {
		t.Errorf("log.record.uid %q is not a ULID", uid)
	}
	if got := decode(t, lines[1]); got["artex.seq"] != float64(2) || got["severity_text"] != "INFO" || got["log.record.uid"] == uid {
		t.Errorf("second record: %v", got)
	}
}

func TestULID(t *testing.T) {
	ts := time.UnixMilli(1469918176385)
	id := NewULID(ts)
	if !strings.HasPrefix(id, "01ARYZ6S41") {
		t.Errorf("timestamp part of %s, want 01ARYZ6S41", id)
	}
	if NewULID(ts) == id {
		t.Error("two ULIDs in the same millisecond are equal")
	}
}

func TestLineCapTruncates(t *testing.T) {
	l := openTest(t, Options{MaxLine: 4096})
	big := strings.Repeat("é", 10000)
	if err := l.Emit(StreamTarget, Event{Name: "artex.http", Body: big, Attrs: map[string]any{"url.full": big, "server.port": 443}}); err != nil {
		t.Fatal(err)
	}
	many := map[string]any{}
	for i := range 2000 {
		many[strings.Repeat("k", 10)+string(rune('a'+i%26))+strings.Repeat("x", i)] = i
	}
	if err := l.Emit(StreamTarget, Event{Name: "artex.http", Attrs: many}); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, filepath.Join(l.Dir(), "target.jsonl"))
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	for i, line := range lines {
		if len(line)+1 > 4096 {
			t.Errorf("line %d is %d bytes", i, len(line)+1)
		}
		m := decode(t, line)
		if m["artex.truncated"] != true {
			t.Errorf("line %d: artex.truncated = %v", i, m["artex.truncated"])
		}
	}
	m := decode(t, lines[0])
	if m["server.port"] != float64(443) {
		t.Errorf("server.port = %v", m["server.port"])
	}
	if u, _ := m["url.full"].(string); u == "" || !strings.HasPrefix(big, u) {
		t.Errorf("url.full was not cut on a rune boundary: %.40q", u)
	}
}

// An alert that has to be cut keeps its rule and severity, whatever made it
// too long.
func TestLineCapKeepsRuleAndSeverity(t *testing.T) {
	l := openTest(t, Options{MaxLine: 4096})
	numbers := make([]int, 5000)
	for _, attrs := range []map[string]any{
		{"artex.identity": "chat/a", "artex.names": []string{strings.Repeat("é", 9000), "short", strings.Repeat("b", 9000)}},
		{"artex.numbers": numbers},
	} {
		if err := l.Alert(StreamTarget, Alert{Rule: Rule{Name: "scope.out", Description: "d", Category: "egress"}, Severity: AlertHigh, Reason: strings.Repeat("r", 9000), Attrs: attrs, NoDedup: true}); err != nil {
			t.Fatal(err)
		}
	}
	lines := readLines(t, filepath.Join(l.Dir(), "target.jsonl"))
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	for i, line := range lines {
		m := decode(t, line)
		if len(line)+1 > 4096 || m["artex.truncated"] != true {
			t.Errorf("line %d: %d bytes, artex.truncated %v", i, len(line)+1, m["artex.truncated"])
		}
		for k, want := range map[string]string{"security_rule.name": "scope.out", "security_rule.description": "d", "security_rule.category": "egress", "artex.alert.severity": "high"} {
			if m[k] != want {
				t.Errorf("line %d: %s = %v, want %s", i, k, m[k], want)
			}
		}
	}
	m := decode(t, lines[0])
	if names, _ := m["artex.names"].([]any); len(names) != 3 || names[1] != "short" || m["artex.identity"] != "chat/a" || m["artex.alert.count"] != float64(1) {
		t.Errorf("a list of strings was not cut in place: %.300s", lines[0])
	}
}

func TestConcurrentWritersDoNotInterleave(t *testing.T) {
	l := openTest(t, Options{MaxSize: 256 << 10})
	const producers, each = 16, 300
	var wg sync.WaitGroup
	for p := range producers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := strings.Repeat(string(rune('a'+p)), 2000+p*97)
			for i := range each {
				if err := l.Emit(StreamTarget, Event{Name: "artex.http", Body: body, Attrs: map[string]any{"producer": p, "i": i}}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(l.Dir(), "target.jsonl*"))
	if len(files) < 3 {
		t.Fatalf("expected rotations, got %v", files)
	}
	seen := map[float64]bool{}
	for _, p := range files {
		for _, line := range readLines(t, p) {
			m := decode(t, line)
			producer := int(m["producer"].(float64))
			if m["body"] != strings.Repeat(string(rune('a'+producer)), 2000+producer*97) {
				t.Fatalf("body of producer %d was mixed with another write", producer)
			}
			seq := m["artex.seq"].(float64)
			if seen[seq] {
				t.Fatalf("artex.seq %v written twice", seq)
			}
			seen[seq] = true
		}
	}
	if len(seen) != producers*each {
		t.Errorf("read %d records, want %d", len(seen), producers*each)
	}
}

func TestRotationNamesAndCompression(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	l := openTest(t, Options{MaxSize: 1024, now: clock})
	for range 40 {
		l.Emit(StreamAgent, Event{Name: "artex.tool_call", Body: strings.Repeat("x", 200)})
	}
	mu.Lock()
	now = now.Add(24 * time.Hour)
	mu.Unlock()
	l.Emit(StreamAgent, Event{Name: "artex.tool_call", Body: "next day"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	entries, _ := os.ReadDir(l.Dir())
	var rotated, gz []string
	for _, e := range entries {
		name := e.Name()
		if ok, _ := filepath.Match("*.jsonl", name); ok {
			continue
		}
		if !strings.HasPrefix(name, "agent.jsonl.") {
			t.Errorf("unexpected file %s", name)
			continue
		}
		if strings.HasSuffix(name, ".gz") {
			gz = append(gz, name)
		} else {
			rotated = append(rotated, name)
		}
	}
	if len(rotated) != 1 {
		t.Errorf("want exactly the latest rotated generation uncompressed, got %v", rotated)
	}
	if len(gz) == 0 {
		t.Error("no older generation was compressed")
	}
	if len(rotated) == 1 && !strings.HasPrefix(rotated[0], "agent.jsonl.20261129T100000Z") {
		t.Errorf("day rotation produced %s", rotated[0])
	}
	if active := readLines(t, filepath.Join(l.Dir(), "agent.jsonl")); len(active) != 1 || decode(t, active[0])["body"] != "next day" {
		t.Errorf("active file after the day rotation: %q", active)
	}

	var seqs []float64
	for _, name := range append(gz, rotated...) {
		for _, line := range readLines(t, filepath.Join(l.Dir(), name)) {
			seqs = append(seqs, decode(t, line)["artex.seq"].(float64))
		}
	}
	slices.Sort(seqs)
	if len(seqs) != 40 || seqs[0] != 1 || seqs[39] != 40 {
		t.Errorf("rotated generations hold seqs %v", seqs)
	}
}

// tail follows path the way a log shipper does: it reads to EOF, and when the
// name points at a new file it drains the old descriptor before switching.
func tail(path string, stop <-chan struct{}, out chan<- []byte) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { fh.Close() }()
	r := bufio.NewReader(fh)
	var partial []byte
	for {
		chunk, err := r.ReadBytes('\n')
		partial = append(partial, chunk...)
		if err == nil {
			out <- partial
			partial = nil
			continue
		}
		if !errors.Is(err, io.EOF) {
			return err
		}
		cur, _ := fh.Stat()
		next, statErr := os.Stat(path)
		if statErr == nil && !os.SameFile(cur, next) {
			if chunk, err := r.ReadBytes('\n'); len(chunk) > 0 {
				partial = append(partial, chunk...)
				if err == nil {
					out <- partial
					partial = nil
				}
				continue
			}
			if len(partial) > 0 {
				return errors.New("rotated file ended in a partial line")
			}
			fh.Close()
			if fh, err = os.Open(path); err != nil {
				return err
			}
			r = bufio.NewReader(fh)
			continue
		}
		select {
		case <-stop:
			return nil
		case <-time.After(time.Millisecond):
		}
	}
}

func TestTailerAcrossRotationLosesNothing(t *testing.T) {
	l := openTest(t, Options{MaxSize: 4096})
	path := filepath.Join(l.Dir(), "target.jsonl")
	stop := make(chan struct{})
	lines := make(chan []byte, 64)
	tailErr := make(chan error, 1)
	go func() { tailErr <- tail(path, stop, lines) }()

	const total, batch = 400, 5
	var got []float64
	read := func(n int) {
		for range n {
			select {
			case line := <-lines:
				got = append(got, decode(t, line)["artex.seq"].(float64))
			case err := <-tailErr:
				t.Fatalf("tailer stopped: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatalf("tailer stalled after %d lines", len(got))
			}
		}
	}
	for i := 0; i < total; i += batch {
		for range batch {
			if err := l.Emit(StreamTarget, Event{Name: "artex.http", Body: strings.Repeat("y", 300)}); err != nil {
				t.Fatal(err)
			}
		}
		read(batch)
	}
	close(stop)
	if err := <-tailErr; err != nil {
		t.Fatal(err)
	}
	for i, seq := range got {
		if seq != float64(i+1) {
			t.Fatalf("line %d has artex.seq %v; lines were lost or reordered", i, seq)
		}
	}
	if rotated, _ := filepath.Glob(path + ".*"); len(rotated) < 10 {
		t.Errorf("only %d rotations happened", len(rotated))
	}
}

func TestHeartbeat(t *testing.T) {
	l := openTest(t, Options{Heartbeat: 20 * time.Millisecond})
	l.Emit(StreamAnthropic, Event{Name: "artex.model_request"})
	deadline := time.Now().Add(5 * time.Second)
	for {
		var beat map[string]any
		for _, line := range readLines(t, filepath.Join(l.Dir(), "anthropic.jsonl")) {
			if len(line) == 0 {
				continue
			}
			if m := decode(t, line); m["event_name"] == EventHeartbeat {
				beat = m
			}
		}
		if beat != nil {
			if beat["artex.heartbeat.events_total"] != float64(1) || beat["artex.heartbeat.write_errors_total"] != float64(0) || beat["artex.heartbeat.dropped_total"] != float64(0) {
				t.Errorf("heartbeat counters: %v", beat)
			}
			if _, ok := beat["artex.heartbeat.uptime_s"]; !ok {
				t.Error("heartbeat has no uptime")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat written")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, s := range []Stream{StreamTarget, StreamAgent} {
		if st, _ := os.Stat(filepath.Join(l.Dir(), string(s)+".jsonl")); st.Size() == 0 {
			t.Errorf("%s got no heartbeat", s)
		}
	}
}

type recordingSink struct {
	mu     sync.Mutex
	recs   []*Record
	closed bool
}

func (s *recordingSink) Write(rec *Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, rec)
	return nil
}

func (s *recordingSink) Close() error {
	s.closed = true
	return nil
}

func TestSinkAndClose(t *testing.T) {
	sink := &recordingSink{}
	l, err := Open(Options{Dir: t.TempDir(), Sinks: []Sink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Emit(StreamAgent, Event{Name: "artex.hook"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Emit("bogus", Event{}); err == nil {
		t.Error("unknown stream accepted")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Emit(StreamAgent, Event{Name: "artex.hook"}); !errors.Is(err, ErrClosed) {
		t.Errorf("emit after close: %v", err)
	}
	if len(sink.recs) != 1 || !sink.closed {
		t.Fatalf("sink got %d records, closed %v", len(sink.recs), sink.closed)
	}
	rec := sink.recs[0]
	if rec.Stream != StreamAgent || rec.Seq != 1 || rec.UID == "" || !bytes.HasSuffix(rec.Line, []byte("\n")) {
		t.Errorf("sink record: %+v", rec)
	}
}

func targetPath(l *Log) string { return filepath.Join(l.Dir(), string(StreamTarget)+".jsonl") }

func emitTarget(t *testing.T, l *Log, body string) {
	t.Helper()
	if err := l.Emit(StreamTarget, Event{Name: EventHTTP, Body: body}); err != nil {
		t.Fatal(err)
	}
}

// checkBodies compares the bodies of the records in path, "" for a line that is
// not JSON.
func checkBodies(t *testing.T, path string, want ...string) {
	t.Helper()
	var got []string
	for _, line := range readLines(t, path) {
		var rec struct{ Body string }
		_ = json.Unmarshal(line, &rec)
		got = append(got, rec.Body)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %q, want %q", filepath.Base(path), got, want)
	}
}

// Another serve on the same directory can leave a cut line too, and so can a
// run before an upgrade.
func TestLineCutByAnotherProcess(t *testing.T) {
	l := openTest(t, Options{Heartbeat: time.Hour})
	emitTarget(t, l, "before")
	other, err := os.OpenFile(targetPath(l), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.WriteString(`{"time":"2026-`); err != nil {
		t.Fatal(err)
	}
	emitTarget(t, l, "after")
	checkBodies(t, targetPath(l), "before", "", "after")
}

func TestRotationEndsCutLine(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "audit")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cut := []byte(`{"time":"2026-`)
	path := filepath.Join(dir, string(StreamTarget)+".jsonl")
	if err := os.WriteFile(path, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
	l := openTest(t, Options{Dir: dir, Heartbeat: time.Hour, now: func() time.Time { return now.AddDate(0, 0, 1) }})
	emitTarget(t, l, "after")
	checkBodies(t, path, "after")
	checkBodies(t, path+".20261129T100000Z", "")
}
