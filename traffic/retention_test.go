package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
)

func TestRetentionFromEnv(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, c := range []struct {
		all, anthropic string
		want           Retention
		bad            string
	}{
		{"", "", Retention{}, ""},
		{"0", "", Retention{}, ""},
		{"30d", "", Retention{30 * day, 30 * day}, ""},
		{"1d12h", "0", Retention{36 * time.Hour, 0}, ""},
		{"", "7d", Retention{0, 7 * day}, ""},
		{"0", "36h", Retention{0, 36 * time.Hour}, ""},
		{"soon", "", Retention{}, "ARTEX_TRAFFIC_RETENTION="},
		{"30", "", Retention{}, "ARTEX_TRAFFIC_RETENTION="},
		{"-1h", "", Retention{}, "ARTEX_TRAFFIC_RETENTION="},
		{"30d", "1w", Retention{}, "ARTEX_TRAFFIC_RETENTION_ANTHROPIC="},
	} {
		got, err := RetentionFromEnv(func(name string) string {
			return map[string]string{"ARTEX_TRAFFIC_RETENTION": c.all, "ARTEX_TRAFFIC_RETENTION_ANTHROPIC": c.anthropic}[name]
		})
		if got != c.want || (err != nil) != (c.bad != "") || err != nil && !strings.Contains(err.Error(), c.bad) {
			t.Errorf("%q, %q: got %v, %v; want %v, error %q", c.all, c.anthropic, got, err, c.want, c.bad)
		}
	}
}

const pruneAge = 24 * time.Hour

func recordBody(t *testing.T, tr *Traffic, path string, body []byte) string {
	t.Helper()
	u, _ := url.Parse("https://app.example.com" + path)
	id, job := tr.writeViews(requestView{method: "GET", url: u, header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: body}, nil)
	if id == "" {
		t.Fatal("exchange not recorded")
	}
	if job != nil && tr.ftsq != nil {
		tr.ftsq.add(*job)
	}
	return id
}

// spilled is a body just large enough to be stored in its own file.
func spilled(s string) []byte { return bytes.Repeat([]byte(s), maxInlineBody/len(s)+1) }

func age(t *testing.T, tr *Traffic, ids ...string) {
	t.Helper()
	tr.wmu.Lock()
	defer tr.wmu.Unlock()
	for _, id := range ids {
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts = ts - 200000 WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
}

func assertRecorded(t *testing.T, tr *Traffic, want bool, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if got, err := tr.Exists(id); err != nil || got != want {
			t.Errorf("Exists(%s) = %v, %v; want %v", id, got, err, want)
		}
	}
}

func rowsFor(t *testing.T, tr *Traffic, id string) int {
	t.Helper()
	n := 0
	for _, q := range []string{
		`SELECT count(*) FROM exchanges WHERE id=?`,
		`SELECT count(*) FROM exchange_bodies WHERE id=?`,
		`SELECT count(*) FROM stream_messages WHERE exchange_id=?`,
		`SELECT count(*) FROM blob_refs WHERE exchange_id=?`,
		`SELECT count(*) FROM ex_fts_pending WHERE id=?`,
	} {
		var c int
		if err := tr.db.QueryRow(q, id).Scan(&c); err != nil {
			t.Fatal(err)
		}
		n += c
	}
	return n
}

func TestPruneKeepsCitedAndRecent(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	shared, own := spilled("shared "), spilled("own ")
	cited := recordBody(t, tr, "/cited", shared)
	dropShared := recordBody(t, tr, "/drop-shared", shared)
	drop := recordBody(t, tr, "/drop", own)
	recent := recordBody(t, tr, "/recent", []byte("recent"))
	tr.ftsq.wait(t.Context())
	age(t, tr, cited, dropShared, drop)
	oldTCP, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, StartedAt: time.Now().Add(-49 * time.Hour), EndedAt: time.Now().Add(-48 * time.Hour), C2SData: own}, 16)
	if err != nil {
		t.Fatal(err)
	}
	longTCP, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, StartedAt: time.Now().Add(-48 * time.Hour), EndedAt: time.Now(), C2SData: []byte("x")}, 16)
	if err != nil {
		t.Fatal(err)
	}

	before := time.Now().Add(-pruneAge)
	dry, err := tr.Prune(t.Context(), before, cites(cited, recent), true)
	if err != nil {
		t.Fatal(err)
	}
	assertRecorded(t, tr, true, cited, dropShared, drop, recent)

	p, err := tr.Prune(t.Context(), before, cites(cited, recent), false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Exchanges != 2 || p.TCPStreams != 1 || p.BodyFiles != 1 || p.BodyBytes != int64(len(own)) || p.Kept != 1 {
		t.Errorf("pruned %+v; want 2 exchanges, 1 stream, the one body nothing else uses, and 1 kept", p)
	}
	if dry.Exchanges != p.Exchanges || dry.TCPStreams != p.TCPStreams || dry.Kept != p.Kept {
		t.Errorf("dry run said %+v, the prune did %+v", dry, p)
	}
	assertRecorded(t, tr, true, cited, recent)
	assertRecorded(t, tr, false, dropShared, drop)
	for _, id := range []string{dropShared, drop} {
		if n := rowsFor(t, tr, id); n != 0 {
			t.Errorf("%d rows of %s left", n, id)
		}
	}
	if _, resp, err := tr.Get(cited); err != nil || !strings.Contains(resp, "shared shared") {
		t.Errorf("cited exchange unreadable: %v", err)
	}
	if err := tr.ReadEvidence(t.Context(), []string{cited}, func(e EvidenceExchange) error {
		b := new(bytes.Buffer)
		if _, err := b.ReadFrom(e.Response); err != nil || !bytes.Equal(b.Bytes(), shared) {
			t.Errorf("cited body changed: %d bytes, %v", b.Len(), err)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if s, _ := tr.GetRawTCPStream(oldTCP); s != nil {
		t.Error("old TCP stream kept")
	}
	if s, _ := tr.GetRawTCPStream(longTCP); s == nil {
		t.Error("TCP stream that ended recently deleted")
	}
	if hits, _, err := tr.Page(t.Context(), PageQuery{Body: "own own"}, 0, 10); err != nil || len(hits) != 0 {
		t.Errorf("deleted text still found: %v, %v", hits, err)
	}
	if again, err := tr.Prune(t.Context(), before, cites(cited), false); err != nil || again.Exchanges+again.TCPStreams+again.BodyFiles != 0 {
		t.Errorf("second prune = %+v, %v; want nothing", again, err)
	}
}

func TestPruneKeepsCitedTCPStreams(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	proof := spilled("proof ")
	var ids []string
	for range pruneChunk + 2 {
		id, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, StartedAt: time.Unix(1, 0), EndedAt: time.Unix(2, 0), S2CData: proof}, 16)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	cited := ids[pruneChunk/2]
	want := Pruned{TCPStreams: pruneChunk + 1, KeptTCPStreams: 1}
	for _, dry := range []bool{true, false} {
		if p, err := tr.Prune(t.Context(), time.Now(), cites(cited), dry); err != nil || p != want {
			t.Errorf("dry run %v: %+v, %v; want %+v", dry, p, err, want)
		}
	}
	if n, _ := tr.CountRawTCPStreams(RawTCPFilter{}); n != 1 {
		t.Errorf("%d streams left, want the cited one", n)
	}
	s, err := tr.GetRawTCPStream(cited)
	if err != nil || s == nil {
		t.Fatalf("cited stream: %v, %v", s, err)
	}
	if got, _, err := tr.RawTCPRange(s, RawTCPServerToClient, 0, 0); err != nil || !bytes.Equal(got, proof) {
		t.Errorf("cited content changed: %d bytes, %v", len(got), err)
	}
	if p, err := tr.Prune(t.Context(), time.Now(), cites(), false); err != nil || p.TCPStreams != 1 || p.BodyFiles != 1 {
		t.Errorf("once uncited: %+v, %v; want the stream and its body deleted", p, err)
	}
}

func TestPruneManyInBatches(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	const n = pruneRead + pruneChunk + 7
	var keep []string
	for i := range n {
		id := fmt.Sprintf("old-%05d", i)
		if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,path) VALUES(?,?,'h','')`, id, i); err != nil {
			t.Fatal(err)
		}
		if i%500 == 0 {
			keep = append(keep, id)
		}
	}
	reads := 0
	p, err := tr.Prune(t.Context(), time.Now().Add(-pruneAge), func(ctx context.Context) ([]string, error) {
		reads++
		return cites(keep...)(ctx)
	}, false)
	if err != nil || p.Exchanges != int64(n-len(keep)) || p.Kept != int64(len(keep)) || reads < 3 {
		t.Fatalf("pruned %+v in %d reads, %v; want %d deleted, %d kept in several", p, reads, err, n-len(keep), len(keep))
	}
	assertRecorded(t, tr, true, keep...)
}

func TestPruneDeletesNothingWithoutCitations(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	dir := t.TempDir()
	if err := tr.SetAnthropic(AnthropicConfig{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	day := filepath.Join(dir, "2020-01-01.jsonl")
	if err := os.WriteFile(day, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := recordBody(t, tr, "/old", []byte("x"))
	age(t, tr, old)
	tcp, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, StartedAt: time.Unix(1, 0), EndedAt: time.Unix(2, 0)}, 16)
	if err != nil {
		t.Fatal(err)
	}
	down := errors.New("database is down")
	tr.retain(t.Context(), Retention{pruneAge, pruneAge}, func(context.Context) ([]string, error) { return nil, down })
	if _, err := tr.Prune(t.Context(), time.Now(), func(context.Context) ([]string, error) { return nil, down }, false); !errors.Is(err, down) {
		t.Errorf("Prune = %v; want %v", err, down)
	}
	assertRecorded(t, tr, true, old)
	if s, _ := tr.GetRawTCPStream(tcp); s == nil {
		t.Error("TCP stream deleted")
	}
	if _, err := os.Stat(day); err != nil {
		t.Error(err)
	}
}

// The Anthropic store holds nothing that can be cited, so once the citations
// were readable it does not depend on the rest of the pass.
func TestRetentionPrunesAnthropicWhenExchangesFail(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	dir := t.TempDir()
	if err := tr.SetAnthropic(AnthropicConfig{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	day := filepath.Join(dir, "2020-01-01.jsonl")
	if err := os.WriteFile(day, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := recordBody(t, tr, "/old", []byte("x"))
	age(t, tr, old)
	reads := 0
	tr.retain(t.Context(), Retention{pruneAge, pruneAge}, func(context.Context) ([]string, error) {
		if reads++; reads > 1 {
			return nil, errors.New("gone")
		}
		return nil, nil
	})
	assertRecorded(t, tr, true, old)
	if _, err := os.Stat(day); !os.IsNotExist(err) {
		t.Errorf("old Anthropic day file: %v; want it deleted", err)
	}
}

// Deleting a row from the full-text index only hides its text; merging drops it.
func TestPruneDropsDeletedTextFromIndex(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	var ids []string
	for i := range 300 {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		ids = append(ids, recordBody(t, tr, fmt.Sprintf("/%d", i), bytes.Repeat([]byte(hex.EncodeToString(sum[:])), 20)))
	}
	tr.ftsq.wait(t.Context())
	age(t, tr, ids...)
	size := func() (n int) {
		if err := tr.db.QueryRow(`SELECT sum(length(block)) FROM ex_fts_data`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := size()
	if _, err := tr.Prune(t.Context(), time.Now().Add(-pruneAge), cites(ids[:3]...), false); err != nil {
		t.Fatal(err)
	}
	if after := size(); after > before/5 {
		t.Errorf("full-text index went from %d to %d bytes with 1%% of its text left", before, after)
	}
}

// A prune running at shutdown may still start a reclamation, which needs the
// database open.
func TestCloseWaitsForReclaimOfLastPrune(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reclaimed := errors.New("not run")
	tr.sweeping.Go(func() {
		<-tr.closed
		time.Sleep(50 * time.Millisecond)
		tr.reaping.Go(func() {
			time.Sleep(50 * time.Millisecond)
			reclaimed = tr.db.Ping()
		})
	})
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if reclaimed != nil {
		t.Errorf("reclamation at shutdown: %v", reclaimed)
	}
}

func TestPruneStopsWhenCitationsFailHalfway(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	auditor := &pruneAuditor{}
	tr.SetAudit(auditor)
	for i := range pruneRead + 10 {
		if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,path) VALUES(?,?,'h','')`, fmt.Sprintf("old-%05d", i), i); err != nil {
			t.Fatal(err)
		}
	}
	reads := 0
	p, err := tr.Prune(t.Context(), time.Now(), func(context.Context) ([]string, error) {
		if reads++; reads > 1 {
			return nil, errors.New("gone")
		}
		return nil, nil
	}, false)
	if err == nil || p.Exchanges == 0 {
		t.Fatalf("Prune = %+v, %v; want one batch deleted and an error", p, err)
	}
	if n, _ := tr.Count(); int64(n) != pruneRead+10-p.Exchanges || n == 0 {
		t.Errorf("%d exchanges left after deleting %d", n, p.Exchanges)
	}
	if len(auditor.events) != 1 || auditor.events[0].Attrs["artex.traffic.deleted"] != p.Exchanges {
		t.Errorf("events %+v; want what was deleted before the failure", auditor.events)
	}
}

type pruneAuditor struct{ events []audit.Event }

func (a *pruneAuditor) Emit(_ audit.Stream, ev audit.Event) error {
	if ev.Name == audit.EventAuditPruned {
		a.events = append(a.events, ev)
	}
	return nil
}

func (a *pruneAuditor) Alert(audit.Stream, audit.Alert) error { return nil }

func startTestStream(t *testing.T, tr *Traffic) *streamState {
	t.Helper()
	u, _ := url.Parse("http://ws.example.com/feed")
	id, err := tr.recordStreamStart(requestView{method: "GET", url: u, header: http.Header{}}, responseView{}, "websocket", nil)
	if err != nil {
		t.Fatal(err)
	}
	return &streamState{kind: "websocket", id: id}
}

func message(at time.Time, body string) []streamRow {
	return []streamRow{{ts: at.Unix(), direction: "s2c", kind: 1, size: len(body), payload: []byte(body), ctype: "text/plain"}}
}

func TestPruneStreams(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	idle, active, old := startTestStream(t, tr), startTestStream(t, tr), startTestStream(t, tr)
	past := time.Now().Add(-48 * time.Hour)
	tr.persistStream(active, message(past, "first"))
	tr.persistStream(active, message(time.Now(), "latest"))
	tr.persistStream(old, message(past, strings.Repeat("spilled ", maxStreamInline)))
	tr.finishStream(active)
	tr.finishStream(old)
	age(t, tr, idle.id, active.id, old.id)

	before := time.Now().Add(-pruneAge)
	p, err := tr.Prune(t.Context(), before, cites(), false)
	if err != nil || p.Exchanges != 1 || p.BodyFiles != 1 || p.Kept != 1 {
		t.Errorf("Prune = %+v, %v; want the ended stream and its body deleted and the open one kept", p, err)
	}
	assertRecorded(t, tr, true, idle.id, active.id)
	assertRecorded(t, tr, false, old.id)
	if n := rowsFor(t, tr, old.id); n != 0 {
		t.Errorf("%d rows of the deleted stream left", n)
	}

	tr.finishStream(idle)
	if p, err = tr.Prune(t.Context(), before, cites(), false); err != nil || p.Exchanges != 1 {
		t.Errorf("Prune = %+v, %v; want the closed stream deleted", p, err)
	}
}

func TestStreamDeletedWhileOpenLeavesNoRows(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	st := startTestStream(t, tr)
	id := st.id
	if _, err := tr.DeleteHost("ws.example.com"); err != nil {
		t.Fatal(err)
	}
	tr.persistStream(st, message(time.Now(), "late"))
	tr.finishStream(st)
	if n := rowsFor(t, tr, id); n != 0 {
		t.Errorf("%d rows recorded for a deleted stream", n)
	}
	if len(tr.live) != 0 {
		t.Errorf("live = %v", tr.live)
	}
}

// A directory copied from upstream ARTEX has exchanges whose bodies are .http
// files, and only those name the blobs of the large ones.
func TestPruneKeepsBlobsOfLegacyExchanges(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	blob := tr.spill(spilled("legacy "), "text/plain")
	rel := filepath.Join("h", "GET", "0001")
	if err := os.MkdirAll(filepath.Join(tr.dir, rel), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tr.dir, rel, "response.http"), []byte("HTTP 200\n\n@blob sha256:"+blob.hash), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,path) VALUES('kept',1,'h',?)`, rel); err != nil {
		t.Fatal(err)
	}
	p, err := tr.Prune(t.Context(), time.Now(), cites("kept"), false)
	if err != nil || p.Kept != 1 || p.BodyFiles != 0 {
		t.Errorf("Prune = %+v, %v; want 1 kept and no body deleted", p, err)
	}
	f, _, err := tr.Blob(blob.hash)
	if err != nil {
		t.Fatalf("body of the kept exchange: %v", err)
	}
	f.Close()
}

func TestPruneSweepsOrphansOnce(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	orphan := tr.spill(spilled("orphan "), "text/plain")
	bucket := filepath.Join(tr.dir, "_blobs", "sha256", orphan.hash[:2])
	if err := os.WriteFile(filepath.Join(bucket, orphan.hash+".123.tmp"), []byte("part"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := tr.Prune(t.Context(), time.Now().Add(-pruneAge), cites(), false)
	if err != nil || p.BodyFiles != 2 {
		t.Errorf("Prune = %+v, %v; want both orphaned files deleted", p, err)
	}
	if _, err := os.Stat(bucket); !os.IsNotExist(err) {
		t.Errorf("empty bucket left: %v", err)
	}
	if !tr.swept.Load() {
		t.Error("the next prune sweeps again")
	}
}

func automerge(t *testing.T, tr *Traffic) int {
	t.Helper()
	var v int
	if err := tr.db.QueryRow(`SELECT v FROM ex_fts_config WHERE k='automerge'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPruneRestoresAutomerge(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	if _, err := tr.Prune(t.Context(), time.Now(), func(context.Context) ([]string, error) {
		if v := automerge(t, tr); v != 0 {
			t.Errorf("automerge = %d while pruning", v)
		}
		return nil, errors.New("down")
	}, false); err == nil {
		t.Error("no error")
	}
	if v := automerge(t, tr); v != automergeDefault {
		t.Errorf("automerge = %d after a failed prune", v)
	}
	if err := tr.setAutomerge(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	other, err := OpenStore(tr.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if v := automerge(t, tr); v != automergeDefault {
		t.Errorf("automerge = %d after a crash and a restart", v)
	}
}

// The binder and the pruner hold separate handles on the store, as serve and
// artex-cc traffic purge do.
func TestCiteRacesPrune(t *testing.T) {
	t.Parallel()
	for table, insert := range map[string]string{
		"exchanges":       `INSERT INTO exchanges(id,ts,host,path) VALUES(?,?,'h','')`,
		"raw_tcp_streams": `INSERT INTO raw_tcp_streams(id,started_at,ended_at,duration_ms,host,port) VALUES(?,1,?,0,'h',22)`,
	} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			testCiteRacesPrune(t, table, insert)
		})
	}
}

func testCiteRacesPrune(t *testing.T, table, insert string) {
	tr := openTestTraffic(t)
	other, err := OpenStore(tr.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	const n = 1200
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("old-%05d", i)
		if _, err := tr.db.Exec(insert, ids[i], i); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var bindings []string
	cited := func(context.Context) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(bindings), nil
	}
	// Bind one row before the prunes start, so at least one citation exists
	// whichever goroutine the scheduler runs first.
	prime := ids[n-1]
	if err := tr.Cite(prime, func() error {
		mu.Lock()
		defer mu.Unlock()
		bindings = append(bindings, prime)
		return nil
	}); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	refused := 0
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := w; i < n; i += 97 {
				if i == 0 {
					continue
				}
				err := tr.Cite(ids[n-1-i], func() error {
					time.Sleep(time.Millisecond)
					mu.Lock()
					defer mu.Unlock()
					bindings = append(bindings, ids[n-1-i])
					return nil
				})
				if err != nil {
					if !errors.Is(err, ErrNotRecorded) {
						t.Error(err)
					}
					mu.Lock()
					refused++
					mu.Unlock()
				}
			}
		})
	}
	for _, p := range []*Traffic{tr, other} {
		wg.Go(func() {
			if _, err := p.Prune(t.Context(), time.Now(), cited, false); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	assertRecorded(t, tr, true, bindings...)
	var got int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != len(bindings) || got == 0 {
		t.Errorf("%d rows left, %d cited, %d binds refused", got, len(bindings), refused)
	}
}

// Another process prunes the last reference to a body while this one records
// the same body again.
func TestPruneKeepsBodyBeingRecorded(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	other, err := OpenStore(tr.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	body := spilled("same\x00") // binary, so not indexed
	done := make(chan struct{})
	t.Cleanup(func() { <-done })
	var p Pruned
	deadline := time.Now().Add(10 * time.Second)
	go func() {
		defer close(done)
		// 40 rounds can end before the first body is recorded and old enough.
		for i := 0; i < 40 || (p.BodyFiles == 0 && time.Now().Before(deadline)); i++ {
			if _, err := other.pruneExchanges(t.Context(), time.Now().Add(-pruneAge).Unix(), cites(), pruneChunk, &p); err != nil {
				t.Error(err)
			}
			if err := other.sweepBlobs(t.Context(), &p); err != nil {
				t.Error(err)
			}
		}
	}()
	for i := 0; ; i++ {
		id := recordBody(t, tr, fmt.Sprintf("/%d", i), body)
		var hash string
		if err := tr.db.QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, id).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if f, _, err := tr.Blob(hash); err != nil {
			t.Fatalf("body of %s: %v", id, err)
		} else {
			f.Close()
		}
		age(t, tr, id)
		select {
		case <-done:
			if p.BodyFiles == 0 {
				t.Error("no body was ever deleted")
			}
			return
		case <-time.After(5 * lockYield):
		}
	}
}

func TestPruneAnthropic(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	dir := t.TempDir()
	for name, lines := range map[string]string{
		"2026-01-01.jsonl": "{}\n{}\n", "2026-01-02.jsonl": "{}\n", "2026-01-03.jsonl": "{}\n",
		"notes.jsonl": "{}\n", "2026-01-01.jsonl.bak": "{}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	left := func() []string {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range files {
			names = append(names, f.Name())
		}
		return names
	}
	want := PrunedFiles{Files: 1, Records: 2, Bytes: 6}
	noon := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	if p, err := tr.PruneAnthropic(dir, noon, true); err != nil || p != want || len(left()) != 5 {
		t.Errorf("dry run = %+v, %v with %v left; want %+v and every file", p, err, left(), want)
	}
	if p, err := tr.PruneAnthropic(dir, noon, false); err != nil || p != want {
		t.Errorf("PruneAnthropic = %+v, %v; want %+v", p, err, want)
	}
	if got := left(); !slices.Equal(got, []string{"2026-01-01.jsonl.bak", "2026-01-02.jsonl", "2026-01-03.jsonl", "notes.jsonl"}) {
		t.Errorf("left %v", got)
	}
	if p, err := tr.PruneAnthropic(dir, time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), false); err != nil || p.Files != 1 {
		t.Errorf("at midnight = %+v, %v; want the day before deleted", p, err)
	}
	if p, err := tr.PruneAnthropic(filepath.Join(dir, "none"), noon, false); err != nil || p.Files != 0 {
		t.Errorf("missing store = %+v, %v", p, err)
	}
}

func TestStartRetentionPrunesAtStartup(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	old := recordBody(t, tr, "/old", []byte("x"))
	age(t, tr, old)
	tr.StartRetention(Retention{}, nil)
	assertRecorded(t, tr, true, old)
	tr.StartRetention(Retention{Traffic: pruneAge}, cites())
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if found, err := tr.Exists(old); err != nil {
			t.Fatal(err)
		} else if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("startup prune did not run")
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close waits for the next prune")
	}
}

func TestTrafficPrunedEventsMatchSchema(t *testing.T) {
	tr := openTestTraffic(t)
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:       dir,
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr.SetAudit(log)
	old, cited := recordBody(t, tr, "/old", []byte("x")), recordBody(t, tr, "/cited", []byte("x"))
	age(t, tr, old, cited)
	citedTCP := ""
	for range 2 {
		if citedTCP, err = tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, StartedAt: time.Unix(1, 0), EndedAt: time.Unix(2, 0)}, 16); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().Add(-pruneAge)
	if _, err := tr.Prune(t.Context(), before, cites(cited, citedTCP), false); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Prune(t.Context(), before, cites(cited, citedTCP), false); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	if err := os.WriteFile(filepath.Join(store, "2026-01-01.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.PruneAnthropic(store, before, false); err != nil {
		t.Fatal(err)
	}
	lines := schematest.ReadLines(t, filepath.Join(dir, "target.jsonl"), 1)
	if len(lines) != 1 {
		t.Errorf("%d target records; want one, since the second prune deleted nothing", len(lines))
	}
	lines = append(lines, schematest.ReadLines(t, filepath.Join(dir, "anthropic.jsonl"), 1)...)
	schematest.Check(t, audit.EventAuditPruned+".traffic", lines, audit.FormatTime(before), "2026-01-01T00:00:00.000000000Z")
}
