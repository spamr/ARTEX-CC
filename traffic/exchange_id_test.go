package traffic

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
)

// openTwo opens one traffic directory twice, as two serve processes do.
func openTwo(t *testing.T) (a, b *Traffic) {
	t.Helper()
	dir := t.TempDir()
	for _, tr := range []**Traffic{&a, &b} {
		var err error
		if *tr, err = Open(dir, "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { (*tr).Close() })
	}
	return a, b
}

func testViews(t *testing.T, path string) (requestView, responseView) {
	t.Helper()
	u, err := url.Parse("http://ids.test/" + path)
	if err != nil {
		t.Fatal(err)
	}
	return requestView{method: http.MethodGet, url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: http.StatusOK, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte("answer " + path)}
}

func storedURLs(t *testing.T, tr *Traffic) map[string]bool {
	t.Helper()
	rows, err := tr.db.Query(`SELECT url FROM exchanges`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		got[u] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// Two processes on one data directory must not overwrite each other's
// exchanges (#845). Only a pair that straddles a second could get two ids by
// luck, so one of many pairs always shares its second.
func TestTwoProcessesKeepEveryExchange(t *testing.T) {
	const pairs = 20
	for name, record := range map[string]func(*testing.T, *Traffic, string){
		"exchange": func(t *testing.T, tr *Traffic, path string) {
			rq, rs := testViews(t, path)
			tr.recordViews(rq, rs, nil)
		},
		"stream": func(t *testing.T, tr *Traffic, path string) {
			rq, rs := testViews(t, path)
			if _, err := tr.recordStreamStart(rq, rs, "sse", nil); err != nil {
				t.Error(err)
			}
		},
		"external": func(t *testing.T, tr *Traffic, path string) {
			if err := tr.RecordExternal(ExternalExchange{Method: http.MethodGet, URL: "http://ids.test/" + path}); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := openTwo(t)
			for i := range pairs {
				record(t, a, fmt.Sprintf("a%d", i))
				record(t, b, fmt.Sprintf("b%d", i))
			}
			got := storedURLs(t, a)
			var lost []string
			for i := range pairs {
				for _, p := range []string{"a", "b"} {
					if u := fmt.Sprintf("http://ids.test/%s%d", p, i); !got[u] {
						lost = append(lost, u)
					}
				}
			}
			if len(lost) > 0 {
				t.Errorf("%d of %d recorded exchanges are gone, such as %s", len(lost), 2*pairs, lost[0])
			}
		})
	}
}

// A restart starts the counter again, within the same second if it is quick.
func TestQuickRestartKeepsEveryExchange(t *testing.T) {
	dir := t.TempDir()
	const starts = 20
	var tr *Traffic
	for i := range starts {
		var err error
		if tr, err = Open(dir, "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		rq, rs := testViews(t, fmt.Sprint(i))
		tr.recordViews(rq, rs, nil)
		if i < starts-1 {
			tr.Close()
		}
	}
	defer tr.Close()
	if got := len(storedURLs(t, tr)); got != starts {
		t.Errorf("%d of %d exchanges recorded across restarts are left", got, starts)
	}
}

// Raw TCP streams take their ids from the same counter, with milliseconds.
func TestTwoProcessesKeepEveryTCPStream(t *testing.T) {
	a, b := openTwo(t)
	now := time.Now()
	for _, tr := range []*Traffic{a, b} {
		if _, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "ids.test", Port: 22, StartedAt: now, EndedAt: now}, 1024); err != nil {
			t.Errorf("a stream that started in the same millisecond was not recorded: %v", err)
		}
	}
}

// Each of two exchanges that would have had one id keeps its request, trace,
// messages and audit record under an id of its own, so what cites the first
// does not show the second.
func TestClashingIDsKeepTheirOwnData(t *testing.T) {
	a, b := openTwo(t)
	fa := &fakeAuditor{}
	const pairs = 20
	trace := []rewrite.TraceLine{{Phase: rewrite.PhaseRequest, RuleID: 7, Outcome: rewrite.OutcomeApplied}}
	for i := range pairs {
		for name, tr := range map[string]*Traffic{"a": a, "b": b} {
			tr.SetAudit(fa)
			rq, rs := testViews(t, fmt.Sprintf("%s%d", name, i))
			lines := trace
			if name == "b" {
				lines = nil
			}
			tr.recordViews(rq, rs, lines)
			rq, rs = testViews(t, fmt.Sprintf("%s-stream%d", name, i))
			id, err := tr.recordStreamStart(rq, rs, "sse", nil)
			if err != nil {
				t.Fatal(err)
			}
			tr.emitStreamStart(id, rq, rs, "sse", time.Now())
			if !tr.persistStream(&streamState{kind: "sse", id: id}, message(time.Now(), rq.url.Path)) {
				t.Fatal("stream message not recorded")
			}
		}
	}

	audited := map[string]string{}
	for _, ev := range fa.events {
		if ev.Name == "artex.http" {
			id := fmt.Sprint(ev.Attrs["artex.exchange_id"])
			if audited[id] != "" {
				t.Errorf("two audit records name exchange %s", id)
			}
			audited[id] = fmt.Sprint(ev.Attrs["url.full"])
		}
	}
	rows, _, err := a.Page(t.Context(), PageQuery{RespMin: -1, RespMax: -1}, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4*pairs {
		t.Errorf("%d of %d exchanges stored", len(rows), 4*pairs)
	}
	for _, r := range rows {
		path := strings.TrimPrefix(r.URL, "http://ids.test")
		if audited[r.ID] != r.URL {
			t.Errorf("the audit record of %s is for %q, the exchange for %s", r.ID, audited[r.ID], r.URL)
		}
		if req, _, err := a.Get(r.ID); err != nil || !strings.HasPrefix(req, "GET "+path+" ") {
			t.Errorf("request of %s = %q, %v", r.URL, req, err)
		}
		stream := strings.Contains(path, "stream")
		if rewritten, rules, err := a.RewriteInfo(r.ID); err != nil || rewritten != (path[1] == 'a' && !stream) {
			t.Errorf("rewrite trace of %s = %v %v, %v", r.URL, rewritten, rules, err)
		}
		page, err := a.StreamMessagePageByDirection(r.ID, "", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if !stream && len(page.Items) > 0 || stream && (len(page.Items) != 1 || page.Items[0].Payload != path) {
			t.Errorf("messages of %s = %+v", r.URL, page.Items)
		}
	}
	if a.seq.Load()+b.seq.Load() == 4*pairs {
		t.Error("no id clashed, so this test showed nothing")
	}
}

// SQLite's write lock alone keeps ids apart: the recorder goes ahead without the
// store lock when another process holds it for too long.
func TestConcurrentProcessesWithoutTheStoreLock(t *testing.T) {
	a, b := openTwo(t)
	const each = 200
	var wg sync.WaitGroup
	for name, tr := range map[string]*Traffic{"a": a, "b": b} {
		tr.wmu.close()
		tr.wmu.f, tr.wmu.gate = nil, nil
		for w := range 2 {
			wg.Go(func() {
				for i := range each / 2 {
					rq, rs := testViews(t, fmt.Sprintf("%s-%d-%d", name, w, i))
					tr.recordViews(rq, rs, nil)
				}
			})
		}
	}
	wg.Wait()
	if got := len(storedURLs(t, a)); got != 2*each {
		t.Errorf("%d of %d exchanges stored", got, 2*each)
	}
}

// With no free id left, a recording fails and says so. Nothing is overwritten.
// Streams take a start time, so their ids can all be taken whatever the clock.
func TestNoFreeIDOverwritesNothing(t *testing.T) {
	tr := openTestTraffic(t)
	now := time.Now()
	if _, err := tr.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<?)
INSERT INTO raw_tcp_streams(id,host,port,started_at,ended_at,duration_ms) SELECT printf('tcp-%d-%04d',?,i), 'first.test', 22, 0, 0, 0 FROM n`,
		rollingIDs-1, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	record := func() (string, error) {
		return tr.RecordRawTCPStream(RawTCPCapture{Host: "ids.test", Port: 22, StartedAt: now, EndedAt: now}, 1024)
	}
	count := func(host string) (n int) {
		t.Helper()
		if err := tr.db.QueryRow(`SELECT count(*) FROM raw_tcp_streams WHERE host=?`, host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := record(); !errors.Is(err, errNoFreeID) {
		t.Errorf("err = %v, want %v", err, errNoFreeID)
	}
	if got := count("first.test"); got != rollingIDs {
		t.Errorf("%d of %d streams left", got, rollingIDs)
	}

	// The last free id is found wherever the counter stands.
	free := fmt.Sprintf("tcp-%d-%04d", now.UnixMilli(), tr.seq.Load()%rollingIDs)
	if _, err := tr.db.Exec(`DELETE FROM raw_tcp_streams WHERE id=?`, free); err != nil {
		t.Fatal(err)
	}
	if id, err := record(); err != nil || id != free {
		t.Errorf("recorded as %q, %v; want %q", id, err, free)
	}
	if got := count("first.test"); got != rollingIDs-1 {
		t.Errorf("%d of %d streams left", got, rollingIDs-1)
	}
}

// The trigger makes every insert act as if its id were taken.
func TestNoFreeIDIsReported(t *testing.T) {
	tr := openTestTraffic(t)
	if _, err := tr.db.Exec(`CREATE TRIGGER taken BEFORE INSERT ON exchanges BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	logs := captureLogs(t)
	rq, rs := testViews(t, "late")
	tr.recordViews(rq, rs, nil)
	if got := logs.String(); !strings.Contains(got, "failed to record exchange") || !strings.Contains(got, errNoFreeID.Error()) {
		t.Errorf("log = %q", got)
	}
	if len(fa.events) > 0 {
		t.Errorf("audit records of an exchange that is not stored: %v", fa.events)
	}
	if _, err := tr.recordStreamStart(rq, rs, "sse", nil); !errors.Is(err, errNoFreeID) {
		t.Errorf("stream: %v", err)
	}
	if err := tr.RecordExternal(ExternalExchange{Method: http.MethodGet, URL: "http://ids.test/late"}); !errors.Is(err, errNoFreeID) {
		t.Errorf("external: %v", err)
	}
	var bodies int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchange_bodies`).Scan(&bodies); err != nil || bodies != 0 {
		t.Errorf("%d bodies without an exchange, %v", bodies, err)
	}
}
