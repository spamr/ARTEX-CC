package traffic

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func recordScript(tr *Traffic, path string, body []byte) {
	u, _ := url.Parse("http://app.example.com" + path)
	tr.recordViews(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"application/javascript"}}, body: body},
		nil,
	)
}

// BenchmarkRecordScript is how long the proxy holds a response while recording
// a 1 MiB script, with the indexer idle.
func BenchmarkRecordScript(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	body := bytes.Repeat([]byte("function a(b){return b.c+\"x\"};var q=1;"), 1<<20/40)
	for b.Loop() {
		recordScript(tr, "/static/app.js", body)
		b.StopTimer()
		if q := tr.ftsq; q != nil {
			q.wait(b.Context())
		}
		b.StartTimer()
	}
}

// A body search right after recording finds the exchange, though the index is
// written by the background queue.
func TestBodySearchSeesJustRecordedExchange(t *testing.T) {
	tr := openTestTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	for i := range 20 {
		body := bytes.Repeat([]byte("filler text "), 5000)
		if i == 19 {
			body = append(body, "apiKey=AKIAEXAMPLE123"...)
		}
		recordScript(tr, "/static/app.js", body)
	}
	got, err := tr.query("", "", "AKIAEXAMPLE123", 0, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("body search = %d results, %v; want 1", len(got), err)
	}
}

// A queued entry whose exchange was deleted before the worker reached it is
// dropped, so it cannot attach to a later exchange that reuses the rowid.
func TestQueuedIndexSkipsDeletedExchange(t *testing.T) {
	tr := openTestTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	if _, err := tr.db.Exec(`INSERT INTO ex_fts_pending(rowid,id,content) VALUES(4242,'gone','orphan-marker-xyz')`); err != nil {
		t.Fatal(err)
	}
	tr.ftsq.index(ftsJob{rowid: 4242, id: "gone"})
	var indexed, pending int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH '"orphan-marker-xyz"'`).Scan(&indexed); err != nil || indexed != 0 {
		t.Fatalf("orphan index rows = %d, %v; want 0", indexed, err)
	}
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending rows = %d, %v; want 0", pending, err)
	}
}

// An exchange recorded but not yet indexed when the process stops is indexed
// on the next Open instead of staying invisible to body search.
func TestPendingIndexSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tr.ftsq == nil {
		tr.Close()
		t.Skip("no full-text index in this build")
	}
	tr.ftsq.close() // the worker is gone, as after a kill
	recordScript(tr, "/config.js", []byte("var key = 'restart-marker-77';"))
	tr.Close()

	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got, err := tr.query("", "", "restart-marker-77", 0, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("body search after restart = %d results, %v; want 1", len(got), err)
	}
}

// Deleting traffic also drops text still waiting for the indexer, so captured
// requests do not outlive the purge in ex_fts_pending.
func TestDeleteClearsPendingIndexText(t *testing.T) {
	for _, tc := range []struct {
		name string
		del  func(*Traffic) error
	}{
		{"host", func(tr *Traffic) error { _, err := tr.DeleteHost("app.example.com"); return err }},
		{"all", func(tr *Traffic) error { _, _, err := tr.DeleteAll(); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := openTestTraffic(t)
			if tr.ftsq == nil {
				t.Skip("no full-text index in this build")
			}
			tr.ftsq.close() // keep entries pending
			recordScript(tr, "/login", []byte("password=hunter2-pending"))
			var pending int
			if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil || pending != 1 {
				t.Fatalf("pending before delete = %d, %v; want 1", pending, err)
			}
			if err := tc.del(tr); err != nil {
				t.Fatal(err)
			}
			if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil || pending != 0 {
				t.Fatalf("pending after delete = %d, %v; want 0", pending, err)
			}
		})
	}
}

// A reused exchange id gives the replacement a new rowid, so the replaced
// exchange's pending text no longer matches any exchange. DeleteAll still clears it.
func TestDeleteAllClearsPendingTextOfReplacedExchange(t *testing.T) {
	tr := openTestTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	tr.ftsq.close()
	var pending, exchanges int
	for range 5 {
		recordScript(tr, "/login", []byte("password=hunter2-replaced"))
		tr.seq.Add(-1)
		recordScript(tr, "/login", []byte("password=hunter2-replacement"))
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges`).Scan(&exchanges); err != nil {
			t.Fatal(err)
		}
		if exchanges < pending {
			break
		}
	}
	if exchanges >= pending {
		t.Fatalf("no exchange id was reused: %d exchanges, %d pending", exchanges, pending)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending after DeleteAll = %d, %v; want 0", pending, err)
	}
}

// The broad search box does not wait for an indexing backlog; it still matches
// metadata at once.
func TestBroadSearchDoesNotWaitForIndexer(t *testing.T) {
	tr := openTestTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	recordScript(tr, "/static/app.js", []byte("var a=1;"))
	tr.ftsq.wait(t.Context())
	tr.ftsq.mu.Lock()
	tr.ftsq.queued++ // a job the worker never finishes
	tr.ftsq.mu.Unlock()

	start := time.Now()
	rows, _, err := tr.Page(t.Context(), PageQuery{Query: "app.example.com", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("broad search = %d rows, %v; want 1", len(rows), err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("broad search waited %v for the indexer", d)
	}
}
