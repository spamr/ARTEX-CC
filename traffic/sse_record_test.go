package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// steppedStream opens an event stream through a new proxy to a target that
// sends each part once step yields.
func steppedStream(t *testing.T, parts ...string) (tr *Traffic, body io.Reader, step chan struct{}) {
	t.Helper()
	step = make(chan struct{}, len(parts))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, p := range parts {
			<-step
			_, _ = io.WriteString(w, p)
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(srv.Close)
	tr = startProxy(t)
	step <- struct{}{}
	res, err := proxyClient(t, tr).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	got := make([]byte, len(parts[0]))
	if _, err := io.ReadFull(res.Body, got); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first event is recorded", func() bool { return storedMessages(t, tr) == 1 })
	return tr, res.Body, step
}

func storedMessages(t *testing.T, tr *Traffic) (n int) {
	t.Helper()
	if err := tr.db.QueryRow(`SELECT count(*) FROM stream_messages WHERE direction<>'meta' AND (kind<>0 OR event<>'')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// While the store is busy, the client gets the head, every byte and the end of
// an event stream, and the recording catches up afterwards.
func TestEventStreamDoesNotWaitForTheStore(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		events     int
	}{
		{"empty", "", 0},
		{"one event", "data: 1\n\n", 1},
		{"unfinished", "data: 1\n\ndata: 2", 2},
		{"many events", strings.Repeat("data: "+strings.Repeat("a", 1000)+"\n\n", 900), 900},
	} {
		for _, kind := range []string{"http", "https", "h2", "anthropic"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, tc.body)
				}))
				srv.EnableHTTP2 = kind == "h2"
				if kind == "http" {
					srv.Start()
				} else {
					srv.StartTLS()
				}
				t.Cleanup(srv.Close)
				var tr *Traffic
				var data string
				if kind == "anthropic" {
					a, d, log := anthropicSetup(t, strings.TrimPrefix(srv.URL, "https://"), true)
					t.Cleanup(func() { closeAudit(t, a, log) })
					tr, data = a, d
				} else {
					tr = startProxy(t)
				}
				client := proxyClient(t, tr)
				client.Transport.(*http.Transport).DisableKeepAlives = false
				t.Cleanup(client.CloseIdleConnections)

				tr.wmu.Lock()
				if kind == "anthropic" {
					tr.anthropic.Load().mu.Lock()
				}
				unlock := func() {
					tr.wmu.Unlock()
					if kind == "anthropic" {
						tr.anthropic.Load().mu.Unlock()
					}
				}
				res, err := client.Get(srv.URL)
				if err != nil {
					unlock()
					t.Fatal(err)
				}
				got, err := io.ReadAll(res.Body)
				res.Body.Close()
				unlock()
				if err != nil || string(got) != tc.body || res.Header.Get("Content-Type") != "text/event-stream" {
					t.Fatalf("got %d of %d bytes, %v, %v", len(got), len(tc.body), res.Header, err)
				}
				if kind == "anthropic" {
					tr.recorders.wg.Wait()
					_ = tr.Close()
					if tc.events > 0 && len(storeLines(t, data)) != 1 {
						t.Error("the exchange is not recorded once")
					}
					return
				}
				waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) && storedMessages(t, tr) == tc.events })
			})
		}
	}
}

// An event stream without a byte reaches a TLS client also when the target
// closes its connection with it, and the record has the head as the target
// sent it.
func TestEmptyEventStreamOverTLS(t *testing.T) {
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	conf := &tls.Config{Certificates: cert.TLS.Certificates} //nolint:gosec // test target
	cert.Close()
	target := serveConns(t, func(c net.Conn) {
		tc := tls.Server(c, conf)
		if req, err := http.ReadRequest(bufio.NewReader(tc)); err != nil {
			t.Errorf("target: %v", err)
		} else {
			_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Path: "+req.URL.Path+"\r\n\r\n")
		}
		_ = tc.Close()
	})
	tr := startProxy(t)
	client := proxyClient(t, tr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	for i := range 40 {
		path := fmt.Sprintf("/%d", i)
		res, err := client.Get("https://" + target + path)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || len(body) != 0 || res.Header.Get("X-Path") != path {
			t.Fatalf("request %d: %q, %v, %v", i, body, res.Header, err)
		}
	}
	waitFor(t, "the streams have ended", func() bool { return nothingOpen(tr) })
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE resp_head LIKE '%X-Path%' AND resp_head NOT LIKE '%Connection:%'`).Scan(&n); err != nil || n != 40 {
		t.Errorf("%d heads recorded as sent, %v", n, err)
	}
}

// A backlog that is full holds the stream until the store is free again, and
// one whose recorder is gone never does.
func TestEventStreamBacklog(t *testing.T) {
	body := strings.Repeat("data: "+strings.Repeat("a", 1000)+"\n\n", 4*sseBacklog/1000)
	r := newSSETap(new(recorders))
	r.body = strings.NewReader(body)
	flow, read := make(chan struct{}), make(chan int, 1)
	go func() {
		got, _ := io.ReadAll(r)
		read <- len(got)
		close(flow)
	}()
	select {
	case <-read:
		t.Fatal("the backlog has no limit")
	case <-time.After(200 * time.Millisecond):
	}
	r.mu.Lock()
	held := len(r.backlog)
	r.mu.Unlock()
	if held < sseBacklog || held > 2*sseBacklog {
		t.Errorf("%d bytes in the backlog", held)
	}
	var fed bytes.Buffer
	r.record(flow, nil, func(p []byte) { fed.Write(p) })
	if fed.String() != body || <-read != len(body) || r.all.waiting.Load() != 0 {
		t.Errorf("recorded %d of %d bytes, %d waiting", fed.Len(), len(body), r.all.waiting.Load())
	}

	r = newSSETap(new(recorders))
	r.body = strings.NewReader(body)
	r.stop()
	if got, err := io.ReadAll(r); err != nil || string(got) != body {
		t.Errorf("read %d of %d bytes with the recorder gone: %v", len(got), len(body), err)
	}
}

// An event that cannot be written is the only one lost, also when others
// arrive with it.
func TestFailedWriteLosesOneMessage(t *testing.T) {
	tr, body, step := steppedStream(t, "data: 1\n\n", "data: 2\n\ndata: 3\n\ndata: 4\n\n")
	if _, err := tr.db.Exec(`CREATE TRIGGER no2 BEFORE INSERT ON stream_messages WHEN NEW.payload=CAST('2' AS BLOB) BEGIN SELECT RAISE(ABORT,'no 2'); END`); err != nil {
		t.Fatal(err)
	}
	step <- struct{}{}
	if rest, err := io.ReadAll(body); err != nil || string(rest) != "data: 2\n\ndata: 3\n\ndata: 4\n\n" {
		t.Errorf("the client got %q, %v", rest, err)
	}
	waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
	var got string
	if err := tr.db.QueryRow(`SELECT group_concat(seq||':'||CAST(payload AS TEXT)) FROM (SELECT * FROM stream_messages ORDER BY seq)`).Scan(&got); err != nil || got != "1:1,3:3,4:4" {
		t.Errorf("stored %q, %v", got, err)
	}
}

// What an event stream stores is limited, whichever field it is in.
func TestEventNamesAndIDsAreLimited(t *testing.T) {
	long := strings.Repeat("e", 100<<10)
	tr, body, step := steppedStream(t, "event: "+long+"\nid: "+long+"\ndata: 1\n\n", "data: 2\n\n")
	step <- struct{}{}
	if _, err := io.Copy(io.Discard, body); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
	var event, id, truncated int
	if err := tr.db.QueryRow(`SELECT length(event), length(event_id), truncated FROM stream_messages WHERE event<>'' ORDER BY seq LIMIT 1`).Scan(&event, &id, &truncated); err != nil {
		t.Fatal(err)
	}
	if event != maxStreamName || id != maxStreamName || truncated != 1 {
		t.Errorf("stored a name of %d and an id of %d bytes, truncated %d", event, id, truncated)
	}
}

// A panic in the recorder costs the recording, not the stream or the process.
func TestEventStreamRecorderPanic(t *testing.T) {
	tr, body, step := steppedStream(t, "data: 1\n\n", "data: 2\n\n", "data: 3\n\n")
	tr.proxy.Addons[0].(*sink).streams.Range(func(_, v any) bool {
		st := v.(*streamState)
		st.mu.Lock()
		defer st.mu.Unlock()
		st.parser = nil
		return true
	})
	logs := liveLogs(t)
	step <- struct{}{}
	step <- struct{}{}
	if rest, err := io.ReadAll(body); err != nil || string(rest) != "data: 2\n\ndata: 3\n\n" {
		t.Errorf("the client got %q, %v", rest, err)
	}
	waitFor(t, "the panic is logged and the stream dropped", func() bool {
		return strings.Contains(logs.String(), "recording an event stream panicked") && nothingOpen(tr)
	})
}

// countedStream serves an endless event stream of numbered events.
func countedStream(t *testing.T, secure bool) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: %d %s\n\n", i, strings.Repeat("a", 500)); err != nil || r.Context().Err() != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	if secure {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.URL
}

// What a client gets of an event stream is recorded up to the end of a stop,
// which ends the stream.
func TestStopRecordsWhatClientsGot(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			logs := liveLogs(t)
			target := countedStream(t, secure)
			tr := startProxy(t)
			const clients = 3
			got := make(chan int, clients)
			for range clients {
				res, err := proxyClient(t, tr).Get(target)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					body, _ := io.ReadAll(res.Body)
					res.Body.Close()
					got <- strings.Count(string(body), "\n\n")
				}()
			}
			waitFor(t, "events are recorded", func() bool { return storedMessages(t, tr) > 60 })
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			start := time.Now()
			_ = tr.Shutdown(ctx)
			dir := tr.dir
			_ = tr.Close()
			if d := time.Since(start); d > 3500*time.Millisecond {
				t.Errorf("the stop took %v of 3 s", d)
			}
			events := 0
			for range clients {
				select {
				case n := <-got:
					events += n
				case <-time.After(5 * time.Second):
					t.Fatal("a client's stream is still open")
				}
			}
			store, err := OpenStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if n := storedMessages(t, store); n < events {
				t.Errorf("%d events stored, the clients got %d", n, events)
			}
			var gaps, unsized int
			if err := store.db.QueryRow(`SELECT (SELECT count(*) FROM stream_messages m WHERE seq > 1 AND NOT EXISTS (SELECT 1 FROM stream_messages p WHERE p.exchange_id=m.exchange_id AND p.seq=m.seq-1)), (SELECT count(*) FROM exchanges WHERE resp_len=0)`).Scan(&gaps, &unsized); err != nil || gaps+unsized != 0 {
				t.Errorf("%d gaps, %d exchanges without a size, %v", gaps, unsized, err)
			}
			if strings.Contains(logs.String(), "not_recorded") {
				t.Errorf("a loss is logged: %s", logs)
			}
			if tr.recorders.start(nil, nil, func() { t.Error("a recorder started after Close") }) {
				t.Error("start reports success after Close")
			}
		})
	}
}

// What the recorders have no time left for at a stop is counted, in the log and
// in the record.
func TestStopMarksWhatIsNotRecorded(t *testing.T) {
	logs := liveLogs(t)
	tr, body, step := steppedStream(t, "data: 1\n\n", "data: 2\n\ndata: 3\n\n")
	tr.wmu.Lock()
	step <- struct{}{}
	rest := make([]byte, 18)
	if _, err := io.ReadFull(body, rest); err != nil {
		tr.wmu.Unlock()
		t.Fatal(err)
	}
	waitFor(t, "the events wait to be recorded", func() bool { return tr.recorders.waiting.Load() == 18 })
	time.Sleep(50 * time.Millisecond) // the recorder waits for the store with them
	tr.recorders.finish(time.Now())
	tr.wmu.Unlock()
	waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
	id, _, respLen := onlyStream(t, tr)
	stored := storedMessages(t, tr)
	dropped := int64(0)
	if stored < 3 {
		dropped, _ = droppedMessages(t, tr, id)
	}
	if int64(stored)+dropped != 3 || respLen != 27 {
		t.Errorf("%d events stored and %d counted as dropped of 3, resp_len %d", stored, dropped, respLen)
	}
	_ = tr.Close()
	if (dropped > 0) != strings.Contains(logs.String(), "not_recorded=18") {
		t.Errorf("%d dropped, log: %s", dropped, logs)
	}
}

// A stop with the index locked by another process gives up on the event
// streams after a fixed time, however many wait, and says how much is lost.
func TestStopWithTheIndexLocked(t *testing.T) {
	event := "data: " + strings.Repeat("a", 3000) + "\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for {
			if _, err := io.WriteString(w, event); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	for _, grace := range []time.Duration{0, 4 * time.Second} { // of Shutdown
		t.Run(grace.String(), func(t *testing.T) {
			logs := liveLogs(t)
			tr := startProxy(t)
			for range 4 {
				res, err := proxyClient(t, tr).Get(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { res.Body.Close() })
				go func() { _, _ = io.Copy(io.Discard, res.Body) }()
			}
			waitFor(t, "events are recorded", func() bool { return storedMessages(t, tr) > 10 })
			other, err := sql.Open("sqlite", filepath.Join(tr.dir, "_index", "index.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
			conn, err := other.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.ExecContext(t.Context(), `PRAGMA busy_timeout=20000; BEGIN IMMEDIATE`); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			start, limit := time.Now(), recorderGrace
			if grace > 0 {
				ctx, cancel := context.WithTimeout(t.Context(), grace)
				defer cancel()
				_ = tr.Shutdown(ctx)
				limit = grace
			}
			_ = tr.Close()
			if d := time.Since(start); d > limit+1500*time.Millisecond {
				t.Errorf("the stop took %v, want about %v", d, limit)
			}
			if n := strings.Count(logs.String(), "stopped before the open event streams were recorded in full"); n != 1 {
				t.Errorf("%d log lines about what was not recorded: %s", n, logs)
			}
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
			conn.Close()
		})
	}
}

// Nothing is stored for a stream once it has ended.
func TestNothingStoredAfterTheEnd(t *testing.T) {
	tr := openTestTraffic(t)
	s := &sink{t: tr}
	st := startTestStream(t, tr)
	f := &mproxy.Flow{WebSocket: &mproxy.WebSocketData{}}
	s.streams.Store(f, st)
	tr.persistStream(st, message(time.Now(), "in time"))
	s.WebSocketEnd(f)
	tr.persistStream(st, message(time.Now(), "late"))
	if n := storedMessages(t, tr); n != 1 {
		t.Errorf("%d messages stored, want the one before the end", n)
	}
}

// Nothing is kept of a client connection once it has closed.
func TestClientConnectionsForgotten(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	tr := startProxy(t)
	open := func() (n int) {
		tr.proxy.Addons[0].(*sink).clients.Range(func(any, any) bool { n++; return true })
		return n
	}
	client := proxyClient(t, tr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	res, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if open() == 0 {
		t.Error("the open connection is not known")
	}
	client.CloseIdleConnections()
	waitFor(t, fmt.Sprintf("%d connections are forgotten", open()), func() bool { return open() == 0 })
}

// What a target sends as an event stream is recorded also when it is none.
func TestMislabeledEventStreamIsRecorded(t *testing.T) {
	const page = "<html>\n<!-- secret -->\nhello: world\n</html>"
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, page)
	}))
	t.Cleanup(target.Close)
	tr := startProxy(t)
	client := proxyClient(t, tr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	t.Cleanup(client.CloseIdleConnections)
	res, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got, err := io.ReadAll(res.Body); err != nil || string(got) != page {
		t.Fatalf("got %q, %v", got, err)
	}
	waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
	row := pageAll(t, tr, PageQuery{})[0]
	msgs, err := tr.StreamMessagePageByDirection(row.ID, "", 0, 10)
	if err != nil || len(msgs.Items) != 1 || msgs.Items[0].Payload != page || msgs.Items[0].Event != "" || row.RespLen != len(page) {
		t.Errorf("recorded %d bytes and %+v, %v", row.RespLen, msgs.Items, err)
	}
}
