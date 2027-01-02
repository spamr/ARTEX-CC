package traffic

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
)

// replayTarget answers each path in its own way and notes the requests that
// reached it with the internal replay header, and those a rule rewrote.
type replayTarget struct {
	mu     sync.Mutex
	leaked []string
	ruled  map[string]bool // by URL
	plain  *httptest.Server
	secure *httptest.Server
}

func newReplayTarget(t *testing.T) *replayTarget {
	t.Helper()
	rt := &replayTarget{ruled: map[string]bool{}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		rt.mu.Lock()
		rt.ruled[r.URL.RequestURI()] = r.Header.Get("X-Rule") != ""
		if r.Header.Get(replayNonceHeader) != "" {
			rt.leaked = append(rt.leaked, r.URL.Path)
		}
		rt.mu.Unlock()
		switch r.URL.Path {
		case "/events", "/cut-events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			if r.URL.Path == "/cut-events" {
				panic(http.ErrAbortHandler)
			}
		case "/many-events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, strings.Repeat("data: x\n\n", 300))
		case "/long-events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, strings.Repeat("data: "+strings.Repeat("x", 1000)+"\n\n", maxReplayResponse/1000))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/idle-events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/bad-location":
			w.Header().Set("Location", "http://[::1")
			w.WriteHeader(http.StatusFound)
		case "/large":
			_, _ = w.Write(make([]byte, libraryStreamBody))
		case "/broken":
			rawAnswer(w, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
		case "/bad-gateway":
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = io.WriteString(w, "ok")
		}
	})
	rt.plain, rt.secure = httptest.NewServer(h), httptest.NewTLSServer(h)
	t.Cleanup(rt.plain.Close)
	t.Cleanup(rt.secure.Close)
	return rt
}

// recordedAs returns the URL exchange id was recorded with.
func recordedAs(t *testing.T, tr *Traffic, id string) (u string) {
	t.Helper()
	if err := tr.db.QueryRow(`SELECT url FROM exchanges WHERE id=?`, id).Scan(&u); err != nil {
		t.Fatalf("exchange %q: %v", id, err)
	}
	return u
}

// A replay returns the id of the exchange it was recorded as, and no id when
// nothing was recorded. No target sees the internal header.
func TestReplayReturnsItsExchange(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	tr.SetRewriteRules(rewrite.Compile([]rewrite.Rule{
		{ID: 1, Name: "req", Enabled: true, Phase: rewrite.PhaseRequest, Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "X-Rule", Value: "1"}}},
		{ID: 2, Name: "resp", Enabled: true, Phase: rewrite.PhaseResponse, Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "Content-Type", Value: "text/plain"}}},
	}, rewrite.Options{}))

	for _, c := range []struct {
		name     string
		path     string
		body     int
		status   int
		recorded bool
	}{
		{"answered", "/a", 0, 200, true},
		{"the target's own 502", "/bad-gateway", 0, 502, true},
		{"event stream", "/events", 0, 200, true},
		{"answer too large to record", "/large", 0, 200, false},
		{"request too large to record", "/upload", libraryStreamBody, 200, false},
		{"failed answer", "/broken", 0, 502, false},
	} {
		for _, srv := range []*httptest.Server{rt.plain, rt.secure} {
			for _, applyRules := range []bool{false, true} {
				name := fmt.Sprintf("%s, %s, rules %v", c.name, srv.URL[:5], applyRules)
				target := fmt.Sprintf("%s%s?rules=%v", srv.URL, c.path, applyRules)
				res, err := tr.Replay(context.Background(), ReplayRequest{Method: "POST", URL: target, Body: make([]byte, c.body), ApplyRules: applyRules})
				if err != nil || res.Status != c.status {
					t.Errorf("%s: status %d, %v; want %d", name, res.Status, err, c.status)
					continue
				}
				rt.mu.Lock()
				ruled, arrived := rt.ruled[strings.TrimPrefix(target, srv.URL)]
				rt.mu.Unlock()
				// No rule sees a request that is too large to hold.
				if want := applyRules && c.body == 0; !arrived || ruled != want {
					t.Errorf("%s: request rule applied %v, arrived %v; want it applied %v", name, ruled, arrived, want)
				}
				if !c.recorded {
					if res.ExchangeID != "" {
						t.Errorf("%s: exchange %q, want none", name, res.ExchangeID)
					}
					continue
				}
				if got := recordedAs(t, tr, res.ExchangeID); got != target {
					t.Errorf("%s: exchange %s is %s, want %s", name, res.ExchangeID, got, target)
				}
				if rewritten, _, err := tr.RewriteInfo(res.ExchangeID); err != nil || rewritten != applyRules {
					t.Errorf("%s: rewritten %v, %v", name, rewritten, err)
				}
			}
		}
	}
	if len(rt.leaked) > 0 {
		t.Errorf("the target got %s with %v", replayNonceHeader, rt.leaked)
	}
}

// An answer that was recorded but fails on the client is an error that names
// its exchange.
func TestFailedReplayNamesItsExchange(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	for _, target := range []string{rt.secure.URL + "/cut-events", rt.plain.URL + "/bad-location", rt.plain.URL + "/idle-events"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := tr.Replay(ctx, ReplayRequest{Method: "GET", URL: target})
		cancel()
		if err == nil {
			t.Errorf("%s: no error", target)
			continue
		}
		var id string
		if qerr := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url=?`, target).Scan(&id); qerr != nil {
			t.Fatal(target, qerr)
		}
		if !strings.Contains(err.Error(), "recorded as exchange "+id+":") {
			t.Errorf("err = %v, want it to name exchange %s", err, id)
		}
	}
}

// When a replayed event stream ends, its exchange already has every event.
func TestReplayedStreamIsWhole(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	for i := range 10 {
		res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: rt.plain.URL + "/many-events"})
		if err != nil {
			t.Fatal(err)
		}
		if n, _, err := tr.StreamInfo(res.ExchangeID); err != nil || n != 300 {
			t.Errorf("replay %d: exchange %q has %d events, %v; want 300", i, res.ExchangeID, n, err)
		}
		if res.RecordPending {
			t.Errorf("replay %d: events pending, want the end of the recording seen", i)
		}
	}
}

// An event stream cut at the reply limit goes on being recorded.
func TestReplayedStreamIsCut(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: rt.plain.URL + "/long-events"})
	if err != nil || !res.Truncated || res.ExchangeID == "" || !res.RecordPending {
		t.Errorf("truncated %v, exchange %q, pending %v, %v; want all three", res.Truncated, res.ExchangeID, res.RecordPending, err)
	}
}

// A busy store holds a replay back only for so long, and a recording that is
// late is not taken for none.
func TestReplayFlightWaits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	late := newReplayFlight(false)
	late.wait = 10 * time.Millisecond
	late.stream.Store(true)
	if id, pending := late.exchange(ctx, true); id != "" || !pending {
		t.Errorf("not recorded yet: %q, pending %v", id, pending)
	}
	late.recorded("7")
	if id, pending := late.exchange(ctx, false); id != "7" || !pending {
		t.Errorf("part of a stream that goes on: %q, pending %v; want 7, pending", id, pending)
	}
	late.recorded("7")
	if id, pending := late.exchange(ctx, true); id != "7" || !pending {
		t.Errorf("events still coming: %q, pending %v; want 7, pending", id, pending)
	}
	late.recorded("7")
	late.finished()
	if id, pending := late.exchange(ctx, true); id != "7" || pending {
		t.Errorf("whole stream: %q, pending %v; want 7", id, pending)
	}
	late.recorded("7")
	if id, pending := late.exchange(ctx, false); id != "7" || pending {
		t.Errorf("part of a stream: %q, pending %v; want 7", id, pending)
	}
	failed := newReplayFlight(false)
	failed.stream.Store(true)
	failed.recorded("")
	if id, pending := failed.exchange(ctx, true); id != "" || pending {
		t.Errorf("failed write: %q, pending %v; want none", id, pending)
	}
	if id, pending := newReplayFlight(false).exchange(ctx, true); id != "" || pending {
		t.Errorf("no stream: %q, pending %v; want none", id, pending)
	}
}

// A replay that gets an event stream while serve stops fails at once: nothing
// records it any more.
func TestReplayWhileStopping(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	tr.recorders.finish(time.Now())
	start := time.Now()
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: rt.plain.URL + "/events"})
	if took := time.Since(start); res.ExchangeID != "" || took > replayStreamWait/2 {
		t.Errorf("exchange %q, %v after %v; want none, at once", res.ExchangeID, err, took)
	}
}

// Replays to an Anthropic host have no exchange in the target store, and
// neither they nor a WebSocket upgrade pass the internal header on.
func TestReplayHeaderNeverLeaves(t *testing.T) {
	rt := newReplayTarget(t)
	api := httptest.NewTLSServer(rt.secure.Config.Handler)
	t.Cleanup(api.Close)
	tr, _, log := anthropicSetup(t, strings.TrimPrefix(api.URL, "https://"), false)
	defer closeAudit(t, tr, log)
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: api.URL + "/a"})
	if err != nil || res.Status != 200 || res.ExchangeID != "" || res.RecordPending {
		t.Errorf("Anthropic host: %d, exchange %q, pending %v, %v; want 200 and none", res.Status, res.ExchangeID, res.RecordPending, err)
	}
	status, _ := rawProxyRequest(t, tr, "GET "+rt.plain.URL+"/ws HTTP/1.1\r\nHost: "+strings.TrimPrefix(rt.plain.URL, "http://")+
		"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+replayNonceHeader+": forged\r\n\r\n")
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, ok := rt.ruled["/ws"]; !ok {
		t.Errorf("the upgrade did not reach the target: %d", status)
	}
	if len(rt.leaked) > 0 {
		t.Errorf("header sent on with %v", rt.leaked)
	}
}

// Replays of one URL at the same time, amid other traffic to it, each get
// their own exchange.
func TestReplaysAtOnceGetTheirOwnExchange(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	client := proxyClient(t, tr)
	var wg sync.WaitGroup
	var ids sync.Map
	for i := range 40 {
		path := "/a"
		if i%4 == 0 {
			path = "/events"
		}
		wg.Go(func() {
			if res, err := client.Get(fmt.Sprintf("%s%s?other=%d", rt.plain.URL, path, i)); err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
		})
		wg.Go(func() {
			target := fmt.Sprintf("%s%s?replay=%d", rt.plain.URL, path, i)
			res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: target})
			if err != nil {
				t.Errorf("replay %d: %v", i, err)
				return
			}
			ids.Store(res.ExchangeID, target)
		})
	}
	wg.Wait()
	n := 0
	ids.Range(func(id, target any) bool {
		n++
		if got := recordedAs(t, tr, id.(string)); got != target {
			t.Errorf("exchange %s is %s, want %s", id, got, target)
		}
		return true
	})
	if n != 40 {
		t.Errorf("%d different ids for 40 replays", n)
	}
}

// What the proxy answers itself is not the target's answer and has no exchange.
func TestReplayTheProxyRefuses(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	tr.SetScope(scopeOf("in.example"))
	tr.SetEgressPolicy(EgressBlock, nil)
	res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: rt.plain.URL + "/a"})
	if err != nil || res.Status != http.StatusForbidden || res.ExchangeID != "" {
		t.Errorf("got %d, exchange %q, %v; want 403 and no exchange", res.Status, res.ExchangeID, err)
	}
}

// A write that fails leaves no id, and does not hold the answer back.
func TestReplayThatCannotBeRecorded(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	if _, err := tr.db.Exec(`CREATE TRIGGER full BEFORE INSERT ON exchanges BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/a", "/events"} {
		ctx, cancel := context.WithTimeout(context.Background(), replayStreamWait/2)
		res, err := tr.Replay(ctx, ReplayRequest{Method: "GET", URL: rt.plain.URL + path})
		if err != nil || res.Status != 200 || res.ExchangeID != "" || res.RecordPending || ctx.Err() != nil {
			t.Errorf("%s: got %d, exchange %q, %v, %v; want 200 and no exchange, at once", path, res.Status, res.ExchangeID, err, ctx.Err())
		}
		cancel()
	}
}

// A header with the replay header's name that no replay sent is dropped, and
// the request is recorded with the rules applied, like any other.
func TestForgedReplayHeader(t *testing.T) {
	rt := newReplayTarget(t)
	tr := startProxy(t)
	tr.SetRewriteRules(rewrite.Compile([]rewrite.Rule{{ID: 1, Name: "req", Enabled: true, Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "X-Rule", Value: "1"}}}}, rewrite.Options{}))
	req, _ := http.NewRequest(http.MethodGet, rt.plain.URL+"/a", nil)
	req.Header.Set(replayNonceHeader, "forged")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if rewritten, _, _ := tr.RewriteInfo(id); !rewritten || len(rt.leaked) > 0 {
		t.Errorf("rewritten %v, header sent on %v; want the rule applied and the header dropped", rewritten, rt.leaked)
	}
}
