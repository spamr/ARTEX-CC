package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// liveLogs is captureLogs for a log read while the proxy may still write it.
func liveLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	b := new(lockedBuffer)
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return b
}

// nothingOpen reports whether the proxy tracks no stream any more.
func nothingOpen(tr *Traffic) bool {
	s := tr.proxy.Addons[0].(*sink)
	n := 0
	count := func(any, any) bool { n++; return true }
	s.streams.Range(count)
	s.sockets.Range(count)
	tr.wmu.Lock()
	defer tr.wmu.Unlock()
	return n+len(tr.live) == 0 && unfinishedBytes(tr) == 0
}

func unfinishedBytes(tr *Traffic) int64 {
	m := &tr.proxy.Addons[0].(*sink).unfinished
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func onlyStream(t *testing.T, tr *Traffic) (id string, reqLen, respLen int) {
	t.Helper()
	if err := tr.db.QueryRow(`SELECT id, req_len, resp_len FROM exchanges`).Scan(&id, &reqLen, &respLen); err != nil {
		t.Fatal(err)
	}
	return id, reqLen, respLen
}

func droppedMessages(t *testing.T, tr *Traffic, id string) (messages, size int64) {
	t.Helper()
	var payload []byte
	if err := tr.db.QueryRow(`SELECT payload FROM stream_messages WHERE exchange_id=? AND direction='meta'`, id).Scan(&payload); err != nil {
		t.Fatalf("limit marker: %v", err)
	}
	var m map[string]int64
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatal(err)
	}
	return m["dropped_messages"], m["dropped_bytes"]
}

// A stream ends once, whoever ends it, and retention can then delete it.
func TestEventStreamEnds(t *testing.T) {
	big := "data: " + strings.Repeat("a", 60<<10) + "\n\n"
	for _, tc := range []struct {
		name   string
		serve  func(w io.Writer, flush func(), gone <-chan struct{})
		read   int  // bytes the client reads before it leaves, 0 for all
		events int  // recorded at least
		exact  bool // and at most
	}{
		{"target ends it", func(w io.Writer, _ func(), _ <-chan struct{}) { _, _ = io.WriteString(w, "data: 1\n\ndata: 2") }, 0, 2, true},
		{"empty", func(io.Writer, func(), <-chan struct{}) {}, 0, 0, true},
		{"target resets it", func(w io.Writer, flush func(), _ <-chan struct{}) {
			_, _ = io.WriteString(w, "data: 1\n\n")
			flush()
			panic(http.ErrAbortHandler)
		}, 0, 1, true},
		{"client leaves a silent target", func(w io.Writer, flush func(), gone <-chan struct{}) {
			_, _ = io.WriteString(w, "data: 1\n\n")
			flush()
			<-gone
		}, 9, 1, true},
		{"client leaves while data flows", func(w io.Writer, _ func(), _ <-chan struct{}) {
			for {
				if _, err := io.WriteString(w, big); err != nil {
					return
				}
			}
		}, 1 << 20, 10, false},
	} {
		for _, secure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tls=%v", tc.name, secure), func(t *testing.T) {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					w.(http.Flusher).Flush()
					tc.serve(w, w.(http.Flusher).Flush, r.Context().Done())
				}))
				if secure {
					srv.StartTLS()
				} else {
					srv.Start()
				}
				t.Cleanup(srv.Close)
				tr := startProxy(t)
				client := proxyClient(t, tr)
				client.Transport.(*http.Transport).DisableKeepAlives = false
				t.Cleanup(client.CloseIdleConnections)
				res, err := client.Get(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				if tc.read > 0 {
					_, err = io.CopyN(io.Discard, res.Body, int64(tc.read))
				} else {
					_, _ = io.Copy(io.Discard, res.Body)
				}
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
				id, _, respLen := onlyStream(t, tr)
				_, n, err := tr.StreamMessages(id, 0, 1)
				if err != nil {
					t.Fatal(err)
				}
				if n < tc.events || tc.exact && n > tc.events || (respLen > 0) != (tc.events > 0) {
					t.Errorf("%d events and %d bytes recorded, want %d events", n, respLen, tc.events)
				}
				age(t, tr, id)
				if _, err := tr.db.Exec(`UPDATE stream_messages SET ts=ts-?`, int64(2*pruneAge/time.Second)); err != nil {
					t.Fatal(err)
				}
				if p, err := tr.Prune(t.Context(), time.Now().Add(-pruneAge), cites(), false); err != nil || p.Exchanges != 1 {
					t.Errorf("Prune = %+v, %v; want the ended stream deleted", p, err)
				}
			})
		}
	}
}

// The heap stays flat while a stream is open, whatever its shape, and the
// client gets every byte.
func TestEventStreamMemory(t *testing.T) {
	for _, tc := range []struct {
		name, unit string
		mib        int
	}{
		{"small events", "data:a\n\n", 3},
		{"small CRLF events", "data:a\r\n\r\n", 3},
		{"no end", "data:" + strings.Repeat("a", 1<<10) + "\n", 24},
		{"large events", "data:" + strings.Repeat("a", 2<<20) + "\n\n", 48},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Repeat([]byte(tc.unit), tc.mib<<20/len(tc.unit))
			gone := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write(body)
				w.(http.Flusher).Flush()
				<-gone
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(gone) })
			tr := startProxy(t)
			client := proxyClient(t, tr)
			client.Timeout = 3 * time.Minute
			before := liveHeap()
			res, err := client.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			buf := make([]byte, 64<<10)
			for off := 0; off < len(body); {
				n, err := res.Body.Read(buf[:min(len(buf), len(body)-off)])
				if err != nil || !bytes.Equal(buf[:n], body[off:off+n]) {
					t.Fatalf("byte %d of %d: %v, or changed", off, len(body), err)
				}
				off += n
				if waiting := tr.recorders.waiting.Load(); waiting > 3*sseBacklog {
					t.Fatalf("%d bytes wait to be recorded", waiting)
				}
			}
			waitFor(t, "the recorder has caught up", func() bool { return tr.recorders.waiting.Load() == 0 })
			if grown := liveHeap() - before; grown > 4<<20 {
				t.Errorf("%d MiB sent, heap grew by %.1f MiB", tc.mib, float64(grown)/(1<<20))
			}
			runtime.KeepAlive(body)
		})
	}
}

// dialWS opens a WebSocket through the proxy to a target that runs serve. A
// ws:// one goes through a plain CONNECT tunnel.
func dialWS(t *testing.T, tr *Traffic, secure bool, serve func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	return dialWSAt(t, tr, secure, "127.0.0.1", serve)
}

func dialWSAt(t *testing.T, tr *Traffic, secure bool, host string, serve func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{WriteBufferSize: 32 << 10}).Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer c.Close()
		serve(c)
	}))
	if secure {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	proxyURL, _ := url.Parse("http://" + tr.Addr())
	d := websocket.Dialer{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 10 * time.Second} //nolint:gosec // test target and proxy CA
	c, _, err := d.DialContext(t.Context(), strings.Replace("ws"+strings.TrimPrefix(srv.URL, "http"), "127.0.0.1", host, 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestWebSocketMemory(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			tr := startProxy(t)
			const large, small = 34, 60000
			gone := make(chan struct{})
			t.Cleanup(func() { close(gone) })
			before := liveHeap()
			c := dialWS(t, tr, secure, func(c *websocket.Conn) {
				payload := bytes.Repeat([]byte("a"), maxStreamPayload)
				for range large {
					_ = c.WriteMessage(websocket.TextMessage, payload)
				}
				for range small {
					_ = c.WriteMessage(websocket.BinaryMessage, nil)
				}
				<-gone
			})
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
			for i := range large + small {
				if _, _, err := c.ReadMessage(); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
			}
			if grown := liveHeap() - before; grown > 8<<20 {
				t.Errorf("heap grew by %.1f MiB with the WebSocket open", float64(grown)/(1<<20))
			}
			c.Close()
			waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
			id, _, respLen := onlyStream(t, tr)
			_, stored, err := tr.StreamMessages(id, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			if dropped, _ := droppedMessages(t, tr, id); int64(stored-1)+dropped != large+small || respLen != large*maxStreamPayload {
				t.Errorf("%d messages stored, %d dropped, %d bytes; want %d messages, %d bytes", stored-1, dropped, respLen, large+small, large*maxStreamPayload)
			}
		})
	}
}

// A message under the limit is delivered whole in either direction. One past
// it closes the connection for both sides, and the record says so.
func TestWebSocketMessageLimit(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, fromClient := range []bool{false, true} {
			t.Run(fmt.Sprintf("tls=%v/client=%v", secure, fromClient), func(t *testing.T) {
				logs := liveLogs(t)
				tr := startProxy(t)
				fits := bytes.Repeat([]byte("0123456789abcdef"), (maxWebSocketMessage-1<<20)/16)
				send := func(c *websocket.Conn) {
					_ = c.WriteMessage(websocket.BinaryMessage, fits)
					w, err := c.NextWriter(websocket.TextMessage)
					if err != nil {
						return
					}
					for range 2 * maxWebSocketMessage >> 20 {
						if _, err := w.Write(fits[:1<<20]); err != nil {
							return
						}
					}
				}
				read := func(c *websocket.Conn) error {
					_ = c.SetReadDeadline(time.Now().Add(time.Minute))
					if _, got, err := c.ReadMessage(); err != nil || !bytes.Equal(got, fits) {
						return fmt.Errorf("a message under the limit: %d of %d bytes, %v", len(got), len(fits), err)
					}
					var ne net.Error
					if _, _, err := c.ReadMessage(); err == nil || errors.As(err, &ne) && ne.Timeout() {
						return fmt.Errorf("after a message over the limit: %v, want a closed connection", err)
					}
					return nil
				}
				target := make(chan error, 1)
				c := dialWS(t, tr, secure, func(c *websocket.Conn) {
					if fromClient {
						target <- read(c)
					} else {
						send(c)
						target <- nil
					}
				})
				if fromClient {
					send(c)
				} else if err := read(c); err != nil {
					t.Error(err)
				}
				if err := <-target; err != nil {
					t.Error(err)
				}
				waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
				id, reqLen, respLen := onlyStream(t, tr)
				if n, size := droppedMessages(t, tr, id); n != 1 || size <= maxWebSocketMessage {
					t.Errorf("%d messages and %d bytes dropped, want the one over the limit", n, size)
				}
				if got := max(reqLen, respLen); got <= len(fits)+maxWebSocketMessage {
					t.Errorf("recorded %d bytes, want what was read of both messages", got)
				}
				if !strings.Contains(logs.String(), "closed a WebSocket whose message passed the size limit") || !strings.Contains(logs.String(), "host=127.0.0.1") {
					t.Errorf("no log line names the host: %s", logs)
				}
			})
		}
	}
}

// sendMessage serves one message of size bytes, and leaves it unfinished until
// finish is closed unless that is nil.
func sendMessage(size int, finish <-chan struct{}) func(*websocket.Conn) {
	return func(c *websocket.Conn) {
		w, err := c.NextWriter(websocket.TextMessage)
		if err != nil {
			return
		}
		_, _ = w.Write(make([]byte, size))
		if finish != nil {
			<-finish
		}
		_ = w.Close()
		_, _, _ = c.ReadMessage()
	}
}

func readMessage(c *websocket.Conn) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	_, got, err := c.ReadMessage()
	return len(got), err
}

// What all WebSockets hold of messages not passed on yet has a limit too,
// whether a message has no end or its client does not read it.
func TestWebSocketTotalLimit(t *testing.T) {
	const size = 25 << 20
	for _, whole := range []bool{false, true} {
		t.Run(fmt.Sprintf("whole=%v", whole), func(t *testing.T) {
			logs := liveLogs(t)
			tr := startProxy(t)
			finish := make(chan struct{})
			serve := sendMessage(size, finish)
			if whole {
				serve = sendMessage(size, nil)
			}
			var held []*websocket.Conn
			for i := range 3 {
				held = append(held, dialWS(t, tr, i%2 == 0, serve))
				if i < 2 {
					waitFor(t, "the proxy holds the message", func() bool { return unfinishedBytes(tr) >= int64(i+1)*size })
				}
			}
			waitFor(t, "one WebSocket is closed", func() bool {
				return strings.Contains(logs.String(), "limit_mib=64") && strings.Contains(logs.String(), "limit_for_all_websockets=true")
			})
			close(finish)
			lost := 0
			for _, c := range held {
				if n, err := readMessage(c); err != nil {
					lost++
				} else if n != size {
					t.Errorf("a message of %d bytes", n)
				}
				c.Close()
			}
			if lost != 1 {
				t.Errorf("%d WebSockets lost their message, want 1", lost)
			}
			waitFor(t, "nothing is counted any more", func() bool { return nothingOpen(tr) })
			var markers int
			if err := tr.db.QueryRow(`SELECT count(*) FROM stream_messages WHERE direction='meta'`).Scan(&markers); err != nil || (markers == 1) == whole {
				t.Errorf("%d limit markers, %v; want one only for a message that was not recorded", markers, err)
			}
		})
	}
}

// A target that fills the total loses its own WebSockets, not another host's,
// even when each holds less than the other host's message.
func TestWebSocketTotalLimitSparesOtherHosts(t *testing.T) {
	logs := liveLogs(t)
	tr := startProxy(t)
	const size = 1400 << 10
	finish := make(chan struct{})
	var held []*websocket.Conn
	for range maxUnfinishedMessages / size {
		held = append(held, dialWSAt(t, tr, true, "localhost", sendMessage(size, finish)))
	}
	waitFor(t, "the total is nearly full", func() bool { return unfinishedBytes(tr) > maxUnfinishedMessages-2*size })
	for i := range 3 {
		c := dialWS(t, tr, true, sendMessage(4<<20, nil))
		if n, err := readMessage(c); err != nil || n != 4<<20 {
			t.Errorf("message %d of another host: %d bytes, %v", i, n, err)
		}
		c.Close()
	}
	waitFor(t, "the host that is closed is logged", func() bool { return strings.Contains(logs.String(), "host=localhost") })
	if strings.Contains(logs.String(), "host=127.0.0.1") {
		t.Errorf("a WebSocket of the other host was closed: %s", logs)
	}
	close(finish)
	for _, c := range held {
		c.Close()
	}
	waitFor(t, "nothing is counted any more", func() bool { return nothingOpen(tr) })
}

func TestSiteOf(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"a.b.example.com":              "example.com",
		"Example.COM":                  "example.com",
		"example.co.uk":                "example.co.uk",
		"localhost":                    "localhost",
		"192.0.2.7":                    "192.0.2.7",
		"2001:db8:1:2::1":              "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:1:2:3":      "2001:db8:1:2::/64",
		"2001:db8:1:3::1":              "2001:db8:1:3::/64",
		"fe80::1%eth0":                 "fe80::/64",
		"::ffff:192.0.2.7":             "::ffff:192.0.2.7",
		strings.Repeat("a", 70) + ".x": strings.Repeat("a", 70) + ".x",
	} {
		if got := siteOf(host); got != want {
			t.Errorf("siteOf(%s) = %s, want %s", host, got, want)
		}
	}
}

// A connection that was ended for the total does not count what it still reads.
func TestEndedMeterStopsCounting(t *testing.T) {
	t.Parallel()
	all := new(messageMeters)
	cut := 0
	meters := make([]*messageMeter, 3)
	for i := range meters {
		meters[i] = &messageMeter{all: all, site: "example.com", cut: func() { cut++ }}
		meters[i].set(true)
	}
	const part = 24 << 20
	if !meters[0].add(part+1) || !meters[1].add(part) || !meters[2].add(part) {
		t.Fatal("a connection that is not the largest was ended")
	}
	if meters[0].add(100) || meters[0].add(maxWebSocketMessage) || cut != 1 || all.held != 2*part {
		t.Errorf("cut %d connections, %d bytes held, want 1 and %d", cut, all.held, 2*part)
	}
	for _, m := range meters {
		m.set(false)
	}
	if all.held != 0 || len(all.on) != 0 {
		t.Errorf("%d bytes and %d meters left", all.held, len(all.on))
	}
}

// Messages of a WebSocket the proxy does not record are released too.
func TestUnrecordedWebSocketReleased(t *testing.T) {
	tr := openTestTraffic(t)
	s := &sink{t: tr}
	u := &url.URL{Scheme: "http", Host: "api.anthropic.com"}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}, WebSocket: &mproxy.WebSocketData{}}
	s.WebSocketStart(f)
	f.WebSocket.Messages = append(f.WebSocket.Messages, &mproxy.WebSocketMessage{Type: wsText, Content: []byte("a")})
	s.WebSocketMessage(f)
	if n := len(f.WebSocket.Messages); n != 0 {
		t.Errorf("%d messages held", n)
	}
	s.WebSocketEnd(f)
	if !nothingOpen(&Traffic{proxy: &mproxy.Proxy{Addons: []mproxy.Addon{s}}}) {
		t.Error("the WebSocket is still tracked after its end")
	}
}

// An Anthropic stream is recorded once, also when it arrives in one piece with
// its end, and a body over the limit is marked as cut.
func TestAnthropicStreamRecordedOnce(t *testing.T) {
	event := "event: content_block_delta\ndata: {\"d\":\"" + strings.Repeat("a", 1<<20) + "\"}\n\n"
	for _, n := range []int{1, 34} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			if n == 1 {
				_, _ = io.WriteString(w, "data: {}\n\n")
				return
			}
			for range n {
				_, _ = io.WriteString(w, event)
			}
		}))
		t.Cleanup(srv.Close)
		tr, data, log := anthropicSetup(t, strings.TrimPrefix(srv.URL, "https://"), true)
		t.Cleanup(func() { closeAudit(t, tr, log) })
		client := proxyClient(t, tr)
		client.Timeout = time.Minute
		res, err := client.Do(anthropicRequest(t, srv.URL, true))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		tr.recorders.wg.Wait()
		_ = tr.Close()
		raw, err := os.ReadFile(filepath.Join(data, "traffic-anthropic", time.Now().UTC().Format(time.DateOnly)+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		var line storedAnthropic
		if err := json.Unmarshal(raw, &line); err != nil {
			t.Fatalf("want one record: %v", err)
		}
		if want := min(int(got), maxStreamBytes); len(line.ResponseBody) != want || line.ResponseBodyTruncated != (int(got) > want) {
			t.Errorf("%d bytes sent: %d kept, truncated %v; want %d", got, len(line.ResponseBody), line.ResponseBodyTruncated, want)
		}
		if size := line.Attrs["http.response.body.size"]; size != float64(got-int64(2*n)) {
			t.Errorf("recorded size %v of %d bytes in %d events", size, got, n)
		}
	}
}

// TestLibMutexFound is the upgrade guard for libMutex.
func TestLibMutexFound(t *testing.T) {
	if libMutex(&mproxy.WebSocketData{}) == nil {
		t.Error("go-mitmproxy's WebSocketData has no mu field")
	}
}

type readerProbe struct {
	mproxy.BaseAddon
	client, sse chan bool
}

func (p *readerProbe) ClientConnected(cc *mproxy.ClientConn) {
	p.client <- libBufio(cc.Conn, "r") != nil
}

func (p *readerProbe) StreamResponseModifier(_ *mproxy.Flow, in io.Reader) io.Reader {
	p.sse <- libBufio(in, "reader") != nil
	return in
}

// TestLibReadersFound is the upgrade guard for libBufio, which reaches
// unexported go-mitmproxy fields.
func TestLibReadersFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
	}))
	t.Cleanup(srv.Close)
	p, err := mproxy.NewProxy(&mproxy.Options{CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	probe := &readerProbe{client: make(chan bool, 1), sse: make(chan bool, 1)}
	p.AddAddon(probe)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(ln) }()
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
	res, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: ln.Addr().String()}), DisableKeepAlives: true}}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !<-probe.client {
		t.Error("go-mitmproxy's client connection has no r field")
	}
	if !<-probe.sse {
		t.Error("go-mitmproxy's event stream reader has no reader field")
	}
}
