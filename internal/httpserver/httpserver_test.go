package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const testWait = 300 * time.Millisecond

func start(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	header, idle, body, write := readHeaderTimeout, idleTimeout, bodyWait, writeWait
	readHeaderTimeout, idleTimeout, bodyWait, writeWait = testWait, testWait, testWait, testWait
	t.Cleanup(func() { readHeaderTimeout, idleTimeout, bodyWait, writeWait = header, idle, body, write })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := New("", h)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func dial(t *testing.T, addr, send string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(send)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func readAll(h http.ResponseWriter, r *http.Request) {
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		http.Error(h, err.Error(), http.StatusBadRequest)
	}
}

func refuse(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "no", http.StatusUnauthorized)
}

func TestClosesUnfinishedRequests(t *testing.T) {
	for _, tt := range []struct {
		name, send string
		handler    http.HandlerFunc
	}{
		{"headers", "GET / HTTP/1.1\r\nHost: x\r\n", readAll},
		{"body", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 200\r\n\r\n{", readAll},
		{"chunked body", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n", readAll},
		{"body the handler does not read", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 200\r\n\r\n{", refuse},
		{"body on a GET", "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 200\r\n\r\n{", refuse},
		{"next request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", readAll},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := dial(t, start(t, tt.handler), tt.send)
			_ = conn.SetReadDeadline(time.Now().Add(20 * testWait))
			if _, err := io.ReadAll(conn); err != nil {
				t.Errorf("connection not closed: %v", err)
			}
		})
	}
}

func TestClosesTrickledBody(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{"read": readAll, "not read": refuse} {
		t.Run(name, func(t *testing.T) {
			conn := dial(t, start(t, h), "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")
			for begin := time.Now(); time.Since(begin) < 20*testWait; time.Sleep(testWait / 10) {
				if _, err := conn.Write([]byte("A")); err != nil {
					return
				}
			}
			t.Error("a body arriving below the minimum rate kept the connection open")
		})
	}
}

func TestLimitsHeaderSize(t *testing.T) {
	addr := start(t, readAll)
	for size, want := range map[int]int{48 << 10: http.StatusOK, 100 << 10: http.StatusRequestHeaderFieldsTooLarge} {
		req, _ := http.NewRequest("GET", "http://"+addr, nil)
		req.Header.Set("Cookie", "a="+strings.Repeat("A", size))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != want || err != nil {
			t.Errorf("%d bytes of cookies: %d, %v, want %d", size, res.StatusCode, err, want)
		}
	}
}

func TestSlowUploadOutlivesBodyWait(t *testing.T) {
	const chunks, size = 40, 200
	got := make(chan int64, 1)
	addr := start(t, func(_ http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got <- n
	})
	conn := dial(t, addr, fmt.Sprintf("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", chunks*size))
	for range chunks {
		time.Sleep(testWait / 6)
		if _, err := conn.Write([]byte(strings.Repeat("A", size))); err != nil {
			t.Fatal(err)
		}
	}
	if n := <-got; n != chunks*size {
		t.Errorf("handler read %d bytes, want %d", n, chunks*size)
	}
}

func TestSlowHandlerKeepsItsBodyWait(t *testing.T) {
	addr := start(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * testWait)
		readAll(w, r)
	})
	conn := dial(t, addr, "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{")
	time.Sleep(2*testWait + testWait/3)
	if _, err := conn.Write([]byte("}")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(conn); err != nil || !strings.HasPrefix(string(b), "HTTP/1.1 200") {
		t.Errorf("%q %v, want 200", b, err)
	}
}

func TestLongResponsesOutliveTheLimits(t *testing.T) {
	stream := func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			var v any
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
				t.Error(err)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.Copy(io.Discard, r.Body)
		}
		for range 10 {
			_, _ = io.WriteString(w, ".")
			if r.URL.Path == "/stream" {
				w.(http.Flusher).Flush()
			}
			select {
			case <-r.Context().Done():
				t.Errorf("%s %s: request canceled", r.Method, r.URL)
				return
			case <-time.After(testWait / 2):
			}
		}
	}
	addr := start(t, stream)
	for _, tt := range []struct {
		method, path string
		body         io.Reader
	}{
		{"GET", "/stream", nil},
		{"POST", "/stream", strings.NewReader(`{"a":1}`)},
		{"POST", "/stream", struct{ io.Reader }{strings.NewReader(`{"a":1}`)}},
		{"POST", "/wait", strings.NewReader(`{"a":1}`)},
		{"POST", "/wait", struct{ io.Reader }{strings.NewReader(`{"a":1}`)}},
	} {
		req, _ := http.NewRequest(tt.method, "http://"+addr+tt.path, tt.body)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || len(b) != 10 {
			t.Errorf("%s %s: %d bytes, %v", tt.method, tt.path, len(b), err)
		}
	}
}

func TestClientGoingAwayCancelsRequest(t *testing.T) {
	ended := make(chan error, 1)
	addr := start(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
			ended <- nil
		case <-time.After(20 * testWait):
			ended <- errors.New("request not canceled")
		}
	})
	dial(t, addr, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n1").Close()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestClosesUnreadResponses(t *testing.T) {
	addr := start(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 1<<10))
	})
	conn := dial(t, addr, "")
	requests := []byte(strings.Repeat("GET / HTTP/1.1\r\nHost: x\r\n\r\n", 1000))
	for begin := time.Now(); time.Since(begin) < 40*testWait; {
		_ = conn.SetWriteDeadline(time.Now().Add(testWait / 10))
		if _, err := conn.Write(requests); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
	}
	t.Error("a client that does not read kept its connection")
}

func TestWriteWaitOutlastsOutage(t *testing.T) {
	if writeWait < 4*time.Minute {
		t.Errorf("writeWait is %v, too short for a client whose link was down for 90 seconds", writeWait)
	}
}

func TestSlowReaderGetsWholeResponse(t *testing.T) {
	const size = 8 << 20
	addr := start(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, size))
	})
	conn := dial(t, addr, "GET / HTTP/1.0\r\n\r\n")
	begin, buf, n := time.Now(), make([]byte, 32<<10), 0
	for {
		m, err := conn.Read(buf)
		n += m
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", n, err)
		}
		time.Sleep(testWait / 30)
	}
	if n < size || time.Since(begin) < 3*testWait {
		t.Errorf("read %d bytes in %v, want %d in more than %v", n, time.Since(begin), size, 3*testWait)
	}
}

func TestStreamDeliversAfterWriteWait(t *testing.T) {
	addr := start(t, func(w http.ResponseWriter, _ *http.Request) {
		for range 3 {
			_, _ = io.WriteString(w, "data: x\n\n")
			w.(http.Flusher).Flush()
			time.Sleep(3 * testWait)
		}
	})
	res, err := http.Get("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, err := io.ReadAll(res.Body); err != nil || len(b) != 27 {
		t.Errorf("%d bytes, %v, want 27", len(b), err)
	}
}

// An HTTP/2 body is a pipe that its Close ends while a read waits.
func TestStreamBodyWait(t *testing.T) {
	saved := bodyWait
	bodyWait = testWait
	t.Cleanup(func() { bodyWait = saved })
	body, send := io.Pipe()
	limited := LimitStreamBody(body)
	go func() {
		for range 20 {
			time.Sleep(testWait / 5)
			_, _ = send.Write(make([]byte, 100))
		}
	}()
	buf := make([]byte, 100)
	for i := range 20 {
		if i == 10 {
			time.Sleep(2 * testWait) // the reader's own time does not count
		}
		if _, err := limited.Read(buf); err != nil {
			t.Fatalf("a slow body ended at read %d: %v", i, err)
		}
	}
	start := time.Now()
	if _, err := limited.Read(buf); err == nil || time.Since(start) > 10*testWait {
		t.Errorf("a stalled body: %v after %v, want an error after %v", err, time.Since(start), testWait)
	}
}

func TestTrickledStreamBodyUsesUpTheWait(t *testing.T) {
	saved := bodyWait
	bodyWait = testWait
	t.Cleanup(func() { bodyWait = saved })
	body, send := io.Pipe()
	go func() {
		for {
			time.Sleep(testWait / 5)
			if _, err := send.Write([]byte("a")); err != nil {
				return
			}
		}
	}()
	defer body.Close()
	limited := LimitStreamBody(body)
	for range 20 {
		if _, err := limited.Read(make([]byte, 1)); err != nil {
			return
		}
	}
	t.Error("a body below the minimum rate was not ended")
}

func TestUnreadStreamWait(t *testing.T) {
	saved := writeWait
	writeWait = testWait
	t.Cleanup(func() { writeWait = saved })
	piece := make([]byte, 300)
	for _, tt := range []struct {
		name string
		// size bytes are read at a time, which takes read, and sent, which takes send.
		size, rounds int
		read, send   time.Duration
		done, want   bool
	}{
		{"slow client", 300, 15, 0, testWait / 5, false, false},
		{"slow target", 1, 3, 2 * testWait, 0, false, false},
		{"client that takes nothing", 300, 1, 0, 4 * testWait, false, true},
		{"client below the minimum rate", 1, 15, 0, testWait / 5, false, true},
		{"finished flow", 300, 1, 0, 4 * testWait, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ended, done := make(chan struct{}), make(chan struct{})
			if tt.done {
				close(done)
			}
			r := LimitUnreadStream(readerFunc(func(p []byte) (int, error) {
				time.Sleep(tt.read)
				return len(p), nil
			}), done, sync.OnceFunc(func() { close(ended) }))
			for range tt.rounds {
				_, _ = r.Read(piece[:tt.size])
				time.Sleep(tt.send)
			}
			got := false
			select {
			case <-ended:
				got = true
			default:
			}
			if got != tt.want {
				t.Errorf("ended: %v, want %v", got, tt.want)
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// slowConn takes wait for each write.
type slowConn struct {
	net.Conn
	deadline time.Time
	wait     time.Duration
}

func (c *slowConn) SetWriteDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *slowConn) Write(p []byte) (int, error) {
	time.Sleep(min(c.wait, time.Until(c.deadline)))
	if !time.Now().Before(c.deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestTrickledReadsUseUpTheWait(t *testing.T) {
	c := &timedConn{Conn: &slowConn{wait: testWait / 10}, wait: testWait, left: testWait}
	for i := range 100 {
		if _, err := c.Write([]byte("abc")); err != nil {
			if i < 5 {
				t.Errorf("write %d: %v, want the client to have %v", i, err, testWait)
			}
			return
		}
	}
	t.Error("a client taking less than the minimum rate was not cut off")
}

// On Linux the socket limits alone end an unread response, but not a trickled
// one, and other systems have only the write deadline.
func TestServeTimesWrites(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.Conn, 1)
	srv := New("", http.NotFoundHandler())
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		conns <- c
		return ctx
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	dial(t, ln.Addr().String(), "")
	c := <-conns
	if _, ok := c.(*timedConn); !ok {
		t.Errorf("serves a %T, which has no write deadline", c)
	}
}

func TestLimitSocketsKeepsTCPConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial(t, ln.Addr().String(), "")
	c, err := LimitSockets(ln).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := c.(*net.TCPConn); !ok {
		t.Errorf("accepted a %T, want a *net.TCPConn, which go-mitmproxy asserts", c)
	}
}
