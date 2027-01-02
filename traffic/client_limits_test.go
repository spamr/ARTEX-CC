package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/httpserver"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestLimitRequestsFindsServers is the upgrade guard for limitRequests, which
// reaches unexported go-mitmproxy fields.
func TestLimitRequestsFindsServers(t *testing.T) {
	p, err := mproxy.NewProxy(&mproxy.Options{Addr: "127.0.0.1:0", CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := limitRequests(p, &sink{}); err != nil {
		t.Fatal(err)
	}
	// Waiting for it to pass takes two minutes.
	if srv, err := libServer(p, "entry"); err != nil || srv.IdleTimeout == 0 {
		t.Errorf("%v, no limit on a connection without a request", err)
	}
}

func dialProxy(t *testing.T, tr *Traffic, send string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := io.WriteString(c, send); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProxyClosesUnfinishedRequests(t *testing.T) {
	t.Parallel()
	tr := startProxy(t)
	tr.SetProxyAuth("artex", "s3cret")
	tr.SetRequireTag(true)
	for name, c := range map[string]struct {
		send string
		max  time.Duration
	}{
		"nothing sent":          {"", 20 * time.Second},
		"headers":               {"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\n", 20 * time.Second},
		"CONNECT headers":       {"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: x\r\n", 20 * time.Second},
		"body of a refused one": {"POST http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{", 50 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn := dialProxy(t, tr, c.send)
			_ = conn.SetReadDeadline(time.Now().Add(c.max))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("still open after %v", c.max)
			}
		})
	}
}

func TestProxyHeaderSize(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, len(r.Header.Get("Cookie")))
	}))
	defer target.Close()
	secure := httptest.NewTLSServer(target.Config.Handler)
	defer secure.Close()
	tr := startProxy(t)
	client := proxyClient(t, tr)
	for _, base := range []string{target.URL, secure.URL} {
		for size, want := range map[int]int{200 << 10: http.StatusOK, 300 << 10: http.StatusRequestHeaderFieldsTooLarge} {
			req, _ := http.NewRequest("GET", base, nil)
			req.Header.Set("Cookie", strings.Repeat("A", size))
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != want || want == http.StatusOK && string(b) != fmt.Sprint(size) {
				t.Errorf("%s with %d bytes of cookies: %d %.20q, want %d", base, size, res.StatusCode, b, want)
			}
		}
	}
}

func TestProxyClosesUnreadResponses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("relies on a Linux socket option")
	}
	if os.Getenv("ARTEX_TEST_SHORT_WAIT") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestProxyClosesUnreadResponses$")
		cmd.Env = append(os.Environ(), "ARTEX_TEST_SHORT_WAIT=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if !strings.Contains(string(out), "connection through the proxy timed out") || strings.Contains(string(out), "goroutine ") {
			t.Errorf("want one line for the closed connection and no stack trace: %s", out)
		}
		return
	}
	httpserver.ShortenWriteWait(2 * time.Second)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(make([]byte, 16<<20))
	}))
	t.Cleanup(target.Close) // after the connection closes, which it waits for
	tr := startProxy(t)
	conn := dialProxy(t, tr, "GET "+target.URL+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
	for begin := time.Now(); time.Since(begin) < 30*time.Second; time.Sleep(time.Second) {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("GET ")); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
	}
	t.Error("a client that does not read kept its connection")
}

// An HTTP/2 client that stops reading leaves nothing waiting in the socket,
// since the proxy may not send past the window the client granted.
func TestProxyClosesUnreadStreams(t *testing.T) {
	if os.Getenv("ARTEX_TEST_SHORT_WAIT") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestProxyClosesUnreadStreams$")
		cmd.Env = append(os.Environ(), "ARTEX_TEST_SHORT_WAIT=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if n := strings.Count(string(out), "left an answer over HTTP/2 unread"); n != 2 || strings.Contains(string(out), "goroutine ") {
			t.Errorf("want one line for each of 2 closed connections, got %d, and no stack trace: %s", n, out)
		}
		return
	}
	httpserver.ShortenWriteWait(2 * time.Second)
	tr := startProxy(t)
	target := tunnelTargets(t, func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Path[1:])
		_, _ = w.Write(make([]byte, size))
	})["h2"]
	// Go's client grants 4 MiB. go-mitmproxy holds the first answer whole and
	// streams the second.
	for _, size := range []int{4900 << 10, 12 << 20} {
		get := func(pause time.Duration, pauses int) (int, error) {
			res, err := connectTunnel(t, tr, target, true).Get(fmt.Sprintf("%s/%d", target.URL, size))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			read := 0
			for range pauses {
				time.Sleep(pause)
				n, _ := io.CopyN(io.Discard, res.Body, 1<<20)
				read += int(n)
			}
			n, err := io.Copy(io.Discard, res.Body)
			return read + int(n), err
		}
		if n, err := get(time.Second, 4); err != nil || n != size {
			t.Errorf("%d bytes: a slow client got %d, %v", size, n, err)
		}
		if n, err := get(6*time.Second, 1); err == nil {
			t.Errorf("%d bytes: a client that did not read for 6 seconds still got %d", size, n)
		}
	}
}

// The library adds a length to a short answer that has none, and holds or
// streams an answer by its size.
func TestProxyKeepsAnswersOverHTTP2(t *testing.T) {
	tr := startProxy(t)
	target := tunnelTargets(t, func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Path[1:])
		w.(http.Flusher).Flush()
		_, _ = w.Write(bytes.Repeat([]byte("0123456"), size/7+1)[:size])
	})["h2"]
	client := connectTunnel(t, tr, target, true)
	for size, length := range map[int]int64{
		0: 0, 1: 1, maxAutoLength: maxAutoLength, maxAutoLength + 1: -1, 100_000: -1,
		libraryStreamBody - 1: -1, libraryStreamBody: -1, libraryStreamBody + 1: -1,
	} {
		res, err := client.Get(fmt.Sprintf("%s/%d", target.URL, size))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || !bytes.Equal(b, bytes.Repeat([]byte("0123456"), size/7+1)[:size]) {
			t.Errorf("%d bytes: got %d, %v", size, len(b), err)
		}
		if res.ContentLength != length {
			t.Errorf("%d bytes: a length of %d, want %d", size, res.ContentLength, length)
		}
	}
}

func tunnelTargets(t *testing.T, h http.HandlerFunc) map[string]*httptest.Server {
	two := httptest.NewUnstartedServer(h)
	two.EnableHTTP2 = true
	two.StartTLS()
	targets := map[string]*httptest.Server{"http": httptest.NewServer(h), "https": httptest.NewTLSServer(h), "h2": two}
	for _, s := range targets {
		t.Cleanup(s.Close)
	}
	return targets
}

// connectTunnel opens a tunnel to target and returns a client that uses only
// that tunnel. The client dials when it sends its first request.
func connectTunnel(t *testing.T, tr *Traffic, target *httptest.Server, h2 bool) *http.Client {
	t.Helper()
	if h2 {
		// go-mitmproxy reads the settings of its tunnel server for HTTP/2 while
		// that server may still be starting. An HTTP/1 request waits for it.
		res, err := proxyClient(t, tr).Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	addr := target.Listener.Addr().String()
	conn := dialProxy(t, tr, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", addr))
	res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", res, err)
	}
	if target.TLS != nil {
		config := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test target and proxy CA
		if h2 {
			config.NextProtos = []string{"h2"}
		}
		secure := tls.Client(conn, config)
		if err := secure.Handshake(); err != nil {
			t.Fatal(err)
		}
		conn = secure
	}
	var once sync.Once
	dial := func(context.Context, string, string) (c net.Conn, err error) {
		err = errors.New("the tunnel was closed")
		once.Do(func() { c, err = conn, nil })
		return c, err
	}
	return &http.Client{Transport: &http.Transport{DialContext: dial, DialTLSContext: dial, ForceAttemptHTTP2: h2}}
}

func TestProxyClosesUnfinishedTunnelBodies(t *testing.T) {
	t.Parallel()
	tr := startProxy(t)
	errHeld := errors.New("the proxy still waits for the body")
	var wg sync.WaitGroup
	for name, target := range tunnelTargets(t, func(http.ResponseWriter, *http.Request) {}) {
		client := connectTunnel(t, tr, target, name == "h2")
		body, send := io.Pipe()
		go func() { _, _ = send.Write(make([]byte, 1<<10)) }()
		giveUp := time.AfterFunc(50*time.Second, func() { _ = send.CloseWithError(errHeld) })
		defer giveUp.Stop()
		wg.Go(func() {
			res, err := client.Post(target.URL, "text/plain", body)
			if err == nil {
				res.Body.Close()
			}
			if errors.Is(err, errHeld) {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	wg.Wait()
}

// A tunnel may stay idle for longer than every limit on requests, before its
// first request and between two, whether it carries HTTP or something else.
func TestProxyKeepsIdleTunnels(t *testing.T) {
	t.Parallel()
	tr := startProxy(t)
	use := map[string]func() (string, error){}
	for name, target := range tunnelTargets(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}) {
		client := connectTunnel(t, tr, target, name == "h2")
		use[name] = func() (string, error) {
			res, err := client.Post(target.URL, "text/plain", strings.NewReader("ping\n"))
			if err != nil {
				return "", err
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			return string(b), err
		}
	}
	// The first request over HTTP/2 follows the handshake at once.
	if got, err := use["h2"](); got != "ping\n" {
		t.Fatalf("h2: %q, %v", got, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	conn := dialProxy(t, tr, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", ln.Addr()))
	r := bufio.NewReader(conn)
	if res, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect}); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", res, err)
	}
	use["raw"] = func() (string, error) {
		if _, err := io.WriteString(conn, "ping\n"); err != nil {
			return "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		return r.ReadString('\n')
	}

	const idle = 35 * time.Second
	for range 2 {
		time.Sleep(idle)
		for name, ping := range use {
			if got, err := ping(); err != nil || got != "ping\n" {
				t.Errorf("%s: after %v idle: %q, %v", name, idle, got, err)
			}
		}
	}
}
