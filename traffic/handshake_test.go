package traffic

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func shortHandshakes(t *testing.T) {
	t.Helper()
	prev := upstreamHandshakeTimeout
	upstreamHandshakeTimeout = 400 * time.Millisecond
	t.Cleanup(func() { upstreamHandshakeTimeout = prev })
}

// serveConns runs serve on each connection to a loopback listener.
func serveConns(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serve(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// openConnect opens a CONNECT tunnel through the proxy to target.
func openConnect(t *testing.T, tr *Traffic, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", res, err)
	}
	return c, br
}

func upgradeRequest(host, path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
}

// A target that never completes its TLS handshake or WebSocket upgrade, or
// sends it a byte at a time, is given up on after the limit, with the client
// gone or not, and stays intercepted.
func TestUpstreamHandshakeTimeout(t *testing.T) {
	shortHandshakes(t)
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	conf := &tls.Config{Certificates: cert.TLS.Certificates} //nolint:gosec // test target
	cert.Close()

	for _, kind := range []string{"https", "ws", "ws long path", "ws refused", "wss", "wss upgrade"} {
		for _, drip := range []bool{false, true} {
			for _, leaves := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/drip=%v/client leaves=%v", kind, drip, leaves), func(t *testing.T) {
					logs := liveLogs(t)
					tr := startProxy(t)
					stalled, closed := make(chan struct{}, 2), make(chan struct{}, 2)
					conns := make(chan int, 2)
					conns <- 0
					target := serveConns(t, func(c net.Conn) {
						n := <-conns
						conns <- n + 1
						rw := io.ReadWriter(c)
						reply := "\x16\x03\x03\x40\x00"
						if strings.HasPrefix(kind, "wss") && n == 0 {
							_ = tls.Server(c, conf).Handshake()
							_, _ = io.Copy(io.Discard, c)
							return
						}
						if kind == "wss upgrade" {
							tc := tls.Server(c, conf)
							if err := tc.Handshake(); err != nil {
								t.Errorf("target handshake: %v", err)
							}
							rw = tc
						}
						if kind != "https" && kind != "wss" {
							reply = "HTTP/1.1 101 Switching Protocols\r\n"
						}
						_, _ = rw.Read(make([]byte, 8<<10)) // what the proxy opens the handshake with
						if kind == "ws refused" {
							_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 1000\r\n\r\n")
						}
						stalled <- struct{}{}
						go func() {
							for i := 0; drip; i++ {
								b := "a"
								if i < len(reply) {
									b = reply[i : i+1]
								}
								if _, err := io.WriteString(rw, b); err != nil {
									return
								}
								time.Sleep(20 * time.Millisecond)
							}
						}()
						_, _ = io.Copy(io.Discard, c)
						closed <- struct{}{}
					})
					c, br := openConnect(t, tr, target)
					go func() {
						path := "/"
						if kind == "ws long path" {
							path += strings.Repeat("a", 3900)
						}
						if strings.HasPrefix(kind, "ws") && !strings.HasPrefix(kind, "wss") {
							_, _ = io.WriteString(c, upgradeRequest("x", path))
							return
						}
						tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test target
						if tc.Handshake() == nil {
							_, _ = io.WriteString(tc, upgradeRequest(target, path))
						}
					}()
					select {
					case <-stalled:
					case <-time.After(10 * time.Second):
						t.Fatal("the target was not reached")
					}
					start := time.Now()
					if leaves {
						c.Close()
					}
					select {
					case <-closed:
					case <-time.After(10 * time.Second):
						t.Fatal("the proxy still holds the connection to the target")
					}
					if d := time.Since(start); d > 5*time.Second {
						t.Errorf("given up on after %v", d)
					}
					if !leaves && !strings.HasPrefix(kind, "wss") && kind != "https" {
						if _, err := io.Copy(io.Discard, br); err != nil {
							t.Errorf("the client's connection was not closed: %v", err)
						}
					}
					waitFor(t, "the log names the host", func() bool {
						return strings.Contains(logs.String(), "did not complete its handshake") && strings.Contains(logs.String(), "host=127.0.0.1")
					})
					if tr.tunneling("127.0.0.1") {
						t.Error("the host is no longer intercepted")
					}
				})
			}
		}
	}
}

// The response to an upgrade request is not read without end either.
func TestUpgradeResponseSize(t *testing.T) {
	sent := make(chan int64, 1)
	target := serveConns(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nX: ")
		n, block := int64(0), make([]byte, 1<<20)
		for i := range block {
			block[i] = 'a'
		}
		for n < 8*maxWebSocketMessage {
			w, err := c.Write(block)
			n += int64(w)
			if err != nil {
				break
			}
		}
		sent <- n
	})
	c, _ := openConnect(t, startProxy(t), target)
	_, _ = io.WriteString(c, upgradeRequest("x", "/"))
	select {
	case n := <-sent:
		if n > 2*maxWebSocketMessage {
			t.Errorf("the proxy read %d MiB of a response header", n>>20)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy still holds the connection to the target")
	}
}

// The handshake limit ends with the handshake. What takes longer after it, or
// has none, is left alone.
func TestHandshakeTimeoutSparesSlowTraffic(t *testing.T) {
	shortHandshakes(t)
	wait := 3 * upstreamHandshakeTimeout

	slow := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(wait)
		_, _ = io.WriteString(w, "slow")
	})
	t.Run("https response", func(t *testing.T) {
		srv := httptest.NewTLSServer(slow)
		t.Cleanup(srv.Close)
		res, err := proxyClient(t, startProxy(t)).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if body, err := io.ReadAll(res.Body); string(body) != "slow" {
			t.Fatalf("got %q, %v", body, err)
		}
	})
	t.Run("https response larger than a message", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			block := make([]byte, 1<<20)
			for range 40 {
				_, _ = w.Write(block)
			}
		}))
		t.Cleanup(srv.Close)
		tr := startProxy(t)
		client := proxyClient(t, tr)
		client.Timeout = time.Minute
		client.Transport.(*http.Transport).DisableKeepAlives = false
		t.Cleanup(client.CloseIdleConnections)
		res, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if n, err := io.Copy(io.Discard, res.Body); err != nil || n != 40<<20 {
			t.Errorf("got %d bytes, %v", n, err)
		}
		if n := unfinishedBytes(tr); n != 0 {
			t.Errorf("%d bytes counted as unfinished messages", n)
		}
	})
	t.Run("http in a tunnel", func(t *testing.T) {
		srv := httptest.NewServer(slow)
		t.Cleanup(srv.Close)
		host := strings.TrimPrefix(srv.URL, "http://")
		c, br := openConnect(t, startProxy(t), host)
		for range 2 {
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
			res, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			if body, err := io.ReadAll(res.Body); string(body) != "slow" {
				t.Fatalf("got %q, %v", body, err)
			}
		}
	})
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("idle WebSocket/tls=%v", secure), func(t *testing.T) {
			tr := startProxy(t)
			c := dialWS(t, tr, secure, func(c *websocket.Conn) {
				for {
					kind, msg, err := c.ReadMessage()
					if err != nil || c.WriteMessage(kind, msg) != nil {
						return
					}
				}
			})
			for range 2 {
				time.Sleep(wait)
				if err := c.WriteMessage(websocket.TextMessage, []byte("x")); err != nil {
					t.Fatal(err)
				}
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, msg, err := c.ReadMessage(); err != nil || string(msg) != "x" {
					t.Fatalf("got %q, %v", msg, err)
				}
			}
			c.Close()
			waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
		})
	}
	// The second first message reads as an upgrade, but only once it is whole,
	// so the proxy passes the tunnel through.
	for _, first := range [][]string{{"SSH-2.0-x\r\n"}, {"\x16\x03\x04"}, {upgradeRequest("x", "/")[:40], upgradeRequest("x", "/")[40:]}} {
		t.Run(fmt.Sprintf("raw tunnel/%.3q", first[0]), func(t *testing.T) {
			target := serveConns(t, func(c net.Conn) {
				_, _ = io.ReadFull(c, make([]byte, len(strings.Join(first, ""))))
				time.Sleep(wait)
				_, _ = io.WriteString(c, "hello")
				_, _ = io.Copy(c, c)
			})
			c, br := openConnect(t, startProxy(t), target)
			for i, part := range first {
				if i > 0 {
					time.Sleep(100 * time.Millisecond)
				}
				_, _ = io.WriteString(c, part)
			}
			got := make([]byte, 5)
			if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello" {
				t.Fatalf("got %q, %v", got, err)
			}
			time.Sleep(wait)
			_, _ = io.WriteString(c, "again")
			if _, err := io.ReadFull(br, got); err != nil || string(got) != "again" {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
