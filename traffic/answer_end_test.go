package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// endingTarget answers one request on each connection with size bytes of
// contentType and ends the connection at once, without having said so. broken
// makes it leave out the end of the answer, and stays the end of the
// connection. length is a Content-Length to send. open counts the connections that the proxy has not closed.
type endingTarget struct {
	proto, contentType string
	size, length       int
	broken, stays      bool
	open               atomic.Int32
}

func (e *endingTarget) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	conf := &tls.Config{Certificates: srv.TLS.Certificates} //nolint:gosec // test target
	srv.Close()
	if e.proto == "h2" {
		conf.NextProtos = []string{"h2"}
	}
	host := serveConns(t, func(raw net.Conn) {
		e.open.Add(1)
		defer e.open.Add(-1)
		c := raw
		if e.proto != "http" {
			c = tls.Server(raw, conf)
		}
		if e.proto == "h2" {
			e.answerHTTP2(c)
		} else if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil && e.length > 0 {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", e.contentType, e.length, strings.Repeat("x", e.size))
		} else if err == nil {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n", e.contentType)
			if e.size > 0 {
				fmt.Fprintf(c, "%x\r\n%s\r\n", e.size, strings.Repeat("x", e.size))
			}
			if !e.broken {
				_, _ = io.WriteString(c, "0\r\n\r\n")
			}
		}
		if tc, ok := c.(*tls.Conn); ok && !e.stays {
			_ = tc.CloseWrite()
		}
		if !e.stays {
			_ = raw.(*net.TCPConn).CloseWrite()
		}
		_, _ = io.Copy(io.Discard, raw)
	})
	if e.proto == "http" {
		return "http://" + host
	}
	return "https://" + host
}

func (e *endingTarget) answerHTTP2(c net.Conn) {
	_, _ = io.ReadFull(c, make([]byte, len(http2.ClientPreface)))
	fr := http2.NewFramer(c, c)
	_ = fr.WriteSettings()
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if h, ok := f.(*http2.HeadersFrame); ok {
			var head bytes.Buffer
			enc := hpack.NewEncoder(&head)
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: e.contentType})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: h.StreamID, BlockFragment: head.Bytes(), EndHeaders: true})
			_ = fr.WriteData(h.StreamID, !e.broken, bytes.Repeat([]byte("x"), e.size))
			return
		}
	}
}

func endingClient(t *testing.T, tr *Traffic, proto string) *http.Client {
	client := proxyClient(t, tr)
	client.Timeout = time.Minute
	tp := client.Transport.(*http.Transport)
	tp.DisableKeepAlives, tp.ForceAttemptHTTP2 = false, proto == "h2"
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func openClients(tr *Traffic) (n int) {
	tr.proxy.Addons[0].(*sink).conns.Range(func(any, any) bool { n++; return true })
	return n
}

// An answer arrives whole when the target closes the connection right after
// it. The client's connection, which has no target any more, then ends too, and
// so the next request gets a new one.
func TestAnswerCompleteWhenTargetCloses(t *testing.T) {
	for _, e := range []*endingTarget{
		{proto: "http", contentType: "text/event-stream", size: 100},
		{proto: "https", contentType: "text/event-stream", size: 100},
		{proto: "https", contentType: "application/octet-stream", size: libraryStreamBody + 1},
		{proto: "https", contentType: "text/plain", size: 100},
		{proto: "h2", contentType: "text/event-stream", size: 100},
		{proto: "h2", contentType: "text/plain", size: 100},
	} {
		t.Run(fmt.Sprint(e.proto, " ", e.contentType, " ", e.size), func(t *testing.T) {
			t.Parallel()
			target, tr := e.start(t), startProxy(t)
			rounds := 40
			if e.size > libraryStreamBody {
				rounds = 10
			}
			for i := range rounds {
				res, err := endingClient(t, tr, e.proto).Get(target)
				if err != nil {
					t.Fatal(err)
				}
				n, err := io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if err != nil || n != int64(e.size) || (res.ProtoMajor == 2) != (e.proto == "h2") {
					t.Fatalf("answer %d over %s: %d of %d bytes, %v", i, res.Proto, n, e.size, err)
				}
			}
			waitFor(t, "the connections have ended", func() bool { return openClients(tr)+int(e.open.Load()) == 0 })
		})
	}
}

// A client that takes its time still gets the whole answer.
func TestSlowClientGetsWholeAnswer(t *testing.T) {
	e := &endingTarget{proto: "https", contentType: "application/octet-stream", size: 2 * libraryStreamBody}
	target, tr := e.start(t), startProxy(t)
	res, err := endingClient(t, tr, e.proto).Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	total := 0
	for buf := make([]byte, 256<<10); err == nil; time.Sleep(5 * time.Millisecond) {
		var n int
		n, err = io.ReadFull(res.Body, buf)
		total += n
	}
	if total != e.size || err != io.EOF && err != io.ErrUnexpectedEOF {
		t.Errorf("%d of %d bytes, %v", total, e.size, err)
	}
	if _, err := res.Body.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the answer ended with %v", err)
	}
}

// An answer that breaks off is an error for the client too.
func TestBrokenAnswerIsAnError(t *testing.T) {
	for _, e := range []*endingTarget{
		{proto: "http", contentType: "text/event-stream", size: 100, broken: true},
		{proto: "http", contentType: "application/octet-stream", size: libraryStreamBody + 1, broken: true},
		{proto: "https", contentType: "text/event-stream", size: 100, broken: true},
		{proto: "https", contentType: "text/event-stream", broken: true},
		{proto: "http", contentType: "text/event-stream", size: 10, length: 100},
		{proto: "https", contentType: "text/event-stream", size: 10, length: 100},
		{proto: "https", contentType: "application/octet-stream", size: libraryStreamBody + 1, broken: true},
		{proto: "h2", contentType: "text/event-stream", size: 100, broken: true},
	} {
		t.Run(fmt.Sprint(e.proto, " ", e.contentType, " ", e.size), func(t *testing.T) {
			t.Parallel()
			target, tr := e.start(t), startProxy(t)
			for i := range 20 {
				res, err := endingClient(t, tr, e.proto).Get(target)
				if err != nil {
					continue
				}
				if n, err := io.Copy(io.Discard, res.Body); err == nil {
					t.Fatalf("answer %d ended after %d bytes without an error", i, n)
				}
				res.Body.Close()
			}
			waitFor(t, "the connections have ended", func() bool { return openClients(tr)+int(e.open.Load()) == 0 })
		})
	}
}

// When the target or the client ends one answer over HTTP/2 early, or the target
// sends less than it said, others on the connection go on.
func TestBrokenStreamLeavesOthers(t *testing.T) {
	goOn, left := make(chan struct{}), make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path == "/short" {
			w.Header().Set("Content-Length", "1000")
		}
		_, _ = io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		if r.URL.Path == "/short" {
			return
		}
		if r.URL.Path == "/broken" {
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path == "/left" {
			<-r.Context().Done()
			close(left)
			return
		}
		select {
		case <-goOn:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "data: 2\n\n")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	rt := openHTTP2(t, startProxy(t), srv.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	get := func(path string) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		res, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	other, broken := get("/other"), get("/broken")
	_, _ = io.Copy(io.Discard, broken.Body)
	if n, err := io.Copy(io.Discard, get("/short").Body); err == nil {
		t.Errorf("the short answer ended after %d bytes without an error", n)
	}
	get("/left").Body.Close()
	select {
	case <-left:
	case <-ctx.Done():
		t.Error("the target still sends the answer that the client left")
	}
	close(goOn)
	if body, err := io.ReadAll(other.Body); err != nil || string(body) != "data: 1\n\ndata: 2\n\n" {
		t.Errorf("the other answer: %q, %v", body, err)
	}
}

// A client that leaves an answer in the middle leaves nothing open, also when
// the target does not react.
func TestClientLeavesAnswer(t *testing.T) {
	for _, proto := range []string{"https", "h2"} {
		t.Run(proto, func(t *testing.T) {
			e := &endingTarget{proto: proto, contentType: "text/event-stream", size: 100, broken: true, stays: true}
			target, tr := e.start(t), startProxy(t)
			client := endingClient(t, tr, proto)
			res, err := client.Get(target)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = res.Body.Read(make([]byte, 1))
			res.Body.Close()
			waitFor(t, "the connections have ended", func() bool {
				client.CloseIdleConnections()
				return openClients(tr)+int(e.open.Load()) == 0 && nothingOpen(tr)
			})
		})
	}
}

// A WebSocket on a connection that had an answer before has a connection to
// the target of its own. The first one's end does not touch it, and it is closed
// with the client's.
func TestWebSocketOutlivesFirstConnection(t *testing.T) {
	var first, gone = make(chan net.Conn, 1), make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			c, rw, _ := w.(http.Hijacker).Hijack()
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			_ = rw.Flush()
			first <- c
			_, _ = io.Copy(io.Discard, c.(*tls.Conn).NetConn())
			close(gone)
			return
		}
		c, err := new(websocket.Upgrader).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			kind, msg, err := c.ReadMessage()
			if err != nil || c.WriteMessage(kind, msg) != nil {
				return
			}
		}
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tr := startProxy(t)
	host := srv.Listener.Addr().String()
	raw, _ := openConnect(t, tr, host)
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // proxy CA
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	d := websocket.Dialer{NetDialTLSContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}
	ws, _, err := d.Dial("wss://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	old := <-first
	_ = old.(*tls.Conn).CloseWrite()
	_ = old.(*tls.Conn).NetConn().(*net.TCPConn).CloseWrite()
	for range 20 {
		time.Sleep(5 * time.Millisecond)
		if err := ws.WriteMessage(websocket.TextMessage, []byte("hi")); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := ws.ReadMessage(); err != nil || string(msg) != "hi" {
			t.Fatalf("%q, %v", msg, err)
		}
	}
	ws.Close()
	select {
	case <-gone:
	case <-time.After(20 * time.Second):
		t.Error("the first connection to the target is still open")
	}
	waitFor(t, "the WebSocket is recorded", func() bool { return nothingOpen(tr) })
}

// A client that closes only its sending side ends the request, but still reads
// the answer, which must not look complete.
func TestHalfClosedClientSeesBrokenAnswer(t *testing.T) {
	for _, proto := range []string{"http", "https"} {
		t.Run(proto, func(t *testing.T) {
			e := &endingTarget{proto: proto, contentType: "text/event-stream", size: 100, broken: true, stays: true}
			target, tr := e.start(t), startProxy(t)
			_, host, _ := strings.Cut(target, "://")
			c, err := net.Dial("tcp", tr.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			var client interface {
				net.Conn
				CloseWrite() error
			} = c.(*net.TCPConn)
			if proto == "https" {
				fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", host)
				if res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect}); err != nil || res.StatusCode != http.StatusOK {
					t.Fatalf("CONNECT: %v, %v", res, err)
				}
				client, target = tls.Client(c, &tls.Config{InsecureSkipVerify: true}), "" //nolint:gosec // proxy CA
			}
			fmt.Fprintf(client, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", target, host)
			res, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if _, err := io.ReadFull(res.Body, make([]byte, e.size)); err != nil {
				t.Fatal(err)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, res.Body); err == nil {
				t.Fatal("the answer ended without an error")
			}
		})
	}
}

// A WebSocket that the target refuses still has no answer.
func TestRefusedWebSocketHasNoAnswer(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	proxyURL, _ := url.Parse("http://" + startProxy(t).Addr())
	d := websocket.Dialer{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 20 * time.Second} //nolint:gosec // proxy CA
	for range 20 {
		if _, res, err := d.Dial("wss://"+srv.Listener.Addr().String(), nil); err == nil || res != nil {
			t.Fatalf("%v, %v", res, err)
		}
	}
}

// An idle HTTP/2 client connection ends in order too, since the server calls it
// idle a moment before the end of the last answer is out.
func TestIdleHTTP2ClientGetsGoAway(t *testing.T) {
	c, other := net.Pipe()
	defer other.Close()
	client := &clientConn{Conn: c, cc: &mproxy.ClientConn{NegotiatedProtocol: "h2"}}
	if !client.hold(nil) {
		t.Fatal("the library closes the connection")
	}
	if _, err := client.Read(make([]byte, 1)); err != http2.ConnectionError(http2.ErrCodeNo) {
		t.Errorf("the server reads %v", err)
	}
}

// Requests that the HTTP/2 server took just before it stopped reading are
// answered. One with a body would wait for the rest of it, so it loses its
// connection at once.
func TestRequestAsHTTP2ClientEnds(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tr := startProxy(t)
	rt := openHTTP2(t, tr, srv.Listener.Addr().String())
	tr.proxy.Addons[0].(*sink).conns.Range(func(_, c any) bool {
		c.(*clientConn).goAway.Store(true) // as sendGoAway, which then stops the reads
		return true
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			res, err := rt.RoundTrip(req)
			if err != nil {
				t.Errorf("a request without a body ended with %v", err)
				return
			}
			res.Body.Close()
		})
	}
	wg.Wait()
	body, w := io.Pipe()
	defer w.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, body)
	if _, err := rt.RoundTrip(req); err == nil || ctx.Err() != nil {
		t.Fatalf("the request ended with %v", err)
	}
	waitFor(t, "the client connection has ended", func() bool { return openClients(tr) == 0 })
}

// Ending an HTTP/2 client's connection is no error to log.
func TestGoAwayIsNotLogged(t *testing.T) {
	logs := liveLogs(t)
	e := &endingTarget{proto: "h2", contentType: "text/plain", size: 1}
	target, tr := e.start(t), startProxy(t)
	res, err := endingClient(t, tr, e.proto).Get(target)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	waitFor(t, "the client connection has ended", func() bool { return openClients(tr) == 0 })
	log.New(goAwayLog{}, "", 0).Print("http2: another error")
	if out := logs.String(); strings.Contains(out, "connection error") || !strings.Contains(out, "http2: another error") {
		t.Errorf("log = %s", out)
	}
}
