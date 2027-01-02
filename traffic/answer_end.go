package traffic

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
)

// clientConn is a client's connection. go-mitmproxy closes one with TLS once the
// upstream's is closed, also when the server has yet to send the end of the
// answer, and the client then takes a complete answer for a broken one. So once
// an upstreamConn has had a request, its close is kept from the library until
// the client has its answer.
type clientConn struct {
	net.Conn
	cc     *mproxy.ClientConn
	goAway atomic.Bool // has the HTTP/2 server end the connection

	mu   sync.Mutex
	busy bool          // from a request until its answer is sent
	left bool          // closed
	held *upstreamConn // closed while busy
}

func (s *sink) clientConnOf(cc *mproxy.ClientConn) (*clientConn, bool) {
	conn, ok := reflect.ValueOf(cc.Conn).Elem().FieldByName("Conn").Interface().(net.Conn)
	c := &clientConn{Conn: conn, cc: cc}
	if ok {
		s.conns.Store(cc.Conn, c)
	}
	return c, ok
}

func (c *clientConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n == 0 && c.goAway.Load() {
		err = http2.ConnectionError(http2.ErrCodeNo)
	}
	return n, err
}

// hold reports whether the library must not be told now that up is closed.
func (c *clientConn) hold(up *upstreamConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left || !c.busy && !c.http2() {
		return false
	}
	if c.busy {
		c.held = up
	} else {
		c.sendGoAway()
	}
	return true
}

// settle notes the state of c and returns what it held, unless it is busy.
func (c *clientConn) settle(busy, left bool) *upstreamConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.busy, c.left = busy, c.left || left
	if busy {
		return nil
	}
	up := c.held
	c.held = nil
	return up
}

func (c *clientConn) leave() {
	if up := c.settle(false, true); up != nil {
		_ = up.Conn.Close()
	}
}

func (c *clientConn) http2() bool { return c.cc.NegotiatedProtocol == http2.NextProtoTLS }

// sendGoAway has the HTTP/2 server end c in order. It calls a connection idle
// before the last frame is flushed, so closing c could still lose that frame.
func (c *clientConn) sendGoAway() {
	c.goAway.Store(true)
	_ = c.SetReadDeadline(time.Unix(1, 0))
}

// goAwayLog drops the line that the HTTP/2 server logs for sendGoAway.
type goAwayLog struct{}

func (goAwayLog) Write(p []byte) (int, error) {
	if !strings.HasSuffix(strings.TrimSpace(string(p)), http2.ConnectionError(http2.ErrCodeNo).Error()) {
		log.Print(string(p))
	}
	return len(p), nil
}

// clientState is the ConnState hook of the server for intercepted tunnels,
// which also gets the state of its HTTP/2 connections.
func (s *sink) clientState(c net.Conn, state http.ConnState) {
	if state != http.StateActive && state != http.StateIdle {
		return
	}
	tc, ok := c.(*tls.Conn)
	if !ok { // go-mitmproxy wraps an HTTP/1 connection in a struct of its own
		if f := reflect.Indirect(reflect.ValueOf(c)).FieldByName("Conn"); f.IsValid() {
			tc, ok = f.Interface().(*tls.Conn)
		}
	}
	if !ok {
		return
	}
	v, ok := s.conns.Load(tc.NetConn())
	if !ok {
		return
	}
	client := v.(*clientConn)
	if up := client.settle(state == http.StateActive, false); state == http.StateActive && client.goAway.Load() {
		_ = client.cc.Conn.Close() // the server reads no more, so it would wait for this request's body
	} else if up != nil && client.http2() {
		client.sendGoAway()
	} else if up != nil {
		_ = up.Conn.Close() // closes the client's connection too
	}
}

// failingBody is a streamed answer that closes the client's connection when it
// breaks off, since go-mitmproxy would let it end as if it were complete. Over
// HTTP/2 that ends the client's other answers too, so it does not when only this
// one ended, or when the client left it. It need not for an answer with a
// Content-Length, where the client sees that some is missing.
type failingBody struct {
	io.Reader
	f *mproxy.Flow
}

func (b failingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == nil || err == io.EOF || b.f.Response.Header.Get("Content-Length") != "" || errors.As(err, new(http2.StreamError)) {
		return n, err
	}
	// An HTTP/1 client can still read after it closed its sending side, which cancels the request.
	if r := b.f.Request.Raw(); r == nil || r.ProtoMajor != 2 || !errors.Is(err, context.Canceled) {
		cutClient(b.f)
	}
	return n, err
}
