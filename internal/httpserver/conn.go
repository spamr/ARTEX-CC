package httpserver

import (
	"net"
	"time"
)

// LimitSockets returns ln with a limit on what the kernel holds for each
// connection it accepts and, on Linux, on how long it holds data the client
// does not take. The connections stay *net.TCPConn, which go-mitmproxy needs.
func LimitSockets(ln net.Listener) net.Listener { return socketListener{ln} }

type socketListener struct{ net.Listener }

func (l socketListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(socketBuffer)
		_ = tc.SetWriteBuffer(socketBuffer)
		setUserTimeout(tc, writeWait)
	}
	return c, err
}

type writeListener struct{ net.Listener }

func (l writeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &timedConn{Conn: c, wait: writeWait, left: writeWait}, nil
}

// timedConn allows a client wait of not taking what is written to it,
// which it earns back at minRate, as timedBody does for a request body.
type timedConn struct {
	net.Conn
	wait time.Duration
	left time.Duration // net/http writes from one goroutine at a time
}

func (c *timedConn) Write(p []byte) (int, error) {
	sent := 0
	for sent < len(p) {
		start := time.Now()
		_ = c.SetWriteDeadline(start.Add(c.left))
		n, err := c.Conn.Write(p[sent:min(sent+writeChunk, len(p))])
		sent += n
		c.left = min(c.left-time.Since(start)+time.Duration(n)*time.Second/minRate, c.wait)
		if err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// CloseWrite is what net/http calls when it refuses a request it has not read
// to the end. Without it the client gets a reset instead of the answer.
func (c *timedConn) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}
