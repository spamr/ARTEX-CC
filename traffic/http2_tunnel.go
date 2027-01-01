//nolint:staticcheck // go-mitmproxy uses the deprecated http2.Transport
package traffic

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// tunnelConn is the one HTTP/2 connection of a tunnel to the target. The pool
// it replaces dials another when the target takes no more requests on this one,
// for which go-mitmproxy returns the same connection, and that breaks it.
type tunnelConn struct {
	tr   *http2.Transport
	once sync.Once
	cc   *http2.ClientConn
	err  error
}

func useTunnelConn(rt http.RoundTripper) {
	if tr, ok := rt.(*http2.Transport); ok {
		tr.ConnPool = &tunnelConn{tr: tr}
	}
}

// settingsWait is how long the first requests on an HTTP/2 connection wait to
// learn how many the target takes at once.
const settingsWait = time.Second

// GetClientConn waits until the target takes another request. It polls, since
// http2 has no way to wait: with StrictMaxConcurrentStreams, requests that have
// a place reserved block each other for good.
func (c *tunnelConn) GetClientConn(req *http.Request, addr string) (*http2.ClientConn, error) {
	c.once.Do(func() { c.err = c.open(req, addr) })
	if c.err != nil {
		return nil, c.err
	}
	for !c.cc.ReserveNewRequest() {
		if s := c.cc.State(); s.Closed || s.Closing {
			return nil, errors.New("the target closed the HTTP/2 connection")
		}
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return c.cc, nil
}

func (c *tunnelConn) open(req *http.Request, addr string) error {
	conn, err := c.tr.DialTLSContext(req.Context(), "tcp", addr, nil)
	if err != nil {
		return err
	}
	if c.cc, err = c.tr.NewClientConn(conn); err != nil {
		return err
	}
	for start := time.Now(); time.Since(start) < settingsWait; time.Sleep(time.Millisecond) {
		if s := c.cc.State(); s.MaxConcurrentStreams > 0 || s.Closed {
			break
		}
	}
	return nil
}

func (c *tunnelConn) MarkDead(*http2.ClientConn) {}
