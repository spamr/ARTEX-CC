package traffic

import (
	"bytes"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"reflect"
	"unsafe"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/httpserver"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// maxClientHeaderBytes is more than servers accept, so tests of a target's own
// header limit still reach it.
const maxClientHeaderBytes = 256 << 10

// limitRequests bounds what a client can hold on the proxy with a request it
// does not finish, which go-mitmproxy leaves unlimited and which happens before
// its credentials are read. Requests inside intercepted tunnels get the header
// size and the wait for a body, but no header deadline: their server would
// start it with the tunnel, and a tunnel may stay idle. Like
// guardSeparateClient this reaches unexported fields:
// TestLimitRequestsFindsServers is the upgrade guard.
func limitRequests(p *mproxy.Proxy, s *sink) error {
	entry, err := libServer(p, "entry")
	if err != nil {
		return err
	}
	tunnels, err := libServer(p, "attacker")
	if err != nil {
		return err
	}
	httpserver.LimitRequests(entry, maxClientHeaderBytes)
	tunnels.MaxHeaderBytes = maxClientHeaderBytes
	tunnels.Handler = httpserver.LimitBodyWait(tunnels.Handler)
	tunnels.ConnState, tunnels.ErrorLog = s.clientState, log.New(goAwayLog{}, "", 0)
	return nil
}

// limitStreamBody limits the wait for the body of an HTTP/2 request, which
// go-mitmproxy serves without the handler that limitRequests wraps. After
// sendGoAway nothing reads the rest of a body, so the connection closes at once.
// Requests without one are answered, and their client then gets the GOAWAY,
// which tells it what to send again.
func (s *sink) limitStreamBody(f *mproxy.Flow) {
	r := f.Request.Raw()
	if r == nil || r.ProtoMajor != 2 || r.ContentLength == 0 {
		return
	}
	r.Body = httpserver.LimitStreamBody(r.Body)
	if f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	if c, ok := s.conns.Load(f.ConnContext.ClientConn.Conn); ok && c.(*clientConn).goAway.Load() {
		cutClient(f)
	}
}

// maxAutoLength is the longest answer that Go's HTTP/2 server gives a length of
// its own, when it has none and the handler ends without flushing it. It sends
// such an answer after the handler, when go-mitmproxy no longer holds it.
const maxAutoLength = 4 << 10

// limitUnreadStream limits how long an HTTP/2 client may leave the answer of f
// waiting for a window, which no limit on the socket sees. body is what
// go-mitmproxy is about to send, nil when it holds the whole answer: that then
// goes out in pieces, like a streamed one. No hook can end a single stream, so
// the client's connection closes.
func limitUnreadStream(f *mproxy.Flow, body io.Reader) io.Reader {
	if f == nil || f.Request == nil || f.Response == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return body
	}
	if r := f.Request.Raw(); r == nil || r.ProtoMajor != 2 {
		return body
	}
	if body == nil {
		if len(f.Response.Body) <= maxAutoLength {
			return nil
		}
		body, f.Response.Body = bytes.NewReader(f.Response.Body), nil
	}
	conn, host := f.ConnContext.ClientConn.Conn, f.Request.URL.Hostname()
	return httpserver.LimitUnreadStream(body, f.Done(), func() {
		slog.Info("closed a client connection that left an answer over HTTP/2 unread", "host", host)
		_ = conn.Close()
	})
}

func libServer(p *mproxy.Proxy, owner string) (*http.Server, error) {
	o := reflect.ValueOf(p).Elem().FieldByName(owner)
	if !o.IsValid() || o.Kind() != reflect.Pointer || o.IsNil() {
		return nil, errors.New("go-mitmproxy has no " + owner + " to limit")
	}
	f := o.Elem().FieldByName("server")
	if !f.IsValid() || f.Type() != reflect.TypeOf((*http.Server)(nil)) || f.IsNil() {
		return nil, errors.New("go-mitmproxy's " + owner + " has no server to limit")
	}
	return *(**http.Server)(unsafe.Pointer(f.UnsafeAddr())), nil //nolint:gosec // see limitRequests
}
