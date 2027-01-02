package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"unsafe"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
)

// answerWatch notes why the answer to a request cannot be used. go-mitmproxy
// can hold the request, and this with it, until the client connection closes,
// so nothing here may keep the flow, a body or a header.
type answerWatch struct {
	cc     *mproxy.ConnContext
	large  bool // the request's body is libraryStreamBody or more: nothing here applies
	events bool // the answer is an event stream, which the client gets as it arrives
	err    error
	// location is a Location header that http.Client would fail on, held back
	// from it.
	location []string
}

type answerWatchKey struct{}

// watchAnswer has a failed answer to f reach answerFailed, except an Anthropic
// host's, whose failure its own stream records.
func (s *sink) watchAnswer(f *mproxy.Flow) {
	s.useUpstreamTransport(f.ConnContext)
	if raw := f.Request.Raw(); raw != nil && !s.t.anthropicOwns(f) {
		*raw = *raw.WithContext(context.WithValue(raw.Context(), answerWatchKey{}, &answerWatch{cc: f.ConnContext}))
	}
}

func watchOf(f *mproxy.Flow) *answerWatch {
	if raw := f.Request.Raw(); raw != nil {
		if w, ok := raw.Context().Value(answerWatchKey{}).(*answerWatch); ok {
			return w
		}
	}
	return &answerWatch{}
}

func failedAnswer(f *mproxy.Flow) error {
	w := watchOf(f)
	err := w.err
	w.err = nil // it can quote a header of the target
	return err
}

func restoreLocation(f *mproxy.Flow) {
	if w := watchOf(f); w.location != nil {
		f.Response.Header["Location"], w.location = w.location, nil
	}
}

// answerFailed answers f with a 502 that says why, and leaves f unrecorded.
func (s *sink) answerFailed(f *mproxy.Flow, err error) {
	if rewritten := s.requestFailed(f, err); !rewritten {
		slog.Info("request through the recording proxy failed", "host", f.Request.URL.Hostname(), "url", redactedURL(f.Request.URL), "err", redactURLs(fmt.Sprintf("%.300s", err)))
	}
	f.Response.StatusCode = http.StatusBadGateway
	f.Response.Header = http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Connection": {"close"}}
	f.Response.Body = []byte{}
	if f.Request.Method != http.MethodHead {
		f.Response.Body = fmt.Appendf(nil, "ARTEX recording proxy: the request to %s failed and was not recorded: %.300s\n"+
			"If this target always fails like this, send the request through the SOCKS5 listener (serve --socks5, off by default), which relays any answer.\n", f.Request.URL.Host, err)
	}
}

// upstreamTransport is the transport of go-mitmproxy's clients. The library
// answers a failed request with an empty 502, which no hook can add to, so
// this passes a failure on as an answer that answerFailed then replaces.
type upstreamTransport struct{ http.RoundTripper }

func (t upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if host, ok := req.Context().Value(sentHostKey{}).(string); ok {
		r := *req // a RoundTripper must not change its request
		r.Host = host
		req = &r
	}
	res, err := t.RoundTripper.RoundTrip(req)
	w, ok := req.Context().Value(answerWatchKey{}).(*answerWatch)
	if !ok || w.large || errors.Is(err, context.Canceled) { // the client has left
		return res, err
	}
	if err != nil {
		w.err = err
		return &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}, Body: http.NoBody, Close: true, Request: req}, nil
	}
	res.Body = &watchedBody{ReadCloser: res.Body, w: w}
	if _, err := req.URL.Parse(res.Header.Get("Location")); err != nil {
		w.location = res.Header["Location"]
		res.Header.Del("Location")
	}
	return res, nil
}

// watchedBody is the body of an answer below libraryStreamBody that ends early
// instead of failing while go-mitmproxy still holds all of it back from the
// client.
type watchedBody struct {
	io.ReadCloser
	w    *answerWatch
	read int64
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	if err == nil || err == io.EOF || b.read >= libraryStreamBody || errors.Is(err, context.Canceled) {
		return n, err
	}
	// The transport closes a failed HTTP/1 connection a moment later. If the
	// request is over by then, go-mitmproxy cuts the client off before it has
	// the 502, or lets an event stream end as if it were complete.
	if cc := b.w.cc; cc.ServerConn != nil && cc.ClientConn.NegotiatedProtocol != http2.NextProtoTLS {
		_ = cc.ServerConn.Conn.Close()
	}
	if !b.w.events {
		b.w.err, err = err, io.EOF
	}
	return n, err
}

// useUpstreamTransport puts an upstreamTransport in the client go-mitmproxy
// uses for cc's upstream, once there is one. The library exposes none, so this
// reaches its unexported ServerConn.client: TestFailedAnswerSaysWhy is the
// upgrade guard. Requests over HTTP/2 share the client, hence the lock.
func (s *sink) useUpstreamTransport(cc *mproxy.ConnContext) {
	if cc == nil || cc.ServerConn == nil {
		return
	}
	up, ok := cc.ServerConn.Conn.(*upstreamConn)
	if !ok {
		return
	}
	f := reflect.ValueOf(cc.ServerConn).Elem().FieldByName("client")
	if !f.IsValid() || f.Type() != reflect.TypeOf((*http.Client)(nil)) {
		return
	}
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	c := *(**http.Client)(unsafe.Pointer(f.UnsafeAddr())) //nolint:gosec // see the doc comment
	if c == nil || up.watched {
		return
	}
	up.watched = true
	useTunnelConn(c.Transport)
	c.Transport = upstreamTransport{c.Transport}
}
