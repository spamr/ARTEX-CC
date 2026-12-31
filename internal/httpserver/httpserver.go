// Package httpserver holds the limits on what a client can make ARTEX's
// listeners hold while it does not finish its request or read its response.
package httpserver

import (
	"io"
	"net"
	"net/http"
	"time"
)

const (
	// maxHeaderBytes leaves room for the cookies of every other server on
	// localhost, which browsers send along, and for a single sign-on proxy's.
	maxHeaderBytes = 64 << 10
	// minRate, in bytes per second, is far below any link the web UI loads
	// over, so it ends stalled transfers and not slow ones.
	minRate = 1 << 10
	// writeChunk is what one write deadline covers, small enough to go out
	// within writeWait at minRate.
	writeChunk = 32 << 10
	// socketBuffer is each socket buffer's size. The kernel would otherwise
	// grow them to several MiB for a client that sends without reading.
	socketBuffer = 256 << 10
)

// Variables so tests do not have to wait for them.
var (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	bodyWait          = 30 * time.Second
	// writeWait is long because TCP doubles the time between its attempts:
	// after 90 seconds without a link the next one can be minutes away.
	writeWait = 4 * time.Minute
)

// ShortenWriteWait is for tests that run a whole server and cannot wait.
func ShortenWriteWait(d time.Duration) { writeWait = d }

// Server is an http.Server that also limits each connection's socket and how
// long a client may leave a response unread. Serve it only through the methods
// here.
type Server struct{ *http.Server }

// New returns a server that closes connections whose request does not arrive
// or whose response is not read, since executors reach loopback listeners
// without credentials. A response that is read, or has nothing to send, has no
// time limit, since they stream.
func New(addr string, h http.Handler) *Server {
	srv := &http.Server{Addr: addr, Handler: h}
	LimitRequests(srv, maxHeaderBytes)
	return &Server{srv}
}

func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

func (s *Server) Serve(ln net.Listener) error {
	return s.Server.Serve(writeListener{LimitSockets(ln)})
}

// LimitRequests makes srv close connections whose request does not arrive.
func LimitRequests(srv *http.Server, headerBytes int) {
	srv.Handler = LimitBodyWait(srv.Handler)
	srv.ReadHeaderTimeout = readHeaderTimeout
	srv.IdleTimeout = idleTimeout
	srv.MaxHeaderBytes = headerBytes
}

// LimitBodyWait ends a request whose body does not arrive, over HTTP/1. A body
// has bodyWait, which it earns back at minRate.
func LimitBodyWait(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength == 0 {
			next.ServeHTTP(w, r)
			return
		}
		rc := http.NewResponseController(w)
		// net/http reads what a handler left of the body without going
		// through r.Body, so that needs a deadline from the start.
		_ = rc.SetReadDeadline(time.Now().Add(bodyWait))
		// On a copy, since net/http looks at the type of the request's own Body.
		r2 := *r
		r2.Body = &timedBody{ReadCloser: r.Body, rc: rc, left: bodyWait}
		next.ServeHTTP(w, &r2)
	})
}

// timedBody allows a client bodyWait of waiting for its body, which it earns
// back at minRate. Only time spent reading counts, not the handler's own.
type timedBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	left time.Duration
	eof  bool
}

func (b *timedBody) Read(p []byte) (int, error) {
	if b.eof {
		// net/http now watches the connection for the client going away, and
		// a deadline would look like that and cancel the request.
		return 0, io.EOF
	}
	start := time.Now()
	_ = b.rc.SetReadDeadline(start.Add(b.left))
	n, err := b.ReadCloser.Read(p)
	b.eof = err == io.EOF
	b.left = min(b.left-time.Since(start)+time.Duration(n)*time.Second/minRate, bodyWait)
	return n, err
}

// LimitStreamBody is LimitBodyWait for the body of an HTTP/2 request. A read
// deadline there ends the stream for good, also when it passes between two
// reads, so this closes the body when a read takes too long.
func LimitStreamBody(body io.ReadCloser) io.ReadCloser {
	return &timedStream{ReadCloser: body, left: bodyWait}
}

// LimitUnreadStream returns body for a loop that sends each piece it reads
// before it reads the next one, as over HTTP/2, where data that waits for the
// client's window is not in the socket. The client has writeWait of not taking
// what was read, which it earns back at minRate. Then end is called, unless
// done is closed.
func LimitUnreadStream(body io.Reader, done <-chan struct{}, end func()) io.Reader {
	return &takenReader{body: body, left: writeWait, wait: writeWait, late: func() {
		select {
		case <-done:
		default:
			end()
		}
	}}
}

type takenReader struct {
	body       io.Reader
	left, wait time.Duration
	late       func() // holds no body, since the timer can outlast the loop
	sent       time.Time
	n          int
	timer      *time.Timer
}

func (r *takenReader) Read(p []byte) (int, error) {
	if r.timer != nil {
		r.timer.Stop()
		r.left = min(r.left-time.Since(r.sent)+time.Duration(r.n)*time.Second/minRate, r.wait)
	}
	n, err := r.body.Read(p)
	r.sent, r.n = time.Now(), n
	if n > 0 {
		r.timer = time.AfterFunc(r.left, r.late)
	}
	return n, err
}

type timedStream struct {
	io.ReadCloser
	left time.Duration
}

func (b *timedStream) Read(p []byte) (int, error) {
	start := time.Now()
	stop := time.AfterFunc(b.left, func() { _ = b.Close() })
	n, err := b.ReadCloser.Read(p)
	stop.Stop()
	b.left = min(b.left-time.Since(start)+time.Duration(n)*time.Second/minRate, bodyWait)
	return n, err
}
