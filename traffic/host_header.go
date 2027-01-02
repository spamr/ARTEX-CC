package traffic

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"iter"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// hostWatch learns the Host header of each plain-HTTP request on a client
// connection, which net/http replaces with the URL's host and then drops. It
// reads what the server reads and changes none of it.
type hostWatch struct {
	mu    sync.Mutex
	sent  []sentHost
	off   bool
	chunk []byte // what the running feed has left
	total int64  // bytes fed
	next  func() (struct{}, bool)
	stop  func()
}

// sentHost is the Host header of one request, and what tells that request
// from others.
type sentHost struct {
	method, target, auth, host string
	end                        int64
}

func newHostWatch() *hostWatch {
	w := &hostWatch{}
	w.next, w.stop = iter.Pull(w.read)
	return w
}

// feed has w read p. The requests whose header ends in p are in w.sent when it
// returns, so before the server has them.
func (w *hostWatch) feed(p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.off {
		return
	}
	w.chunk = p
	w.total += int64(len(p))
	w.next()
	w.chunk = nil
}

func (w *hostWatch) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.off, w.sent = true, nil
	w.stop()
}

// take returns the Host header of r, "" when r had none or w has ended, and
// whether that is known. Earlier requests go too: the proxy answered them
// itself.
func (w *hostWatch) take(r *http.Request) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.off {
		return "", true
	}
	auth := strings.Join(r.Header["Proxy-Authorization"], "\n")
	for i, s := range w.sent {
		if s.method == r.Method && s.target == r.RequestURI && s.auth == auth {
			w.sent = slices.Delete(w.sent, 0, i+1)
			return s.host, true
		}
	}
	return "", false
}

// watchBuffer is the size of the buffers the connection is read through.
const watchBuffer = 4 << 10

// watchReader reads what hostWatch is fed, and gives control back to feed when
// there is no more.
type watchReader struct {
	w    *hostWatch
	more func(struct{}) bool
	line string // read first
}

func (r *watchReader) Read(p []byte) (int, error) {
	if r.line != "" {
		n := copy(p, r.line)
		r.line = r.line[n:]
		return n, nil
	}
	for len(r.w.chunk) == 0 {
		if !r.more(struct{}{}) {
			return 0, io.EOF
		}
	}
	// One byte at a time, so that the buffer never holds part of the next
	// request. A larger p than the buffer is a body's, and ends with it.
	if len(p) <= watchBuffer {
		p = p[:1]
	}
	n := copy(p, r.w.chunk)
	r.w.chunk = r.w.chunk[n:]
	return n, nil
}

// read splits the connection into requests as net/http's server does, until
// one that the server refuses too.
func (w *hostWatch) read(more func(struct{}) bool) {
	src := &watchReader{w: w, more: more}
	br := bufio.NewReaderSize(src, watchBuffer)
	for post := false; ; {
		if post { // the server skips line ends after one
			b, _ := br.Peek(4)
			_, _ = br.Discard(len(b) - len(bytes.TrimLeft(b, "\r\n")))
		}
		line, err := textproto.NewReader(br).ReadLine()
		method, rest, _ := strings.Cut(line, " ")
		target, proto, ok := strings.Cut(rest, " ")
		if err != nil || !ok {
			return
		}
		// Without a host in the target, ReadRequest returns the Host header.
		src.line = method + " / " + proto + "\r\n"
		r, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if len(target) > 7 && strings.EqualFold(target[:7], "http://") {
			w.add(sentHost{method: method, target: target, auth: strings.Join(r.Header["Proxy-Authorization"], "\n"), host: r.Host})
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		post = method == http.MethodPost
	}
}

// add queues s, and drops requests that were never taken, as those without
// the proxy's credentials are not: the server buffers less than four times
// watchBuffer, so it is past them.
func (w *hostWatch) add(s sentHost) {
	s.end = w.total - int64(len(w.chunk))
	for len(w.sent) > 0 && s.end-w.sent[0].end > 4*watchBuffer {
		w.sent = slices.Delete(w.sent, 0, 1)
	}
	w.sent = append(w.sent, s)
}

// sentHostKey carries the Host header to send in a request's context.
type sentHostKey struct{}

// tunnelURLKey carries a request's tunnelURL in its context.
type tunnelURLKey struct{}

// tunnelURL belongs to a request with another Host than the CONNECT target of
// its TLS tunnel. The flow's URL names the target, which is what rules, pacing
// and the record go by. go-mitmproxy would dial a changed host anew, so while it
// sends the request the flow has a URL with the client's host instead.
type tunnelURL struct {
	clientHost string
	kept       *url.URL // the flow's own, while the request is sent
}

// nameTunnelTarget has f's URL name the CONNECT target of its TLS tunnel, if f
// is sent there and asks for another host: an absolute http:// URL is not, and
// keeps its own. It also gives all requests of a
// tunnel one address, or the transport would start to read the tunnel's only
// connection a second time.
func (t *Traffic) nameTunnelTarget(f *mproxy.Flow) {
	raw, cc, u := f.Request.Raw(), f.ConnContext, f.Request.URL
	if t == nil || raw == nil || cc == nil || cc.ClientConn == nil || !cc.ClientConn.Tls || otherUpstream(f) {
		return
	}
	host, port, connect := t.destination(f)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if !sameAuthority(connect, host, port) || u.Host == addr || u.Host+":443" == addr {
		return
	}
	ctx := context.WithValue(raw.Context(), tunnelURLKey{}, &tunnelURL{clientHost: u.Host})
	if raw.Host != "" {
		ctx = context.WithValue(ctx, sentHostKey{}, raw.Host)
	}
	*raw = *raw.WithContext(ctx)
	u.Host = strings.TrimSuffix(addr, ":443")
}

func tunnelURLOf(f *mproxy.Flow) *tunnelURL {
	raw := f.Request.Raw()
	if raw == nil {
		return nil
	}
	tu, _ := raw.Context().Value(tunnelURLKey{}).(*tunnelURL)
	return tu
}

// sendTunnelURL is for the last hook before go-mitmproxy compares the host of
// f's URL with the client's and builds the outgoing request from its text.
func sendTunnelURL(f *mproxy.Flow) {
	if tu := tunnelURLOf(f); tu != nil {
		u := f.Request.URL
		tu.kept = u
		f.Request.URL = &url.URL{Scheme: u.Scheme, Host: tu.clientHost, Opaque: strings.TrimPrefix(u.String(), u.Scheme+":")}
	}
}

// restoreTunnelURL is for the hook that gets the answer.
func restoreTunnelURL(f *mproxy.Flow) {
	if tu := tunnelURLOf(f); tu != nil && tu.kept != nil {
		f.Request.URL, tu.kept = tu.kept, nil
	}
}

// keepHost has f sent and recorded with the Host header its client sent, if it
// is a plain-HTTP request outside a tunnel. The URL alone still says where it
// goes, so an Anthropic host, which no scope check covers, gets its own name:
// its address may serve other sites too.
func (s *sink) keepHost(f *mproxy.Flow) {
	raw, cc := f.Request.Raw(), f.ConnContext
	if raw == nil || cc == nil || f.Request.URL == nil || f.Request.URL.Scheme != "http" {
		return
	}
	v, ok := s.clients.Load(cc.ClientConn)
	if !ok {
		return
	}
	w := v.(*clientReader).hosts
	host, ok := w.take(raw)
	if !ok {
		slog.Warn("the Host headers of a client connection could not be read; its plain-HTTP requests are sent with the host of their URL", "host", f.Request.URL.Hostname())
		w.end()
		return
	}
	if host == "" || host == raw.Host || s.t.anthropicOwns(f) {
		return
	}
	*raw = *raw.WithContext(context.WithValue(raw.Context(), sentHostKey{}, host))
	raw.Host = host
}
