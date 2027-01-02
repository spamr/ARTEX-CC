package traffic

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// maxWebSocketMessage is how much one WebSocket message may take on the
// connection, framing and TLS included. go-mitmproxy reads a message whole
// before it passes it on and sets no limit, so past this the connection closes.
const maxWebSocketMessage = 32 * 1024 * 1024

// maxUnfinishedMessages is how much the messages of all WebSockets that are not
// passed on yet may take together.
const maxUnfinishedMessages = 64 * 1024 * 1024

var errWebSocketMessage = errors.New("WebSocket message over the recording proxy's limit")

// messageMeters are the meters that count now.
type messageMeters struct {
	mu   sync.Mutex // guards the meters too
	held int64
	on   map[*messageMeter]bool
}

// messageMeter counts what is read from one side of a WebSocket since its last
// message was passed on, or since its handshake began. A read that takes it
// past maxWebSocketMessage fails. One that takes all meters past
// maxUnfinishedMessages ends the connection that holds the most for the site
// that holds the most, so that a target can only lose its own.
type messageMeter struct {
	all  *messageMeters
	site string // registered domain, or host
	cut  func() // ends the connection
	on   atomic.Bool

	whole bool // n ends in a whole message, passed on before the next read
	n     int64
	// limit is the one the connection was ended for, after lost bytes of a
	// message.
	limit, lost int64
}

func (m *messageMeter) read(r io.Reader, p []byte) (int, error) {
	if m.on.Load() {
		m.next()
	}
	n, err := r.Read(p)
	if m.on.Load() && !m.add(int64(n)) {
		return 0, errWebSocketMessage
	}
	return n, err
}

// next runs before a read, when the last whole message has been passed on.
func (m *messageMeter) next() {
	m.all.mu.Lock()
	defer m.all.mu.Unlock()
	if m.whole && m.limit == 0 {
		m.clear()
	}
}

// add reports whether m may go on after a read of n bytes.
func (m *messageMeter) add(n int64) bool {
	m.all.mu.Lock()
	defer m.all.mu.Unlock()
	if !m.on.Load() || m.limit != 0 {
		return m.limit == 0
	}
	m.n += n
	m.all.held += n
	if m.n > maxWebSocketMessage {
		m.end(maxWebSocketMessage)
	}
	for m.all.held > maxUnfinishedMessages {
		most := m.all.largest()
		most.end(maxUnfinishedMessages)
		most.cut()
	}
	return m.limit == 0
}

func (a *messageMeters) largest() (most *messageMeter) {
	sites := map[string]int64{}
	for m := range a.on {
		sites[m.site] += m.n
	}
	for m := range a.on {
		if most == nil || sites[m.site] > sites[most.site] || m.site == most.site && m.n > most.n {
			most = m
		}
	}
	return most
}

func (m *messageMeter) end(limit int64) {
	m.limit, m.lost = limit, m.n
	m.all.held -= m.n
	m.n = 0
}

func (m *messageMeter) clear() {
	m.all.held -= m.n
	m.n, m.whole = 0, false
}

func (m *messageMeter) set(on bool) {
	m.all.mu.Lock()
	defer m.all.mu.Unlock()
	if m.limit == 0 {
		m.clear()
	}
	m.on.Store(on)
	if !on {
		delete(m.all.on, m)
		return
	}
	if m.all.on == nil {
		m.all.on = map[*messageMeter]bool{}
	}
	m.all.on[m] = true
}

// message notes that what was read ends in a whole message.
func (m *messageMeter) message() {
	m.all.mu.Lock()
	defer m.all.mu.Unlock()
	m.whole = true
}

// passed returns the limit the connection was ended for, 0 for none, the bytes
// read of the message then, and whether it was whole and only not passed on.
func (m *messageMeter) passed() (limit, lost int64, whole bool) {
	m.all.mu.Lock()
	defer m.all.mu.Unlock()
	return m.limit, m.lost, m.whole
}

// siteOf is what a target controls under one name: a registered domain, or an
// address, which for IPv6 is its /64, the least a host is given.
func siteOf(host string) string {
	if d := audit.RegisteredDomain(host); d != "" {
		return d
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() && !a.Is4In6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return strings.ToLower(host)
}

// cutConn fails every read and write on conns, which go-mitmproxy answers by
// closing them.
func cutConn(conns ...net.Conn) func() {
	return func() {
		for _, c := range conns {
			_ = c.SetDeadline(time.Unix(1, 0))
		}
	}
}

// clientReader is what go-mitmproxy reads a client connection through.
type clientReader struct {
	conn  *clientConn
	meter messageMeter
	// tunnel is the upstream of a tunnel that may be waiting for a WebSocket
	// upgrade.
	tunnel atomic.Pointer[upstreamConn]
	// raw runs once the tunnel turns out to be copied as raw bytes.
	raw func()
	// hosts is fed every read.
	hosts *hostWatch
}

func (r *clientReader) Read(p []byte) (int, error) {
	if c := r.tunnel.Swap(nil); c != nil && c.endHandshake() && r.raw != nil {
		r.raw()
	}
	n, err := r.meter.read(r.conn, p)
	r.hosts.feed(p[:n])
	return n, err
}

// upstreamHandshakeTimeout bounds an upstream's TLS handshake and WebSocket
// upgrade, together for wss://. A variable so tests can shorten it, and atomic
// since a proxy of an earlier test can still read it then.
var upstreamHandshakeTimeout atomic.Int64

func init() { upstreamHandshakeTimeout.Store(int64(30 * time.Second)) }

// upstreamConn is the connection to a server that go-mitmproxy uses for a
// CONNECT tunnel or a WebSocket. The library waits for a TLS handshake or
// WebSocket upgrade on it without a limit and does not notice when the client
// leaves meanwhile, so the connection sets a deadline until that is done.
type upstreamConn struct {
	net.Conn
	host    string
	flows   *atomic.Uint32 // HTTP requests on the client connection
	before  uint32         // of them, those before this connection
	client  *clientReader  // nil when unknown
	meter   messageMeter
	written atomic.Bool
	waiting atomic.Bool // for the end of a handshake
	watched bool        // its client has an upstreamTransport; guarded by sink.clientMu
	asked   atomic.Bool // the client sent an HTTP request
}

func (c *upstreamConn) Read(p []byte) (int, error) {
	n, err := c.meter.read(c.Conn, p)
	c.noteTimeout(err)
	if errors.Is(err, errWebSocketMessage) && c.waiting.Load() {
		limit, _, _ := c.meter.passed()
		slog.Warn("upstream passed the size limit in its handshake, closing the connection", "host", c.host, "limit_mib", limit>>20)
	}
	return n, err
}

func (c *upstreamConn) Close() error {
	c.meter.set(false)
	if c.client != nil && c.asked.Load() && c.client.conn.hold(c) {
		return c.SetDeadline(time.Unix(1, 0)) // ends a read, as closing does
	}
	return c.Conn.Close()
}

func (c *upstreamConn) Write(p []byte) (int, error) {
	if c.written.CompareAndSwap(false, true) {
		c.startHandshake(p)
	}
	n, err := c.Conn.Write(p)
	c.noteTimeout(err)
	return n, err
}

// startHandshake sets the deadline if first, the first bytes sent, begin a TLS
// handshake or may ask for a WebSocket upgrade. The second is any tunnel that
// carries neither TLS nor an HTTP request the library parsed. No hook tells an
// upgrade from a raw tunnel, but the library reads on from the client of a raw
// tunnel at once, which ends the wait (clientReader.Read), and leaves the
// client of an upgrade unread until WebSocketStart.
func (c *upstreamConn) startHandshake(first []byte) {
	tls := len(first) > 2 && first[0] == 0x16 && first[1] == 3 && first[2] <= 3
	if !tls && (c.client == nil || c.flows.Load() > c.before) {
		return
	}
	c.waiting.Store(true)
	c.meter.set(true) // the library reads an upgrade's response headers without a limit
	_ = c.SetDeadline(time.Now().Add(time.Duration(upstreamHandshakeTimeout.Load())))
	if !tls {
		c.client.tunnel.Store(c)
	}
}

// endHandshake reports whether c was still waiting.
func (c *upstreamConn) endHandshake() bool {
	if !c.waiting.Swap(false) {
		return false
	}
	c.meter.set(false)
	_ = c.SetDeadline(time.Time{})
	return true
}

func (c *upstreamConn) noteTimeout(err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) && c.waiting.Swap(false) {
		slog.Warn("upstream did not complete its handshake in time, closing the connection", "host", c.host, "limit", time.Duration(upstreamHandshakeTimeout.Load()))
	}
}

// upstreamOf returns cc's connection to a server, nil when there is none.
func upstreamOf(cc *mproxy.ConnContext) *upstreamConn {
	if cc == nil || cc.ServerConn == nil {
		return nil
	}
	c, _ := cc.ServerConn.Conn.(*upstreamConn)
	return c
}

// endHandshake ends the wait for cc's upstream handshake.
func endHandshake(cc *mproxy.ConnContext) {
	if c := upstreamOf(cc); c != nil {
		c.endHandshake()
	}
}

var libClientReaderMissing sync.Once

// ClientConnected runs before anything is read from the connection. The
// library asserts the types of the connections it holds, so the reader goes
// under its buffer instead of around the connection.
func (s *sink) ClientConnected(cc *mproxy.ClientConn) {
	buf := libBufio(cc.Conn, "r")
	if buf == nil {
		libClientReaderMissing.Do(func() {
			slog.Warn("go-mitmproxy's client connection has no r field; the size of WebSocket messages from clients is not limited, and plain-HTTP requests are sent with the host of their URL as Host")
		})
		return
	}
	conn, ok := s.clientConnOf(cc)
	if !ok {
		return
	}
	r := &clientReader{conn: conn, meter: messageMeter{all: &s.unfinished}, hosts: newHostWatch()}
	buf.Reset(r)
	s.clients.Store(cc, r)
}

// noteRawTunnel has an audit event written for f, an intercepted CONNECT, if
// its tunnel is copied as raw bytes.
func (s *sink) noteRawTunnel(f *mproxy.Flow) {
	if s.t == nil || f.ConnContext == nil {
		return
	}
	if r, ok := s.clients.Load(f.ConnContext.ClientConn); ok {
		r.(*clientReader).raw = func() { s.t.openTunnel(f) }
	}
}

// webSocket holds the meters of an open WebSocket's two connections.
type webSocket struct {
	host           string
	client, server *messageMeter
}

func (s *sink) limitWebSocket(f *mproxy.Flow) {
	ws := &webSocket{client: &messageMeter{all: &s.unfinished}, server: &messageMeter{all: &s.unfinished}}
	var conns []net.Conn
	if cc := f.ConnContext; cc != nil {
		if r, ok := s.clients.Load(cc.ClientConn); ok {
			ws.client = &r.(*clientReader).meter
			conns = append(conns, r.(*clientReader).conn)
		}
		if cc.ServerConn != nil {
			ws.host = hostOnly(cc.ServerConn.Address)
			if c, ok := cc.ServerConn.Conn.(*upstreamConn); ok {
				ws.server = &c.meter
				conns = append(conns, c.Conn)
			}
		}
	}
	for _, m := range []*messageMeter{ws.client, ws.server} {
		m.site, m.cut = siteOf(ws.host), cutConn(conns...)
		m.set(true)
	}
	s.sockets.Store(f, ws)
}

// countMessages notes each side msgs hold a whole message from. The library
// runs it between two reads of that side, and passes the message on before the
// second, so the message counts until then.
func (s *sink) countMessages(f *mproxy.Flow, msgs []*mproxy.WebSocketMessage) {
	v, ok := s.sockets.Load(f)
	if !ok {
		return
	}
	for _, m := range msgs {
		if m.FromClient {
			v.(*webSocket).client.message()
		} else {
			v.(*webSocket).server.message()
		}
	}
}

// lostMessages ends the count for f and returns a row for each side whose
// message closed the WebSocket at the limit, with the bytes read of it.
func (s *sink) lostMessages(f *mproxy.Flow) (rows []streamRow) {
	v, ok := s.sockets.LoadAndDelete(f)
	if !ok {
		return nil
	}
	ws := v.(*webSocket)
	for _, side := range []struct {
		direction string
		meter     *messageMeter
	}{{"c2s", ws.client}, {"s2c", ws.server}} {
		limit, lost, whole := side.meter.passed()
		side.meter.set(false)
		if limit == 0 {
			continue
		}
		slog.Warn("closed a WebSocket whose message passed the size limit", "host", ws.host, "direction", side.direction, "message_mib", lost>>20, "limit_mib", limit>>20, "limit_for_all_websockets", limit == maxUnfinishedMessages)
		if !whole { // a whole one is recorded
			rows = append(rows, streamRow{direction: side.direction, size: int(lost), lost: true})
		}
	}
	return rows
}
