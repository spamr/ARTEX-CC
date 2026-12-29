package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
)

const (
	DefaultSOCKS5MaxConcurrent    = 64
	DefaultSOCKS5MaxBytesPerDir   = 4 * 1024 * 1024
	DefaultSOCKS5PreviewBytes     = blobPreview
	DefaultSOCKS5IdleTimeout      = 10 * time.Minute
	DefaultSOCKS5HalfClosedIdle   = 30 * time.Second
	DefaultSOCKS5HandshakeTimeout = 10 * time.Second
	DefaultSOCKS5DialTimeout      = 30 * time.Second
)

const (
	// socks5WaitingPerSlot bounds the connections waiting for a relay slot,
	// as a multiple of MaxConcurrent.
	socks5WaitingPerSlot = 4
	// socks5HandshakeWait is how long the listener stops accepting for a
	// handshake to end before it turns a connection away. Further ones wait
	// in the kernel's accept queue.
	socks5HandshakeWait = time.Second
	// socks5RejectLogEvery is how long rejections are counted into one log
	// line.
	socks5RejectLogEvery = 10 * time.Second
)

// RFC 1928 and RFC 1929 protocol constants.
const (
	socks5Version      = 0x05
	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF
	socks5UserPassVer  = 0x01

	socks5CmdConnect = 0x01
	socks5CmdBind    = 0x02

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess            = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepNotAllowed         = 0x02
	socks5RepNetworkUnreachable = 0x03
	socks5RepHostUnreachable    = 0x04
	socks5RepConnectionRefused  = 0x05
	socks5RepTTLExpired         = 0x06
	socks5RepCmdNotSupported    = 0x07
	socks5RepAtypNotSupported   = 0x08
)

// SOCKS5Config configures the SOCKS5 CONNECT listener. Zero values take the
// defaults above.
type SOCKS5Config struct {
	// Addr is the TCP bind address; a bare :port binds loopback.
	Addr          string
	MaxConcurrent int
	// MaxBytesPerDir caps the bytes kept per direction of one stream, which
	// bounds its memory. Past it bytes are still relayed and counted, and the
	// stream is marked truncated.
	MaxBytesPerDir int64
	// PreviewBytes is how much of each direction stays inline in the index;
	// the rest of what was kept goes to the blob store.
	PreviewBytes int
	// IdleTimeout closes a stream when no bytes move either way for this long.
	IdleTimeout time.Duration
	// HalfClosedIdle is IdleTimeout once one side has closed, so a stream
	// whose client went away does not hold its slot until IdleTimeout.
	HalfClosedIdle   time.Duration
	HandshakeTimeout time.Duration
	// DialTimeout bounds the dial, and before it the wait for a slot when
	// MaxConcurrent streams are open.
	DialTimeout time.Duration

	// touchEvery is how often an active stream renews its host's claims.
	touchEvery time.Duration
}

// RawTCPCapture is one relayed TCP stream with the bytes kept of each
// direction.
type RawTCPCapture struct {
	Host      string
	Port      int
	StartedAt time.Time
	EndedAt   time.Time
	C2SBytes  int64
	S2CBytes  int64
	C2SData   []byte
	S2CData   []byte
	Truncated bool
	Attribution
}

func (c SOCKS5Config) withDefaults() SOCKS5Config {
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = DefaultSOCKS5MaxConcurrent
	}
	if c.MaxBytesPerDir <= 0 {
		c.MaxBytesPerDir = DefaultSOCKS5MaxBytesPerDir
	}
	if c.PreviewBytes <= 0 {
		c.PreviewBytes = DefaultSOCKS5PreviewBytes
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultSOCKS5IdleTimeout
	}
	if c.HalfClosedIdle <= 0 {
		c.HalfClosedIdle = DefaultSOCKS5HalfClosedIdle
	}
	if c.touchEvery <= 0 {
		c.touchEvery = time.Minute
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = DefaultSOCKS5HandshakeTimeout
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultSOCKS5DialTimeout
	}
	return c
}

type socks5Server struct {
	t   *Traffic
	cfg SOCKS5Config
	ln  net.Listener
	// handshakes bounds connections that have not finished their handshake,
	// waiting those that wait for a slot in sem, and sem the streams being
	// relayed.
	handshakes chan struct{}
	waiting    chan struct{}
	sem        chan struct{}
	stop       chan struct{}
	once       sync.Once
	wg         sync.WaitGroup

	mu       sync.Mutex
	active   map[io.Closer]struct{}
	rejected int // since the last log line
}

// StartSOCKS5 starts a SOCKS5 CONNECT listener that relays TCP streams to
// targets and records them. It admits clients as the HTTP proxy does: from
// loopback freely, from elsewhere only with the ARTEX_PROXY_AUTH credentials
// or a tag carrying their password, and with tags required only with a valid
// tag. Its username and password are read as an attribution tag, and it
// refuses the destinations the HTTP proxy refuses. It returns the address
// it listens on.
func (t *Traffic) StartSOCKS5(cfg SOCKS5Config) (string, error) {
	cfg = cfg.withDefaults()
	if strings.TrimSpace(cfg.Addr) == "" {
		return "", errors.New("socks5: no listen address")
	}
	addr := ListenAddr(cfg.Addr)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("socks5 listen %s: %w", addr, err)
	}
	srv := &socks5Server{
		t:          t,
		cfg:        cfg,
		ln:         ln,
		handshakes: make(chan struct{}, cfg.MaxConcurrent),
		waiting:    make(chan struct{}, socks5WaitingPerSlot*cfg.MaxConcurrent),
		sem:        make(chan struct{}, cfg.MaxConcurrent),
		stop:       make(chan struct{}),
		active:     map[io.Closer]struct{}{},
	}
	t.socksMu.Lock()
	if t.socks != nil {
		t.socksMu.Unlock()
		_ = ln.Close()
		return "", errors.New("socks5 listener already running")
	}
	t.socks = srv
	t.socksMu.Unlock()

	srv.wg.Add(1)
	go srv.serve()
	return ln.Addr().String(), nil
}

// SOCKS5Addr returns the bound SOCKS5 listener address, or "" when disabled.
func (t *Traffic) SOCKS5Addr() string {
	t.socksMu.Lock()
	defer t.socksMu.Unlock()
	if t.socks == nil || t.socks.ln == nil {
		return ""
	}
	return t.socks.ln.Addr().String()
}

func (s *socks5Server) Close() error {
	var closeErr error
	s.once.Do(func() {
		close(s.stop)
		closeErr = s.ln.Close()
		s.mu.Lock()
		for c := range s.active {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	s.logRejected()
	return closeErr
}

// reject counts a connection turned away because the listener is full. A
// scan can cause thousands, so they are logged as a count.
func (s *socks5Server) reject() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rejected++
	if s.rejected == 1 {
		time.AfterFunc(socks5RejectLogEvery, s.logRejected)
	}
}

func (s *socks5Server) logRejected() {
	s.mu.Lock()
	n := s.rejected
	s.rejected = 0
	s.mu.Unlock()
	if n > 0 {
		slog.Warn("socks5 connections rejected because too many were open, not because of their targets; use fewer parallel connections",
			"count", n, "max_streams", s.cfg.MaxConcurrent, "max_waiting", cap(s.waiting), "max_wait", s.cfg.DialTimeout)
	}
}

func (s *socks5Server) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *socks5Server) trackConn(c io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping() {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *socks5Server) untrackConn(c io.Closer) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *socks5Server) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			slog.Error("socks5 accept error", "err", err)
			return
		}
		select {
		case s.handshakes <- struct{}{}:
		case <-time.After(socks5HandshakeWait):
			s.reject()
			_ = conn.Close()
			continue
		case <-s.stop:
			_ = conn.Close()
			return
		}
		if !s.trackConn(conn) {
			_ = conn.Close()
			<-s.handshakes
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *socks5Server) handleConn(client net.Conn) {
	handshaken := sync.OnceFunc(func() { <-s.handshakes })
	defer handshaken()
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	attr, ok := s.negotiateAuth(client)
	if !ok {
		return
	}
	host, port, rep := readSOCKS5Request(client)
	handshaken()
	_ = client.SetDeadline(time.Time{})
	if rep != socks5RepSuccess {
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	// An Anthropic host's bytes never go to the target store, as with the
	// HTTP proxy's Anthropic stream, and it is never checked against the scope.
	anthropic := s.t.anthropicHost(net.JoinHostPort(host, strconv.Itoa(port)))
	var scope egressVerdict
	if !anthropic {
		if scope = s.t.checkEgress(host, port, attr); scope.action == actionBlock {
			_ = writeSOCKS5Reply(client, socks5RepNotAllowed, nil)
			return
		}
	}

	var early []byte
	waited := false
	select {
	case s.sem <- struct{}{}:
	default:
		if early, ok = s.waitForSlot(client); !ok {
			_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
			return
		}
		waited = true
	}
	defer func() { <-s.sem }()
	if waited && !anthropic {
		// The scope can have changed meanwhile.
		before := scope.action
		scope = s.t.egressVerdict(host, port)
		if scope.action != before && (scope.action == actionFlag || scope.action == actionBlock) {
			s.t.alertScope(host, port, scope, attr)
		}
		if scope.action == actionBlock {
			_ = writeSOCKS5Reply(client, socks5RepNotAllowed, nil)
			return
		}
	}

	startedAt := time.Now()
	upstream, rep := s.dialTarget(host, port, attr, anthropic, scope, startedAt)
	if rep != socks5RepSuccess {
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	if !s.trackConn(upstream) {
		_ = upstream.Close()
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer s.untrackConn(upstream)
	defer upstream.Close()

	if err := writeSOCKS5Reply(client, socks5RepSuccess, upstream.LocalAddr()); err != nil {
		return
	}
	s.t.touchHost(host, attr)

	keep := s.cfg.MaxBytesPerDir
	if anthropic {
		keep = 0
	}
	c2sCap := &limitedCapture{max: keep, onLarge: func(sent int64) {
		s.t.checkBodySize(host, port, "artex.tcp.bytes_sent", sent, scope, attr)
	}}
	s2cCap := &limitedCapture{max: keep}
	if len(early) > 0 {
		c2sCap.record(early)
		_, _ = upstream.Write(early)
	}

	rl := newRelay(s.cfg)
	go rl.watch(func() { s.t.touchHost(host, attr) }, client, upstream)
	var relayWG sync.WaitGroup
	relayWG.Add(2)
	go func() {
		defer relayWG.Done()
		rl.half(upstream, client, c2sCap)
	}()
	go func() {
		defer relayWG.Done()
		rl.half(client, upstream, s2cCap)
	}()
	relayWG.Wait()
	rl.stop()

	rec := RawTCPCapture{
		Host:        host,
		Port:        port,
		StartedAt:   startedAt,
		EndedAt:     time.Now(),
		C2SBytes:    c2sCap.total,
		S2CBytes:    s2cCap.total,
		C2SData:     c2sCap.buf,
		S2CData:     s2cCap.buf,
		Truncated:   !anthropic && (c2sCap.truncated || s2cCap.truncated),
		Attribution: attr,
	}
	id := ""
	if !anthropic {
		var err error
		if id, err = s.t.RecordRawTCPStream(rec, s.cfg.PreviewBytes); err != nil {
			slog.Error("failed to record raw tcp stream", "host", host, "port", port, "err", err)
		}
	}
	s.t.emitTCP(rec, id, anthropic, scope, nil)
}

// waitForSlot waits for a relay slot for at most DialTimeout and reports
// whether client got one. It reads from client meanwhile, so that one that
// hangs up gives up its place instead of having its target dialed for nothing,
// and returns the byte that read got if the client sent data early.
func (s *socks5Server) waitForSlot(client net.Conn) (early []byte, ok bool) {
	select {
	case s.waiting <- struct{}{}:
		defer func() { <-s.waiting }()
	default:
		s.reject()
		return nil, false
	}
	timeout := time.NewTimer(s.cfg.DialTimeout)
	defer timeout.Stop()

	buf := make([]byte, 1)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(client, buf)
		read <- err
	}()
	for {
		select {
		case err := <-read:
			if err != nil {
				return nil, false
			}
			early, read = buf, nil
		case s.sem <- struct{}{}:
			if read == nil {
				return early, true
			}
			_ = client.SetReadDeadline(time.Unix(1, 0))
			err := <-read
			_ = client.SetReadDeadline(time.Time{})
			switch {
			case err == nil:
				return buf, true
			case errors.Is(err, os.ErrDeadlineExceeded):
				return nil, true
			}
			<-s.sem
			return nil, false
		case <-timeout.C:
			s.reject()
			return nil, false
		case <-s.stop:
			return nil, false
		}
	}
}

// negotiateAuth runs the RFC 1928 method selection and, when the client
// sends one, the RFC 1929 username and password, read as an attribution
// tag. It admits the client as authenticate does an HTTP proxy client and
// returns its attribution.
func (s *socks5Server) negotiateAuth(conn net.Conn) (Attribution, bool) {
	attr := Attribution{ClientAddr: hostOnly(conn.RemoteAddr().String())}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return attr, false
	}
	if hdr[0] != socks5Version || hdr[1] == 0 {
		return attr, false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return attr, false
	}
	var hasNone, hasUserPass bool
	for _, m := range methods {
		switch m {
		case socks5AuthNone:
			hasNone = true
		case socks5AuthUserPass:
			hasUserPass = true
		}
	}

	loopback := isLoopbackRemote(conn.RemoteAddr())
	switch {
	case hasUserPass:
		if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
			return attr, false
		}
		user, pass, ok := readSOCKS5UserPass(conn)
		if !ok {
			return attr, false
		}
		tag := s.t.tagOf(user, pass)
		if err := s.t.admit(loopback, user, pass, tag); err != nil {
			slog.Debug("socks5 client refused", "client", attr.ClientAddr, "err", err)
			_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
			return attr, false
		}
		if _, err := conn.Write([]byte{socks5UserPassVer, 0x00}); err != nil {
			return attr, false
		}
		a := tag.attribution()
		a.ClientAddr = attr.ClientAddr
		return a, true
	case hasNone && s.t.admit(loopback, "", "", tagCheck{}) == nil:
		if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
			return attr, false
		}
		return attr, true
	}
	_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
	return attr, false
}

// readSOCKS5UserPass reads an RFC 1929 username and password request.
func readSOCKS5UserPass(conn net.Conn) (user, pass string, ok bool) {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return "", "", false
	}
	if head[0] != socks5UserPassVer {
		_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
		return "", "", false
	}
	uname := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, uname); err != nil {
		return "", "", false
	}
	var plen [1]byte
	if _, err := io.ReadFull(conn, plen[:]); err != nil {
		return "", "", false
	}
	pw := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(conn, pw); err != nil {
		return "", "", false
	}
	return string(uname), string(pw), true
}

func readSOCKS5Request(conn net.Conn) (host string, port int, rep byte) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", 0, socks5RepGeneralFailure
	}
	if hdr[0] != socks5Version || hdr[2] != 0x00 {
		return "", 0, socks5RepGeneralFailure
	}
	cmd := hdr[1]

	// Read the address + port before rejecting unsupported commands so the stream
	// stays cleanly framed if the peer reads our reply.
	switch hdr[3] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", 0, socks5RepGeneralFailure
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", 0, socks5RepGeneralFailure
		}
		if l[0] == 0 {
			return "", 0, socks5RepGeneralFailure
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return "", 0, socks5RepGeneralFailure
		}
		host = strings.TrimSpace(string(dom))
		if host == "" {
			return "", 0, socks5RepGeneralFailure
		}
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", 0, socks5RepGeneralFailure
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, socks5RepAtypNotSupported
	}

	var pbuf [2]byte
	if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
		return "", 0, socks5RepGeneralFailure
	}
	port = int(binary.BigEndian.Uint16(pbuf[:]))

	if cmd != socks5CmdConnect {
		return "", 0, socks5RepCmdNotSupported
	}
	if port == 0 {
		return "", 0, socks5RepGeneralFailure
	}
	return host, port, socks5RepSuccess
}

func writeSOCKS5Reply(conn net.Conn, rep byte, bindAddr net.Addr) error {
	var bndIP net.IP
	var bndPort int
	if a, ok := bindAddr.(*net.TCPAddr); ok && a != nil {
		bndIP = a.IP
		bndPort = a.Port
	}
	var out []byte
	if ip4 := bndIP.To4(); ip4 != nil {
		out = make([]byte, 0, 10)
		out = append(out, socks5Version, rep, 0x00, socks5AtypIPv4)
		out = append(out, ip4...)
	} else if ip16 := bndIP.To16(); ip16 != nil {
		out = make([]byte, 0, 22)
		out = append(out, socks5Version, rep, 0x00, socks5AtypIPv6)
		out = append(out, ip16...)
	} else {
		out = make([]byte, 0, 10)
		out = append(out, socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(bndPort))
	out = append(out, p[:]...)
	_, err := conn.Write(out)
	return err
}

// dialTarget connects to host:port unless the refusals refuse it, as
// admitConnect does a CONNECT, after the host's pacing wait. The dial itself
// goes through dialChecked, so a name that resolves to a refused address by
// the time it is dialed is refused too.
func (s *socks5Server) dialTarget(host string, port int, attr Attribution, anthropic bool, scope egressVerdict, startedAt time.Time) (net.Conn, byte) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), attributionKey{}, attr))
	defer cancel()
	go func() {
		select {
		case <-s.stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	target := net.JoinHostPort(host, strconv.Itoa(port))
	failed := func(err error) {
		s.t.emitTCP(RawTCPCapture{Host: host, Port: port, StartedAt: startedAt, EndedAt: time.Now(), Attribution: attr}, "", anthropic, scope, err)
	}
	why, addr, _, err := s.t.refusal(ctx, host, port)
	if err != nil {
		slog.Warn("socks5 could not resolve a destination", "host", host, "err", err)
		failed(err)
		return nil, socks5RepHostUnreachable
	}
	if why != "" {
		s.t.alertRefused(host, port, addr, why, attr)
		return nil, socks5RepNotAllowed
	}

	key := connectPaceKey(target)
	waitCtx, waitCancel := context.WithTimeout(ctx, paceWaitMax)
	if err := egress.Wait(waitCtx, key); err != nil && ctx.Err() == nil {
		slog.Warn("pacing wait ended early, sending unpaced", "host", key, "err", err)
	}
	waitCancel()

	dialCtx, dialCancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer dialCancel()
	conn, err := s.t.dialChecked(dialCtx, "tcp", target)
	if err != nil {
		var refused *RefusedError
		if !errors.As(err, &refused) {
			failed(err)
		}
		return nil, mapDialErrorToSOCKS5Reply(err)
	}
	return conn, socks5RepSuccess
}

func mapDialErrorToSOCKS5Reply(err error) byte {
	var refused *RefusedError
	if errors.As(err, &refused) {
		return socks5RepNotAllowed
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return socks5RepHostUnreachable
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return socks5RepConnectionRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return socks5RepNetworkUnreachable
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return socks5RepHostUnreachable
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return socks5RepTTLExpired
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "connection refused"):
		return socks5RepConnectionRefused
	case strings.Contains(low, "network is unreachable"):
		return socks5RepNetworkUnreachable
	case strings.Contains(low, "no route to host"), strings.Contains(low, "no such host"), strings.Contains(low, "host is unreachable"):
		return socks5RepHostUnreachable
	}
	return socks5RepGeneralFailure
}

func isLoopbackRemote(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP != nil && a.IP.IsLoopback()
	default:
		h, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			h = addr.String()
		}
		ip := net.ParseIP(strings.Trim(h, "[]"))
		return ip != nil && ip.IsLoopback()
	}
}

type limitedCapture struct {
	max       int64
	total     int64
	buf       []byte
	truncated bool
	// onLarge, when set, is called once, with the bytes so far, when they
	// pass largeBody.
	onLarge func(total int64)
}

func (c *limitedCapture) record(p []byte) {
	if len(p) == 0 {
		return
	}
	c.total += int64(len(p))
	if c.onLarge != nil && c.total > largeBody {
		c.onLarge(c.total)
		c.onLarge = nil
	}
	rem := c.max - int64(len(c.buf))
	if rem <= 0 {
		c.truncated = true
		return
	}
	if int64(len(p)) > rem {
		c.buf = append(c.buf, p[:rem]...)
		c.truncated = true
		return
	}
	c.buf = append(c.buf, p...)
}

// relay copies a stream both ways. A watchdog closes both connections once
// no bytes have moved for the idle timeout, or for the shorter half-closed
// one after either side has closed.
type relay struct {
	idle, halfIdle time.Duration
	touchEvery     time.Duration
	last           atomic.Int64 // unix nanos of the last byte either way
	halves         atomic.Int32 // directions that have ended
	kick           chan struct{}
	done           chan struct{}
}

func newRelay(cfg SOCKS5Config) *relay {
	r := &relay{idle: cfg.IdleTimeout, halfIdle: cfg.HalfClosedIdle, touchEvery: cfg.touchEvery, kick: make(chan struct{}, 1), done: make(chan struct{})}
	r.last.Store(time.Now().UnixNano())
	return r
}

func (r *relay) limit() time.Duration {
	if r.halves.Load() > 0 {
		return min(r.idle, r.halfIdle)
	}
	return r.idle
}

func (r *relay) stop() { close(r.done) }

// half copies src to dst until src ends or either fails, then passes the
// end on to dst.
func (r *relay) half(dst, src net.Conn, cap *limitedCapture) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			r.last.Store(time.Now().UnixNano())
			cap.record(buf[:n])
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	closeWrite(dst)
	r.halves.Add(1)
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// watch closes conns once the stream is idle past its limit, and calls touch
// every touchEvery while bytes move.
func (r *relay) watch(touch func(), conns ...net.Conn) {
	idle := time.NewTimer(r.limit())
	defer idle.Stop()
	tick := time.NewTicker(r.touchEvery)
	defer tick.Stop()
	touched := time.Now().UnixNano()
	for {
		select {
		case <-r.done:
			return
		case <-tick.C:
			if last := r.last.Load(); last > touched {
				touched = last
				touch()
			}
			continue
		case <-r.kick:
		case <-idle.C:
		}
		wait := r.limit() - time.Since(time.Unix(0, r.last.Load()))
		if wait <= 0 {
			for _, c := range conns {
				_ = c.Close()
			}
			return
		}
		idle.Stop()
		select {
		case <-idle.C:
		default:
		}
		idle.Reset(wait)
	}
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}
