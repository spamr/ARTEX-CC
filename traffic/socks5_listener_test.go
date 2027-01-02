package traffic

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

// echoServer accepts connections on loopback and writes back what it reads.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func startSOCKS5(t *testing.T, tr *Traffic, cfg SOCKS5Config) string {
	t.Helper()
	cfg.Addr = "127.0.0.1:0"
	addr, err := tr.StartSOCKS5(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// socksConnect opens a SOCKS5 CONNECT to target through proxy, with
// username and password auth when user is set, and returns the reply code
// and, on success, the connection.
func socksConnect(t *testing.T, proxy, target, user, pass string) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fail := func(step string, err error) (net.Conn, byte) {
		c.Close()
		t.Fatalf("%s: %v", step, err)
		return nil, 0
	}
	method := byte(socks5AuthNone)
	if user != "" {
		method = socks5AuthUserPass
	}
	if _, err := c.Write([]byte{socks5Version, 1, method}); err != nil {
		return fail("greeting", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		return fail("method selection", err)
	}
	if sel[1] != method {
		c.Close()
		return nil, socks5AuthNoAccept
	}
	if user != "" {
		msg := append([]byte{socks5UserPassVer, byte(len(user))}, user...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if _, err := c.Write(msg); err != nil {
			return fail("credentials", err)
		}
		var st [2]byte
		if _, err := io.ReadFull(c, st[:]); err != nil {
			return fail("auth status", err)
		}
		if st[1] != 0 {
			c.Close()
			return nil, socks5AuthNoAccept
		}
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{socks5Version, socks5CmdConnect, 0x00}
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append(append(req, socks5AtypIPv4), ip...)
	} else {
		req = append(append(req, socks5AtypDomain, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return fail("request", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fail("reply", err)
	}
	if rep[1] != socks5RepSuccess {
		c.Close()
		return nil, rep[1]
	}
	_ = c.SetDeadline(time.Time{})
	return c, socks5RepSuccess
}

func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func waitStreams(t *testing.T, tr *Traffic, n int) []RawTCPStream {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, _, err := tr.ListRawTCPStreams(RawTCPFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) >= n {
			for i := range rows {
				s, err := tr.GetRawTCPStream(rows[i].ID)
				if err != nil {
					t.Fatal(err)
				}
				rows[i] = *s
			}
			return rows
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d raw tcp streams, want %d", len(rows), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *streamRecorder) wait(t *testing.T, stream audit.Stream, name string, n int) []audit.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		var got []audit.Event
		for _, ev := range r.events[stream] {
			if ev.Name == name {
				got = append(got, ev)
			}
		}
		r.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d %s events on %s, want %d", len(got), name, stream, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSOCKS5RecordsTaggedStream(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	tr.SetTagKey(testTagKey)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	touched := make(chan string, 4)
	tr.OnExchange(func(host, identity string) { touched <- host + " " + identity })
	proxy := startSOCKS5(t, tr, SOCKS5Config{})

	mac, _ := MintProxyTag(testTagKey, "chat/e2e")
	c, rep := socksConnect(t, proxy, target, "chat/e2e", mac)
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	echo(t, c, "hello over socks")
	c.Close()

	rows := waitStreams(t, tr, 1)
	s := rows[0]
	host, port, _ := net.SplitHostPort(target)
	if s.Host != host || strconv.Itoa(s.Port) != port {
		t.Fatalf("stream to %s:%d, want %s", s.Host, s.Port, target)
	}
	if string(s.C2SPreview) != "hello over socks" || string(s.S2CPreview) != "hello over socks" || s.C2SBytes != 16 || s.S2CBytes != 16 {
		t.Fatalf("stream payload = %q / %q (%d, %d)", s.C2SPreview, s.S2CPreview, s.C2SBytes, s.S2CBytes)
	}
	if s.Identity != "chat/e2e" || s.TagValid == nil || !*s.TagValid || s.ClientAddr != "127.0.0.1" {
		t.Fatalf("attribution = %+v", s.Attribution)
	}
	if got := <-touched; got != host+" chat/e2e" || len(touched) != 0 {
		t.Fatalf("claims touched for %q, %d more", got, len(touched))
	}

	ev := rec.wait(t, audit.StreamTarget, audit.EventTCP, 1)[0]
	for k, want := range map[string]any{
		"artex.tcp.stream_id":                     s.ID,
		"artex.identity":                          "chat/e2e",
		"artex.attribution.identity_trust":        "claimed",
		"artex.attribution.identity_source":       "proxy_tag",
		"client.address":                          "127.0.0.1",
		"server.address":                          host,
		"artex.tcp.bytes_sent":                    int64(16),
		"artex.tcp.bytes_received":                int64(16),
		"artex.attribution.client_address_source": "proxy_socket",
	} {
		if ev.Attrs[k] != want {
			t.Errorf("%s = %v (%T), want %v", k, ev.Attrs[k], ev.Attrs[k], want)
		}
	}
	if ev.Severity != audit.SeverityInfo {
		t.Errorf("severity = %v", ev.Severity)
	}
}

func TestSOCKS5UntaggedStream(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{})

	c, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	echo(t, c, "x")
	c.Close()
	if s := waitStreams(t, tr, 1)[0]; s.TagValid != nil || s.Identity != "" || s.ClientAddr != "127.0.0.1" {
		t.Fatalf("attribution = %+v", s.Attribution)
	}
}

func TestSOCKS5CapsWhatItKeeps(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxBytesPerDir: 4})

	c, _ := socksConnect(t, proxy, target, "", "")
	echo(t, c, "0123456789")
	c.Close()
	s := waitStreams(t, tr, 1)[0]
	if !s.Truncated || s.C2SBytes != 10 || string(s.C2SPreview) != "0123" {
		t.Fatalf("truncated=%v c2s=%d preview=%q", s.Truncated, s.C2SBytes, s.C2SPreview)
	}
}

func TestSOCKS5Refusals(t *testing.T) {
	db, dbConns := listen(t)
	tr := openTestTraffic(t)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	tr.SetRefusals(&Refusals{Database: []string{db}})
	proxy := startSOCKS5(t, tr, SOCKS5Config{})

	for _, target := range []string{db, "169.254.169.254:80", "[fd00:ec2::254]:80", "100.100.100.200:80", "192.0.0.192:80"} {
		if _, rep := socksConnect(t, proxy, target, "", ""); rep != socks5RepNotAllowed {
			t.Errorf("CONNECT %s = %#x, want %#x", target, rep, socks5RepNotAllowed)
		}
	}
	if _, rep := socksConnect(t, proxy, "unknown.invalid:80", "", ""); rep != socks5RepHostUnreachable {
		t.Errorf("CONNECT to an unresolvable name = %#x, want %#x", rep, socks5RepHostUnreachable)
	}
	if n := dbConns.Load(); n != 0 {
		t.Errorf("the listener connected to the database %d times", n)
	}
	alerts := rec.wait(t, audit.StreamAgent, audit.EventAlert, 2)
	if alerts[0].Attrs["artex.egress.reason"] != RefusedDatabase || alerts[1].Attrs["artex.egress.reason"] != RefusedLinkLocal {
		t.Errorf("alerts = %v, %v", alerts[0].Attrs, alerts[1].Attrs)
	}
	tcp := rec.wait(t, audit.StreamTarget, audit.EventTCP, 1)
	if len(tcp) != 1 || tcp[0].Attrs["server.address"] != "unknown.invalid" || tcp[0].Attrs["error.type"] != "dns_error" || tcp[0].Severity != audit.SeverityWarn {
		t.Errorf("artex.tcp events = %+v; want one for the unresolvable name only", tcp)
	}
	if rows, _, _ := tr.ListRawTCPStreams(RawTCPFilter{}); len(rows) != 0 {
		t.Errorf("refused connections recorded %d streams", len(rows))
	}
}

func TestSOCKS5DialFailureAudited(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	tr := openTestTraffic(t)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	proxy := startSOCKS5(t, tr, SOCKS5Config{})

	if _, rep := socksConnect(t, proxy, closed, "", ""); rep != socks5RepConnectionRefused {
		t.Fatalf("reply = %#x, want connection refused", rep)
	}
	ev := rec.wait(t, audit.StreamTarget, audit.EventTCP, 1)[0]
	if ev.Severity != audit.SeverityWarn || ev.Attrs["error.type"] != "connect_error" || ev.Attrs["artex.tcp.stream_id"] != nil {
		t.Fatalf("event = %v %v", ev.Severity, ev.Attrs)
	}
}

// The audit record of a stream whose bytes could not be stored says so, like
// the stored row.
func TestSOCKS5AuditsUnstoredStream(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	proxy := startSOCKS5(t, tr, SOCKS5Config{PreviewBytes: 4})
	failBlob(t, tr, []byte("hello over socks"))
	c, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	echo(t, c, "hello over socks")
	c.Close()
	if s := waitStreams(t, tr, 1)[0]; !s.Truncated {
		t.Errorf("stream = %+v, want it truncated", s)
	}
	if ev := rec.wait(t, audit.StreamTarget, audit.EventTCP, 1)[0]; ev.Attrs["artex.tcp.truncated"] != true {
		t.Errorf("audit record = %v, want artex.tcp.truncated", ev.Attrs)
	}
}

func TestSOCKS5StreamsDeletedWithTraffic(t *testing.T) {
	tr := openTestTraffic(t)
	big := make([]byte, DefaultSOCKS5PreviewBytes+1)
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		if _, err := tr.RecordRawTCPStream(RawTCPCapture{Host: h, Port: 22, C2SData: big, C2SBytes: int64(len(big))}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.DeleteHost("a.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHostsExact([]string{"b.example"}); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := tr.ListRawTCPStreams(RawTCPFilter{})
	if len(rows) != 1 || rows[0].Host != "c.example" {
		t.Fatalf("after host deletions: %v", rows)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if n, _ := tr.CountRawTCPStreams(RawTCPFilter{}); n != 0 {
		t.Fatalf("%d streams left after DeleteAll", n)
	}
	var refs int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM blob_refs`).Scan(&refs); err != nil || refs != 0 {
		t.Fatalf("blob refs left = %d, %v", refs, err)
	}
}

// Connections that have not finished their handshake are capped: past the
// cap a new one is closed at once, and a slot frees when a handshake ends.
func TestSOCKS5CapsPendingHandshakes(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 2, HandshakeTimeout: time.Minute})

	var idle []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", proxy)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	// Each accepted connection takes its slot before the next is accepted;
	// writing one byte makes sure both were.
	for _, c := range idle {
		_, _ = c.Write([]byte{socks5Version})
	}
	time.Sleep(100 * time.Millisecond)

	over, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	_ = over.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a connection past the cap was not closed: %v", err)
	}

	for _, c := range idle {
		c.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, rep := socksConnectNoFail(proxy, target)
		if rep == socks5RepSuccess {
			echo(t, c, "ok")
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no slot freed after the pending handshakes closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// socksConnectNoFail is socksConnect without auth that reports a closed
// connection as a failed reply instead of failing the test.
func socksConnectNoFail(proxy, target string) (net.Conn, byte) {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		return nil, socks5RepGeneralFailure
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{socks5Version, 1, socks5AuthNone, socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4}
	req = append(req, net.ParseIP(host).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	var rep [12]byte
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, socks5RepGeneralFailure
	}
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[3] != socks5RepSuccess {
		c.Close()
		return nil, socks5RepGeneralFailure
	}
	_ = c.SetDeadline(time.Time{})
	return c, socks5RepSuccess
}

// A stream stays open while either direction moves bytes, and closes once
// neither has for the idle timeout.
func TestSOCKS5IdleTimeoutCountsBothDirections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for range 6 {
			if _, err := c.Write([]byte("t")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		_, _ = io.Copy(io.Discard, c)
	}()
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{IdleTimeout: 300 * time.Millisecond})

	c, rep := socksConnect(t, proxy, ln.Addr().String(), "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 6)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("the stream closed while the server was sending: %v", err)
	}
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read after the server went quiet returned data")
	}
	if waited := time.Since(start); waited > 3*time.Second {
		t.Fatalf("an idle stream stayed open %v", waited)
	}
}

// silentServer accepts connections and holds them open without a byte.
func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln.Addr().String()
}

// When the client goes away and the target stays silent, the stream ends
// after the half-closed idle time, not the full idle timeout, is recorded
// and frees its slot.
func TestSOCKS5FinishesWhenTheClientCloses(t *testing.T) {
	target := silentServer(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1, IdleTimeout: time.Hour, HalfClosedIdle: 200 * time.Millisecond})

	c, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	_, _ = c.Write([]byte("bye"))
	c.Close()

	if s := waitStreams(t, tr, 1)[0]; s.C2SBytes != 3 {
		t.Fatalf("recorded %d bytes sent, want 3", s.C2SBytes)
	}
	c, rep = socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("the slot was not freed: reply = %#x", rep)
	}
	c.Close()
}

// A stream renews its host's claims while bytes move, not only when it opens.
func TestSOCKS5RenewsClaimsWhileActive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for range 10 {
			if _, err := c.Write([]byte("t")); err != nil {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		_, _ = io.Copy(io.Discard, c)
	}()
	tr := openTestTraffic(t)
	var touches atomic.Int32
	tr.OnExchange(func(string, string) { touches.Add(1) })
	proxy := startSOCKS5(t, tr, SOCKS5Config{touchEvery: 50 * time.Millisecond})

	c, rep := socksConnect(t, proxy, ln.Addr().String(), "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if n := touches.Load(); n < 3 {
		t.Fatalf("claims touched %d times over an active stream, want the open and periodic renewals", n)
	}
	time.Sleep(200 * time.Millisecond)
	quiet := touches.Load()
	time.Sleep(200 * time.Millisecond)
	if n := touches.Load(); n != quiet {
		t.Fatalf("an idle stream kept renewing claims (%d then %d)", quiet, n)
	}
}
