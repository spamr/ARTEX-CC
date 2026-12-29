package traffic

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func countingEcho(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), accepted
}

// sendConnect sends a SOCKS5 greeting, a CONNECT to target and early in one
// write, without waiting for the replies.
func sendConnect(t *testing.T, proxy, target, early string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{socks5Version, 1, socks5AuthNone, socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4}
	req = append(req, net.ParseIP(host).To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(append(req, early...)); err != nil {
		t.Fatal(err)
	}
	return c
}

func connectReply(t *testing.T, c net.Conn) byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var rep [12]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return rep[3]
}

func waitWaiting(t *testing.T, tr *Traffic, n int) {
	t.Helper()
	tr.socksMu.Lock()
	srv := tr.socks
	tr.socksMu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); len(srv.waiting) != n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections waiting, want %d", len(srv.waiting), n)
		}
	}
}

func TestSOCKS5WaitsForASlot(t *testing.T) {
	target, _ := countingEcho(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1, HandshakeTimeout: 200 * time.Millisecond})

	first, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	second := sendConnect(t, proxy, target, "early")
	waitWaiting(t, tr, 1)
	time.Sleep(300 * time.Millisecond) // past the handshake timeout
	first.Close()
	if rep := connectReply(t, second); rep != socks5RepSuccess {
		t.Fatalf("waiting connection: reply = %#x", rep)
	}
	got := make([]byte, len("early"))
	if _, err := io.ReadFull(second, got); err != nil || string(got) != "early" {
		t.Fatalf("data sent while waiting: echoed %q, %v", got, err)
	}
	echo(t, second, "ok")
	second.Close()
	for _, s := range waitStreams(t, tr, 2) {
		if s.C2SBytes != 0 && s.C2SBytes != int64(len("early")+len("ok")) {
			t.Errorf("recorded %d bytes sent", s.C2SBytes)
		}
	}
}

func TestSOCKS5LogsRejectionsAsACount(t *testing.T) {
	buf := captureLogs(t)
	target, accepted := countingEcho(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1, DialTimeout: time.Second})

	first, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	defer first.Close()
	var waiting []net.Conn
	for range socks5WaitingPerSlot {
		waiting = append(waiting, sendConnect(t, proxy, target, ""))
	}
	waitWaiting(t, tr, socks5WaitingPerSlot)
	if rep := connectReply(t, sendConnect(t, proxy, target, "")); rep != socks5RepGeneralFailure {
		t.Errorf("connection past the waiting limit: reply = %#x", rep)
	}
	for _, c := range waiting {
		if rep := connectReply(t, c); rep != socks5RepGeneralFailure {
			t.Errorf("connection that waited in vain: reply = %#x", rep)
		}
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("target got %d connections, want 1", n)
	}
	_ = tr.Close()
	if logs := buf.String(); strings.Count(logs, "socks5 connections rejected") != 1 || !strings.Contains(logs, "count=5") {
		t.Errorf("logs = %s, want one line with a count of 5", logs)
	}
}

func TestSOCKS5ScopeWhileSlotsAreTaken(t *testing.T) {
	target, accepted := countingEcho(t)
	tr := openTestTraffic(t)
	tr.SetEgressPolicy(EgressBlock, nil)
	var inScope atomic.Bool
	inScope.Store(true)
	tr.SetScope(func(host string) ScopeCheck {
		return ScopeCheck{InScope: host == "127.0.0.1" && inScope.Load()}
	})
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1})

	first, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	if rep := connectReply(t, sendConnect(t, proxy, "192.0.2.1:22", "")); rep != socks5RepNotAllowed {
		t.Errorf("out of scope while full: reply = %#x, want it refused without a wait", rep)
	}
	second := sendConnect(t, proxy, target, "")
	waitWaiting(t, tr, 1)
	inScope.Store(false)
	first.Close()
	if rep := connectReply(t, second); rep != socks5RepNotAllowed {
		t.Errorf("host taken out of scope during the wait: reply = %#x", rep)
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("target got %d connections, want 1", n)
	}
}

func TestSOCKS5AlertsWhenTheScopeChangesDuringTheWait(t *testing.T) {
	for _, c := range []struct {
		leaves bool
		alerts int
	}{{false, 0}, {true, 1}} {
		target := echoServer(t)
		tr := openTestTraffic(t)
		fa := &fakeAuditor{}
		tr.SetAudit(fa)
		tr.SetEgressPolicy(EgressAlert, nil)
		var inScope atomic.Bool
		inScope.Store(true)
		tr.SetScope(func(string) ScopeCheck { return ScopeCheck{InScope: inScope.Load()} })
		proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1})

		first, rep := socksConnect(t, proxy, target, "", "")
		if rep != socks5RepSuccess {
			t.Fatalf("reply = %#x", rep)
		}
		second := sendConnect(t, proxy, target, "")
		waitWaiting(t, tr, 1)
		inScope.Store(!c.leaves)
		first.Close()
		if rep := connectReply(t, second); rep != socks5RepSuccess {
			t.Errorf("leaves the scope %v: reply = %#x, want it relayed under alert", c.leaves, rep)
		}
		if n := len(scopeAlerts(fa)); n != c.alerts {
			t.Errorf("leaves the scope %v: %d scope.out alerts, want %d", c.leaves, n, c.alerts)
		}
	}
}

func TestSOCKS5WaitingClientsLeaveAndShutdown(t *testing.T) {
	target, accepted := countingEcho(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1})

	first, rep := socksConnect(t, proxy, target, "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
	defer first.Close()
	gone := sendConnect(t, proxy, target, "")
	waitWaiting(t, tr, 1)
	gone.Close()
	waitWaiting(t, tr, 0)

	sendConnect(t, proxy, target, "")
	sendConnect(t, proxy, target, "early")
	waitWaiting(t, tr, 2)
	closed := make(chan struct{})
	go func() {
		_ = tr.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("waiting connections hold up the shutdown")
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("target got %d connections, want 1", n)
	}
}

func TestSOCKS5WaitsForAHandshakeToEnd(t *testing.T) {
	target := echoServer(t)
	tr := openTestTraffic(t)
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxConcurrent: 1, HandshakeTimeout: 300 * time.Millisecond})

	idle, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if rep := connectReply(t, sendConnect(t, proxy, target, "")); rep != socks5RepSuccess {
		t.Fatalf("reply = %#x", rep)
	}
}
