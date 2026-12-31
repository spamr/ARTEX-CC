package traffic

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

// zonedProxy is a proxy whose Anthropic hosts and allow list hold wildcards
// that the zones in these tests end in.
func zonedProxy(t *testing.T, policy EgressPolicy) (*Traffic, *streamRecorder) {
	t.Helper()
	tr := startProxy(t)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: append([]string{"*.gw.example"}, DefaultAnthropicHosts...)}); err != nil {
		t.Fatal(err)
	}
	allow, err := EgressAllowList("*.pypi.example")
	if err != nil {
		t.Fatal(err)
	}
	tr.SetEgressPolicy(policy, allow)
	tr.SetScope(scopeOf("in.example"))
	return tr, rec
}

var wildcardZones = []string{".anthropic.com", ".gw.example", ".pypi.example", ".ANTHROPIC.com."}

func connectReq(authority string) string {
	return "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n"
}

func getReq(authority string) string {
	return "GET http://" + authority + "/x HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n"
}

// A zone can hold any text, so an address whose zone ends in an Anthropic or
// allowed domain is still the address, out of scope.
func TestEgressBlocksZonedAddress(t *testing.T) {
	target, hits := countingTarget(t, false)
	port := strings.TrimPrefix(target.URL, "http://127.0.0.1:")
	for _, zone := range wildcardZones {
		tr, rec := zonedProxy(t, EgressBlock)
		socks := startSOCKS5(t, tr, SOCKS5Config{})
		authority := "[::ffff:127.0.0.1%25" + zone + "]:" + port
		if code, body := rawProxyRequest(t, tr, getReq(authority)); code != http.StatusForbidden || body != egressBlockedMessage {
			t.Errorf("zone %s: GET = %d %q, want 403", zone, code, body)
		}
		if code, body := rawProxyRequest(t, tr, connectReq(authority)); code != http.StatusForbidden || body != egressBlockedMessage {
			t.Errorf("zone %s: CONNECT = %d %q, want 403", zone, code, body)
		}
		for _, ip := range []string{"::1", "::ffff:127.0.0.1"} {
			if _, rep := socksConnect(t, socks, "["+ip+"%"+zone+"]:"+port, "", ""); rep != socks5RepNotAllowed {
				t.Errorf("zone %s: SOCKS5 CONNECT to %s = %#x, want %#x", zone, ip, rep, socks5RepNotAllowed)
			}
		}
		alerts := rec.wait(t, audit.StreamTarget, audit.EventAlert, 4)
		if len(alerts) != 4 {
			t.Fatalf("zone %s: %d alerts, want 4", zone, len(alerts))
		}
		for _, a := range alerts {
			if a.Attrs["security_rule.name"] != "scope.out" {
				t.Errorf("zone %s: alert %v, want scope.out", zone, a.Attrs["security_rule.name"])
			}
			wantScopeAttrs(t, "zone "+zone, a.Attrs, false, destOther, actionBlock, "")
		}
		if n := rec.count(audit.StreamAnthropic); n != 0 {
			t.Errorf("zone %s: %d records on the anthropic stream", zone, n)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the out-of-scope target got %d requests", n)
	}
}

func TestEgressRecordsZonedAddressAsTarget(t *testing.T) {
	target, _ := countingTarget(t, false)
	port := strings.TrimPrefix(target.URL, "http://127.0.0.1:")
	for _, zone := range wildcardZones {
		tr, rec := zonedProxy(t, EgressAlert)
		if code, _ := rawProxyRequest(t, tr, getReq("[::ffff:127.0.0.1%25"+zone+"]:"+port)); code != http.StatusOK {
			t.Fatalf("zone %s: GET = %d, want 200", zone, code)
		}
		ev := rec.wait(t, audit.StreamTarget, audit.EventHTTP, 1)[0]
		wantScopeAttrs(t, "zone "+zone+" record", ev.Attrs, false, destOther, actionFlag, "")
		if n := rec.named(audit.StreamTarget, audit.EventAlert); n != 1 {
			t.Errorf("zone %s: %d alerts, want one scope.out", zone, n)
		}
		if n, err := tr.Count(); n != 1 || err != nil {
			t.Errorf("zone %s: %d exchanges recorded (%v), want 1", zone, n, err)
		}
		if n := rec.count(audit.StreamAnthropic); n != 0 {
			t.Errorf("zone %s: %d records on the anthropic stream", zone, n)
		}
	}
}

func TestSOCKS5RecordsZonedAddressAsTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	tr, rec := zonedProxy(t, EgressAlert)
	socks := startSOCKS5(t, tr, SOCKS5Config{})
	c, rep := socksConnect(t, socks, fmt.Sprintf("[::1%%.anthropic.com]:%d", ln.Addr().(*net.TCPAddr).Port), "", "")
	if rep != socks5RepSuccess {
		t.Fatalf("CONNECT = %#x, want success", rep)
	}
	// socksConnect reads a reply with an IPv4 address; this one's is IPv6.
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	echo(t, c, "ping")
	c.Close()
	ev := rec.wait(t, audit.StreamTarget, audit.EventTCP, 1)[0]
	wantScopeAttrs(t, "record", ev.Attrs, false, destOther, actionFlag, "")
	if got := waitStreams(t, tr, 1); len(got) != 1 {
		t.Errorf("%d streams recorded, want 1", len(got))
	}
	if n := rec.count(audit.StreamAnthropic); n != 0 {
		t.Errorf("%d records on the anthropic stream", n)
	}
}

// Only a gateway the operator named is reached at a link-local address, not
// one whose zone ends in the domain of a wildcard entry.
func TestProxyRefusesZonedLinkLocalUnderWildcardGateway(t *testing.T) {
	tr := startProxy(t)
	alerts := &alertSink{}
	tr.SetAudit(alerts)
	tr.SetRefusals(&Refusals{})
	hosts := append([]string{"*.gw.example", "[fe80::2%eth9]:8443"}, DefaultAnthropicHosts...)
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: hosts}); err != nil {
		t.Fatal(err)
	}
	socks := startSOCKS5(t, tr, SOCKS5Config{})
	for i, authority := range []string{"[::ffff:169.254.169.254%25.gw.example]:80", "[fe80::1%25.gw.example]:80"} {
		if code, body := rawProxyRequest(t, tr, connectReq(authority)); code != http.StatusForbidden || !strings.Contains(body, "link-local") {
			t.Errorf("CONNECT %s = %d %q, want 403", authority, code, body)
		}
		if code, body := rawProxyRequest(t, tr, getReq(authority)); code != http.StatusForbidden || !strings.Contains(body, "link-local") {
			t.Errorf("GET %s = %d %q, want 403", authority, code, body)
		}
		if _, rep := socksConnect(t, socks, strings.Replace(authority, "%25", "%", 1), "", ""); rep != socks5RepNotAllowed {
			t.Errorf("SOCKS5 CONNECT %s = %#x, want %#x", authority, rep, socks5RepNotAllowed)
		}
		if got := alerts.reasons(); len(got) != i+1 || got[i] != RefusedLinkLocal {
			t.Errorf("alert reasons = %v, want %d %q", got, i+1, RefusedLinkLocal)
		}
	}
	if why, _, _, err := tr.refusal(t.Context(), "fe80::2%eth9", 8443); why != "" || err != nil {
		t.Errorf("a gateway named by its zoned address: refused %q (%v)", why, err)
	}
}

func TestHostSetZonedAddress(t *testing.T) {
	s := newHostSet([]string{"*.example.com", "192.0.2.0/24", "fe80::/10", "fe80::1%eth0", "*.0.113.9"})
	for host, want := range map[string]bool{
		"www.example.com":                 true,
		"192.0.2.7":                       true,
		"::ffff:192.0.2.7":                true,
		"::ffff:192.0.2.7%30":             true,
		"::ffff:203.0.113.7%30":           false,
		"fe80::5":                         true,
		"fe80::5%eth0":                    false,
		"fe80::1%eth0":                    true,
		"::ffff:203.0.113.9%.example.com": false,
		"2001:db8::9%.example.com":        false,
		"2001:db8::9%x.example.com.":      false,
		"203.0.113.9":                     false,
	} {
		if got := s.has(host, 443); got != want {
			t.Errorf("has(%s) = %v, want %v", host, got, want)
		}
	}
	m := newHostMatcher([]string{"fe80::1%eth0", "*.example.com"})
	if !m.match(&url.URL{Host: "[fe80::1%eth0]:443"}) || m.match(&url.URL{Host: "[fe80::1%eth0.example.com]:443"}) {
		t.Error("only the zoned address named exactly should match")
	}
}
