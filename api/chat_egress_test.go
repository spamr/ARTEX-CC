package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestResolveEgress(t *testing.T) {
	for in, want := range map[string]string{"": EgressOff, "off": EgressOff, " Proxy ": EgressProxy, "scope": EgressScope} {
		got, err := ResolveEgress(func(string) string { return in })
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ResolveEgress(func(string) string { return "block" }); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

func TestEgressUnavailable(t *testing.T) {
	if r := EgressUnavailable(false, true); !strings.Contains(r, "executor uids") {
		t.Errorf("no drop: %q", r)
	}
	if r := EgressUnavailable(true, false); !strings.Contains(r, "--proxy") {
		t.Errorf("no proxy: %q", r)
	}
	if r := EgressUnavailable(false, false); !strings.Contains(r, "executor uids") || !strings.Contains(r, "--proxy") {
		t.Errorf("no drop and no proxy: %q does not name both", r)
	}
	if r := EgressUnavailable(true, true); r != "" {
		t.Errorf("available: %q", r)
	}
}

func TestEgressRules(t *testing.T) {
	ns := []netip.Addr{netip.MustParseAddr("127.0.0.11"), netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}
	allow := []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	want4 := `*filter
:ARTEX-EXEC - [0:0]
-A ARTEX-EXEC -o lo -j RETURN
-A ARTEX-EXEC -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A ARTEX-EXEC -d 192.0.2.53/32 -p udp --dport 53 -j RETURN
-A ARTEX-EXEC -d 192.0.2.53/32 -p tcp --dport 53 -j RETURN
-A ARTEX-EXEC -d 10.10.0.0/24 -j RETURN
-A ARTEX-EXEC -j REJECT --reject-with icmp-admin-prohibited
COMMIT
`
	if got := egressRules(false, "ARTEX-EXEC", closedPorts{}, ns, nil, allow); got != want4 {
		t.Errorf("IPv4 rules:\n%s\nwant:\n%s", got, want4)
	}
	want6 := `*filter
:ARTEX-EXEC - [0:0]
-A ARTEX-EXEC -m addrtype ! --src-type LOCAL -j DROP
-A ARTEX-EXEC -o lo -j RETURN
-A ARTEX-EXEC -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A ARTEX-EXEC -d 2001:db8::53/128 -p udp --dport 53 -j RETURN
-A ARTEX-EXEC -d 2001:db8::53/128 -p tcp --dport 53 -j RETURN
-A ARTEX-EXEC -d 2001:db8:1::/64 -j RETURN
-A ARTEX-EXEC -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
`
	if got := egressRules(true, "ARTEX-EXEC", closedPorts{}, ns, nil, allow); got != want6 {
		t.Errorf("IPv6 rules:\n%s\nwant:\n%s", got, want6)
	}
	for _, v6 := range []bool{false, true} {
		if got := egressRules(v6, "ARTEX-EXEC", closedPorts{}, ns, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.80:8788"), netip.MustParseAddrPort("[2001:db8::80]:8788")}, allow); strings.Contains(got, "ACCEPT") {
			t.Errorf("the chain accepts traffic, which would skip the rest of OUTPUT:\n%s", got)
		}
	}
	if got := egressRules(false, "ARTEX-EXEC", closedPorts{}, nil, nil, nil); strings.Contains(got, " -d ") {
		t.Errorf("proxy mode without resolvers allows a destination:\n%s", got)
	}
}

func TestEgressRulesProxyBeyondLoopback(t *testing.T) {
	proxies := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.80:8788"), netip.MustParseAddrPort("[2001:db8::80]:8788")}
	want4 := `*filter
:ARTEX-EXEC - [0:0]
-A ARTEX-EXEC -o lo -j RETURN
-A ARTEX-EXEC -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A ARTEX-EXEC -d 192.0.2.80/32 -p tcp --dport 8788 -j RETURN
-A ARTEX-EXEC -j REJECT --reject-with icmp-admin-prohibited
COMMIT
`
	if got := egressRules(false, "ARTEX-EXEC", closedPorts{}, nil, proxies, nil); got != want4 {
		t.Errorf("IPv4 rules:\n%s\nwant:\n%s", got, want4)
	}
	if got := egressRules(true, "ARTEX-EXEC", closedPorts{}, nil, proxies, nil); !strings.Contains(got, "-A ARTEX-EXEC -d 2001:db8::80/128 -p tcp --dport 8788 -j RETURN\n") || strings.Contains(got, "192.0.2.80") {
		t.Errorf("IPv6 rules:\n%s", got)
	}
}

func TestEgressRulesClosedPorts(t *testing.T) {
	closed := closedPorts{all: []uint16{5432}, base: []uint16{9400}, baseUID: 10001}
	for _, tc := range []struct {
		v6     bool
		forged string
		reject string
	}{{false, "", "icmp-admin-prohibited"}, {true, "-A ARTEX-EXEC -m addrtype ! --src-type LOCAL -j DROP\n", "icmp6-adm-prohibited"}} {
		want := `*filter
:ARTEX-EXEC - [0:0]
` + tc.forged + `-A ARTEX-EXEC -p tcp --dport 5432 -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset
-A ARTEX-EXEC -p tcp --dport 9400 -m owner --uid-owner 10001 -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset
-A ARTEX-EXEC -o lo -j RETURN
-A ARTEX-EXEC -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A ARTEX-EXEC -j REJECT --reject-with ` + tc.reject + `
COMMIT
`
		if got := egressRules(tc.v6, "ARTEX-EXEC", closed, nil, nil, nil); got != want {
			t.Errorf("v6 %v rules:\n%s\nwant:\n%s", tc.v6, got, want)
		}
	}
}

func TestExecFirewallKeepsClosedPorts(t *testing.T) {
	ff := newFakeFirewall()
	ff.CloseLocalPorts([]uint16{5432}, []uint16{9400}, false)
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"iptables-restore", "ip6tables-restore"} {
		if got := ff.restores(cmd); len(got) != 1 || !strings.Contains(got[0], "-A ARTEX-EXEC-0a1b2c3d -p tcp --dport 5432 -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset | -A ARTEX-EXEC-0a1b2c3d -p tcp --dport 9400 -m owner --uid-owner 10001 -m addrtype") {
			t.Errorf("%s install:\n%s", cmd, strings.Join(got, "\n"))
		}
	}
	ff.listInstalled(nil)
	ff.calls = nil
	if restored, err := ff.Update(nil); err != nil || restored != nil || len(ff.restores("iptables-restore")) != 0 {
		t.Errorf("an intact chain with closed ports was restored: %v, %v, %v", ff.calls, restored, err)
	}
	ff.listing["iptables"] = strings.Replace(ff.listing["iptables"], "-A "+ff.chain+" -p tcp -m tcp --dport 5432 -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset\n", "", 1)
	if restored, err := ff.Update(nil); err != nil || !slices.Equal(repairDetails(restored), []string{"restored iptables: the chain's rules were changed"}) {
		t.Errorf("a removed closed-port rule: %v, %v", repairDetails(restored), err)
	}
}

func TestLocalPorts(t *testing.T) {
	defer func(o func(netip.Addr) bool) { ownHostAddress = o }(ownHostAddress)
	ownHostAddress = func(a netip.Addr) bool {
		return a.IsUnspecified() || a == netip.MustParseAddr("192.168.1.20")
	}
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "db.home":
			return []netip.Addr{netip.MustParseAddr("192.168.1.20")}, nil
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		case "db.lan":
			return []netip.Addr{netip.MustParseAddr("192.0.2.5")}, nil
		}
		return nil, errors.New("no such host")
	}
	for _, tc := range []struct {
		endpoints []string
		want      []uint16
		fails     bool
	}{
		{[]string{"localhost:5432"}, []uint16{5432}, false},
		{[]string{"127.0.0.1:5433", "[::1]:5433", "[::ffff:127.0.0.1]:5434"}, []uint16{5433, 5434}, false},
		{[]string{"db.lan:5432", "postgres:5432", "192.0.2.6:5432"}, nil, true},
		{[]string{"db.lan:5432", "192.0.2.6:5432"}, nil, false},
		{[]string{"192.168.1.20:5435", "db.home:5436", "0.0.0.0:5437", "[::]:5438"}, []uint16{5435, 5436, 5437, 5438}, false},
		{nil, nil, false},
	} {
		got, err := LocalPorts(context.Background(), tc.endpoints, lookup)
		if !slices.Equal(got, tc.want) || (err != nil) != tc.fails {
			t.Errorf("%v: got %v, %v; want %v, error %v", tc.endpoints, got, err, tc.want, tc.fails)
		}
	}
}

func TestProxyEgress(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "proxy.lan":
			return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.80"), netip.MustParseAddr("127.0.1.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	for listen, want := range map[string][]string{
		"127.0.0.1:8788":      nil,
		"localhost:8788":      nil,
		"[::1]:8788":          nil,
		"0.0.0.0:8788":        nil,
		"[::]:8788":           nil,
		"192.0.2.80:8788":     {"192.0.2.80:8788"},
		"[2001:db8::80]:8788": {"[2001:db8::80]:8788"},
		"proxy.lan:8788":      {"192.0.2.80:8788"},
	} {
		got, err := ProxyEgress(context.Background(), listen, lookup)
		if err != nil {
			t.Errorf("%s: %v", listen, err)
			continue
		}
		var gotS []string
		for _, a := range got {
			gotS = append(gotS, a.String())
		}
		if !slices.Equal(gotS, want) {
			t.Errorf("%s: got %v, want %v", listen, gotS, want)
		}
	}
	if _, err := ProxyEgress(context.Background(), "gone.lan:8788", lookup); err == nil {
		t.Error("an unresolvable proxy host was accepted")
	}
}

func TestScopeEgress(t *testing.T) {
	rules := []tools.ScopeRule{
		{Kind: "ip", Value: "10.0.0.5/32"},
		{Kind: "cidr", Value: "10.0.20.0/24"},
		{Kind: "cidr", Value: "10.0.20.7/24"},
		{Kind: "ip", Value: "::ffff:192.0.2.9/128"},
		{Kind: "root_domain", Value: "example.com"},
		{Kind: "subdomain", Value: "*.lab.example.com"},
		{Kind: "domain", Value: "gone.example"},
		{Kind: "subdomain", Value: "192.0.2.1"},
		{Kind: "refused", Value: "com"},
		{Kind: "company", Value: "Acme"},
	}
	var looked []string
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		looked = append(looked, host)
		switch host {
		case "example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")}, nil
		case "lab.example.com":
			return []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.20"), netip.MustParseAddr("0.0.0.0")}, nil
		}
		return nil, errors.New("no such host")
	}
	var got []string
	for _, p := range NewScopeEgress(true, nil).Allow(context.Background(), rules, lookup) {
		got = append(got, p.String())
	}
	want := []string{"10.0.0.5/32", "10.0.20.0/24", "192.0.2.1/32", "192.0.2.9/32", "203.0.113.10/32", "203.0.113.20/32", "2001:db8::10/128"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if wantLooked := []string{"example.com", "lab.example.com", "gone.example"}; !slices.Equal(looked, wantLooked) {
		t.Errorf("looked up %v, want %v", looked, wantLooked)
	}
}

func TestResolveEgressPin(t *testing.T) {
	for in, want := range map[string]bool{"": true, "on": true, " OFF ": false} {
		got, err := ResolveEgressPin(func(string) string { return in })
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ResolveEgressPin(func(string) string { return "maybe" }); err == nil {
		t.Error("an unknown value was accepted")
	}
}

func TestPinDomains(t *testing.T) {
	type step struct {
		resolved map[string][]string
		allow    []string
		moved    []string
	}
	ipScope := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:a::/48")}
	for _, tc := range []struct {
		name  string
		pin   bool
		steps []step
	}{
		{"first resolution pins whatever it returns", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1", "10.0.0.9"}}, []string{"10.0.0.0/24", "10.0.0.9/32", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
		}},
		{"unchanged", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
		}},
		{"moved outside IP scope stays on the proxy and alerts once", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "2001:db8:a::/48"}, []string{"203.0.113.66"}},
			{map[string][]string{"a.test": {"203.0.113.66", "198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
		}},
		{"moved inside IP scope", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"10.0.0.20"}}, []string{"10.0.0.0/24", "10.0.0.20/32", "2001:db8:a::/48"}, nil},
		}},
		{"a failed lookup keeps the pin", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": nil}, []string{"10.0.0.0/24", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "2001:db8:a::/48"}, []string{"203.0.113.66"}},
		}},
		{"rule removed and added again pins afresh", true, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "2001:db8:a::/48"}, []string{"203.0.113.66"}},
			{map[string][]string{}, []string{"10.0.0.0/24", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "203.0.113.66/32", "2001:db8:a::/48"}, nil},
		}},
		{"IPv6", true, []step{
			{map[string][]string{"a.test": {"2001:db8:1::1"}}, []string{"10.0.0.0/24", "2001:db8:1::1/128", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"2001:db8:1::1", "2001:db8:66::1", "2001:db8:a::5"}}, []string{"10.0.0.0/24", "2001:db8:1::1/128", "2001:db8:a::/48", "2001:db8:a::5/128"}, []string{"2001:db8:66::1"}},
		}},
		{"pinning off allows the move but still alerts", false, []step{
			{map[string][]string{"a.test": {"198.51.100.1"}}, []string{"10.0.0.0/24", "198.51.100.1/32", "2001:db8:a::/48"}, nil},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "203.0.113.66/32", "2001:db8:a::/48"}, []string{"203.0.113.66"}},
			{map[string][]string{"a.test": {"203.0.113.66"}}, []string{"10.0.0.0/24", "203.0.113.66/32", "2001:db8:a::/48"}, nil},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pins map[string]domainPin
			for i, st := range tc.steps {
				var domains []domainResolution
				for name, addrs := range st.resolved {
					d := domainResolution{kind: "domain", value: name, name: name}
					for _, a := range addrs {
						d.addrs = append(d.addrs, netip.MustParseAddr(a))
					}
					domains = append(domains, d)
				}
				allow, next, moved := pinDomains(pins, ipScope, domains, tc.pin)
				pins = next
				var gotAllow, gotMoved []string
				for _, p := range allow {
					gotAllow = append(gotAllow, p.String())
				}
				for _, m := range moved {
					gotMoved = append(gotMoved, m.Addr.String())
					if m.Allowed == tc.pin || m.Name != "a.test" || len(m.Pinned) == 0 {
						t.Errorf("step %d: move %+v", i, m)
					}
				}
				if !slices.Equal(gotAllow, st.allow) {
					t.Errorf("step %d: allow %v, want %v", i, gotAllow, st.allow)
				}
				if !slices.Equal(gotMoved, st.moved) {
					t.Errorf("step %d: moved %v, want %v", i, gotMoved, st.moved)
				}
			}
		})
	}
}

type fakeAuditor struct {
	streams []audit.Stream
	events  []audit.Event
}

func (f *fakeAuditor) Emit(stream audit.Stream, ev audit.Event) error {
	f.streams = append(f.streams, stream)
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAuditor) Alert(stream audit.Stream, a audit.Alert) error {
	return f.Emit(stream, a.Event())
}

func TestScopeEgressAlertsOnMove(t *testing.T) {
	addr := "198.51.100.1"
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(addr)}, nil
	}
	rules := []tools.ScopeRule{{Kind: "root_domain", Value: "target.test"}}
	fa := &fakeAuditor{}
	s := NewScopeEgress(true, EgressMoveAlert(fa))
	s.Allow(context.Background(), rules, lookup)
	addr = "203.0.113.66"
	for range 3 {
		if got := s.Allow(context.Background(), rules, lookup); len(got) != 0 {
			t.Fatalf("moved address allowed: %v", got)
		}
	}
	if len(fa.events) != 1 {
		t.Fatalf("got %d alerts, want 1", len(fa.events))
	}
	ev := fa.events[0]
	if fa.streams[0] != audit.StreamAgent || ev.Name != "artex.alert" || ev.Severity != audit.SeverityWarn {
		t.Errorf("stream %q, event %q, severity %d", fa.streams[0], ev.Name, ev.Severity)
	}
	for k, want := range map[string]any{
		"security_rule.name":   "egress.scope_dns_moved",
		"artex.alert.severity": "warning",
		"artex.scope_rule":     "target.test",
		"server.address":       "target.test",
		"artex.egress.address": "203.0.113.66",
		"artex.egress.action":  "proxy_only",
	} {
		if ev.Attrs[k] != want {
			t.Errorf("%s = %v, want %v", k, ev.Attrs[k], want)
		}
	}
	if got, _ := ev.Attrs["artex.egress.pinned_addresses"].([]string); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Errorf("pinned addresses %v", ev.Attrs["artex.egress.pinned_addresses"])
	}
	if !strings.Contains(ev.Body, "recording proxy") {
		t.Errorf("body %q", ev.Body)
	}
}

func TestScopeEgressPinsByName(t *testing.T) {
	addr := "198.51.100.1"
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(addr)}, nil
	}
	fa := &fakeAuditor{}
	s := NewScopeEgress(true, EgressMoveAlert(fa))
	s.Allow(context.Background(), []tools.ScopeRule{{Kind: "domain", Value: "a.test"}}, lookup)
	addr = "203.0.113.66"
	rules := []tools.ScopeRule{{Kind: "domain", Value: "a.test"}, {Kind: "root_domain", Value: "*.A.test."}}
	for range 2 {
		if got := s.Allow(context.Background(), rules, lookup); len(got) != 0 {
			t.Fatalf("a rule added after the move allowed it: %v", got)
		}
	}
	if len(fa.events) != 1 {
		t.Errorf("got %d alerts, want 1", len(fa.events))
	}
}

func TestScopeEgressBoundsMoveReports(t *testing.T) {
	n := 0
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		n++
		return []netip.Addr{netip.AddrFrom4([4]byte{203, 0, byte(n >> 8), byte(n)})}, nil
	}
	var moves int
	s := NewScopeEgress(true, func(DNSMove) { moves++ })
	rules := []tools.ScopeRule{{Kind: "domain", Value: "a.test"}}
	for range maxDNSMoveReports * 3 {
		s.Allow(context.Background(), rules, lookup)
	}
	if moves != maxDNSMoveReports || len(s.pins["a.test"].reported) != maxDNSMoveReports {
		t.Errorf("got %d moves and %d reported, want %d", moves, len(s.pins["a.test"].reported), maxDNSMoveReports)
	}
}

func TestNameservers(t *testing.T) {
	conf := "# generated\nsearch lan\nnameserver 127.0.0.11\nnameserver  fe80::1%eth0\nnameserver bogus\noptions ndots:0\n"
	var got []string
	for _, a := range Nameservers([]byte(conf)) {
		got = append(got, a.String())
	}
	if want := []string{"127.0.0.11", "fe80::1%eth0"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	rules := egressRules(true, "ARTEX-EXEC", closedPorts{}, Nameservers([]byte(conf)), nil, nil)
	if !strings.Contains(rules, "-d fe80::1/128 -p udp --dport 53") {
		t.Errorf("zone not stripped:\n%s", rules)
	}
}

// fakeFirewall is a firewall for uids 10001-60000 owned by pid 100 in pid
// namespace 4026531836. Its iptables calls are recorded with stdin's lines
// joined by " | ", and fail when their command and first argument are in
// failing.
type fakeFirewall struct {
	*ExecFirewall
	calls    []string
	failing  map[string]bool
	listing  map[string]string
	live     map[int]bool
	ipv6     bool
	on6      map[uint16]bool
	warnings []string
	sweeps   [][2]int
	sweepErr error
}

func newFakeFirewall() *fakeFirewall {
	ff := &fakeFirewall{ExecFirewall: NewExecFirewall(10001, nil, nil), failing: map[string]bool{}, listing: map[string]string{}, live: map[int]bool{}}
	ff.chain, ff.pid, ff.pidNS = "ARTEX-EXEC-0a1b2c3d", 100, "4026531836"
	ff.run = func(stdin string, args ...string) (string, error) {
		c := strings.Join(args, " ")
		if stdin != "" {
			c += " <" + strings.Join(strings.Split(strings.TrimSuffix(stdin, "\n"), "\n"), " | ")
		}
		ff.calls = append(ff.calls, c)
		if ff.failing[args[0]+" "+args[1]] || ff.failing[strings.Join(args, " ")] {
			return "", errors.New("failed")
		}
		if args[1] == "-S" && len(args) == 2 {
			return ff.listing[args[0]], nil
		}
		if args[1] == "-S" {
			return listOneChain(ff.listing[args[0]], args[0], args[2])
		}
		return "", nil
	}
	ff.alive = func(pid int) bool { return ff.live[pid] }
	ff.ipv6InUse = func() bool { return ff.ipv6 }
	ff.listening6 = func(p uint16) bool { return ff.on6[p] }
	ff.warn = func(msg string, _ ...any) { ff.warnings = append(ff.warnings, msg) }
	ff.sweep = func(from, to int) (int, error) {
		ff.sweeps = append(ff.sweeps, [2]int{from, to})
		return 0, ff.sweepErr
	}
	return ff
}

// listOneChain is what iptables -S chain prints, given iptables -S output:
// the chain's policy or -N line and its rules, or the error for a chain
// that does not exist.
func listOneChain(listing, cmd, chain string) (string, error) {
	var out string
	found := false
	for line := range strings.SplitSeq(listing, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[1] == chain {
			out += line + "\n"
			found = found || f[0] == "-N" || f[0] == "-P"
		}
	}
	if !found {
		return "", fmt.Errorf("%s -S %s: exit status 1: %s: No chain/target/match by that name.", cmd, chain, cmd)
	}
	return out, nil
}

// listInstalled makes iptables -S and ip6tables -S list the firewall as
// installed with allow, written the way iptables prints it, after a Docker
// rule already in OUTPUT.
func (ff *fakeFirewall) listInstalled(allow []netip.Prefix) {
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, allow, ff.jumpLine())
	}
}

func (ff *fakeFirewall) jumpLine() string {
	return `-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=100:pidns=4026531836" -j ` + ff.chain
}

func (ff *fakeFirewall) listingWith(v6 bool, allow []netip.Prefix, output ...string) string {
	out := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N DOCKER\n-N " + ff.chain + "\n"
	for _, l := range output {
		out += l + "\n"
	}
	out += "-A OUTPUT -d 127.0.0.11/32 -j DOCKER\n"
	r := strings.NewReplacer("-p udp --dport", "-p udp -m udp --dport", "-p tcp --dport", "-p tcp -m tcp --dport", "ESTABLISHED,RELATED", "RELATED,ESTABLISHED")
	for line := range strings.SplitSeq(egressRules(v6, ff.chain, ff.closed, ff.nameservers, ff.proxies, allow), "\n") {
		if strings.HasPrefix(line, "-A ") {
			out += r.Replace(line) + "\n"
		}
	}
	return out
}

func (ff *fakeFirewall) restores(cmd string) []string {
	var out []string
	for _, c := range ff.calls {
		if strings.HasPrefix(c, cmd+" --noflush <") {
			out = append(out, c)
		}
	}
	return out
}

func TestExecFirewall(t *testing.T) {
	ff := newFakeFirewall()
	jump := "-m owner --uid-owner 10001-60000 -m comment --comment artex-cc:pid=100:pidns=4026531836 -j ARTEX-EXEC-0a1b2c3d"
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	if got := ff.restores("iptables-restore"); len(got) != 1 || !strings.Contains(got[0], ":ARTEX-EXEC-0a1b2c3d - [0:0]") || !strings.HasSuffix(got[0], " | -I OUTPUT 1 "+jump+" | COMMIT") {
		t.Errorf("IPv4 install did not hook the chain in the same restore:\n%s", strings.Join(ff.calls, "\n"))
	}
	if got := ff.restores("ip6tables-restore"); len(got) != 1 || !strings.Contains(got[0], "icmp6-adm-prohibited | -I OUTPUT 1 "+jump) {
		t.Errorf("IPv6 install:\n%s", strings.Join(ff.calls, "\n"))
	}
	if ff.IPv4Only() {
		t.Error("IPv4Only after a full install")
	}

	ff.listInstalled(nil)
	ff.calls = nil
	if restored, err := ff.Update(nil); err != nil || restored != nil || !slices.Equal(ff.calls, []string{"iptables -S OUTPUT", "iptables -S ARTEX-EXEC-0a1b2c3d", "ip6tables -S OUTPUT", "ip6tables -S ARTEX-EXEC-0a1b2c3d"}) {
		t.Errorf("unchanged update ran %v, %v, %v", ff.calls, restored, err)
	}
	ff.calls = nil
	if restored, err := ff.Update([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); err != nil || restored != nil || len(ff.restores("iptables-restore")) != 1 || len(ff.restores("ip6tables-restore")) != 0 || strings.Contains(strings.Join(ff.restores("iptables-restore"), ""), "OUTPUT") {
		t.Errorf("changed update ran %v, %v, %v", ff.calls, restored, err)
	}

	ff.calls = nil
	ff.Remove()
	want := []string{
		"iptables -D OUTPUT " + jump,
		"iptables -F ARTEX-EXEC-0a1b2c3d",
		"iptables -X ARTEX-EXEC-0a1b2c3d",
		"ip6tables -D OUTPUT " + jump,
		"ip6tables -F ARTEX-EXEC-0a1b2c3d",
		"ip6tables -X ARTEX-EXEC-0a1b2c3d",
	}
	if !slices.Equal(ff.calls, want) {
		t.Errorf("remove:\n%s\nwant:\n%s", strings.Join(ff.calls, "\n"), strings.Join(want, "\n"))
	}
}

func repairDetails(repairs []EgressRepair) []string {
	var out []string
	for _, r := range repairs {
		out = append(out, r.Kind+" "+r.Detail)
	}
	return out
}

func TestExecFirewallUpdatePutsBackWhatWasRemoved(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	jump := "-m owner --uid-owner 10001-60000 -m comment --comment artex-cc:pid=100:pidns=4026531836 -j ARTEX-EXEC-0a1b2c3d"
	acceptChain := "-N ARTEX-EXEC-0f0f0f0f\n-A ARTEX-EXEC-0f0f0f0f -d 10.9.0.0/16 -j ACCEPT\n-A ARTEX-EXEC-0f0f0f0f -j REJECT\n"
	foreign := `-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=300:pidns=9999" -j ARTEX-EXEC-0f0f0f0f`
	for _, tc := range []struct {
		name     string
		listing  func(ff *fakeFirewall) string
		hook     bool
		deletes  int
		restored string
	}{
		{"OUTPUT flushed", func(ff *fakeFirewall) string { return ff.listingWith(false, allow) }, true, 0, "jump to the chain was missing"},
		{"chain deleted", func(ff *fakeFirewall) string {
			return strings.ReplaceAll(strings.ReplaceAll(ff.listingWith(false, nil), "-A "+ff.chain, "#"), "-N "+ff.chain, "#")
		}, true, 0, "jump to the chain was missing"},
		{"rule inserted above the jump", func(ff *fakeFirewall) string {
			return ff.listingWith(false, allow, "-A OUTPUT -j ACCEPT", ff.jumpLine())
		}, true, 1, "a rule above the jump"},
		{"another serve's chain that accepts above the jump", func(ff *fakeFirewall) string {
			return ff.listingWith(false, allow, foreign, ff.jumpLine()) + acceptChain
		}, true, 1, "the egress chain ARTEX-EXEC-0f0f0f0f above the jump could let executors out"},
		{"another serve's chain that goes to another chain above the jump", func(ff *fakeFirewall) string {
			return ff.listingWith(false, allow, foreign, ff.jumpLine()) + "-N ARTEX-EXEC-0f0f0f0f\n-A ARTEX-EXEC-0f0f0f0f -g DOCKER\n"
		}, true, 1, "could let executors out"},
		{"jump duplicated", func(ff *fakeFirewall) string {
			return ff.listingWith(false, allow, ff.jumpLine(), ff.jumpLine())
		}, true, 2, "duplicated"},
		{"jump on other uids", func(ff *fakeFirewall) string {
			return ff.listingWith(false, allow, strings.Replace(ff.jumpLine(), "10001-60000", "10001", 1))
		}, true, 1, "the jump to the chain was changed"},
		{"chain flushed", func(ff *fakeFirewall) string {
			return strings.ReplaceAll(ff.listingWith(false, allow, ff.jumpLine()), "-A "+ff.chain, "#")
		}, false, 0, "chain's rules were changed"},
		{"chain rule turned to ACCEPT", func(ff *fakeFirewall) string {
			return strings.Replace(ff.listingWith(false, allow, ff.jumpLine()), "-d 10.0.0.0/24 -j RETURN", "-d 10.0.0.0/24 -j ACCEPT", 1)
		}, false, 0, "chain's rules were changed"},
		{"loopback rule negated", func(ff *fakeFirewall) string {
			return strings.Replace(ff.listingWith(false, allow, ff.jumpLine()), "-o lo -j RETURN", "! -o lo -j RETURN", 1)
		}, false, 0, "chain's rules were changed"},
		{"conntrack states negated", func(ff *fakeFirewall) string {
			return strings.Replace(ff.listingWith(false, allow, ff.jumpLine()), "--ctstate", "! --ctstate", 1)
		}, false, 0, "chain's rules were changed"},
		{"reject narrowed to another uid", func(ff *fakeFirewall) string {
			return strings.Replace(ff.listingWith(false, allow, ff.jumpLine()), "-A "+ff.chain+" -j REJECT", "-A "+ff.chain+" -m owner --uid-owner 1 -j REJECT", 1)
		}, false, 0, "chain's rules were changed"},
		{"reject given a port", func(ff *fakeFirewall) string {
			return strings.Replace(ff.listingWith(false, allow, ff.jumpLine()), "-j REJECT", "-p tcp -m tcp --dport 1 -j REJECT", 1)
		}, false, 0, "chain's rules were changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ff := newFakeFirewall()
			if err := ff.Install(allow); err != nil {
				t.Fatal(err)
			}
			ff.listInstalled(allow)
			ff.listing["iptables"] = tc.listing(ff)
			ff.calls = nil
			repairs, err := ff.Update(allow)
			if err != nil || len(repairs) != 1 || repairs[0].Kind != EgressRestored || !strings.HasPrefix(repairs[0].Detail, "iptables: ") || !strings.Contains(repairs[0].Detail, tc.restored) {
				t.Fatalf("repairs %q, %v", repairDetails(repairs), err)
			}
			got := ff.restores("iptables-restore")
			if len(got) != 1 || len(ff.restores("ip6tables-restore")) != 0 {
				t.Fatalf("restores:\n%s", strings.Join(ff.calls, "\n"))
			}
			if !strings.Contains(got[0], ":ARTEX-EXEC-0a1b2c3d - [0:0] | -A ARTEX-EXEC-0a1b2c3d -o lo -j RETURN") || !strings.Contains(got[0], "-d 10.0.0.0/24 -j RETURN") {
				t.Errorf("the chain was not reloaded:\n%s", got[0])
			}
			if hooked := strings.HasSuffix(got[0], " | -I OUTPUT 1 "+jump+" | COMMIT"); hooked != tc.hook {
				t.Errorf("jump reinserted %v, want %v:\n%s", hooked, tc.hook, got[0])
			}
			if n := strings.Count(got[0], "| -D OUTPUT "); n != tc.deletes {
				t.Errorf("%d jumps deleted, want %d:\n%s", n, tc.deletes, got[0])
			}
			if i, j := strings.Index(got[0], "-D OUTPUT"), strings.Index(got[0], "-I OUTPUT"); i > j {
				t.Errorf("a jump is deleted after the new one is inserted:\n%s", got[0])
			}
		})
	}
}

func TestExecFirewallUpdateFailures(t *testing.T) {
	setup := func() *fakeFirewall {
		ff := newFakeFirewall()
		if err := ff.Install(nil); err != nil {
			t.Fatal(err)
		}
		ff.listInstalled(nil)
		return ff
	}

	ff := setup()
	ff.listing["ip6tables"] = ff.listingWith(true, nil)
	ff.failing["ip6tables-restore --noflush"] = true
	repairs, err := ff.Update(nil)
	if !errors.Is(err, ErrEgressUnconfined) || repairs != nil {
		t.Errorf("a jump that could not be put back: %q, %v", repairDetails(repairs), err)
	}
	ff.failing = map[string]bool{}
	ff.calls = nil
	if repairs, err := ff.Update(nil); err != nil || len(repairs) != 1 || len(ff.restores("ip6tables-restore")) != 1 {
		t.Errorf("the next update did not put the jump back: %q, %v\n%s", repairDetails(repairs), err, strings.Join(ff.calls, "\n"))
	}

	ff = setup()
	ff.listing["iptables"] = strings.ReplaceAll(ff.listing["iptables"], "-A "+ff.chain, "#")
	ff.failing["iptables-restore --noflush"] = true
	if _, err := ff.Update(nil); !errors.Is(err, ErrEgressUnconfined) {
		t.Errorf("a flushed chain that could not be reloaded: %v", err)
	}
	if _, err := ff.Update([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); !errors.Is(err, ErrEgressUnconfined) {
		t.Errorf("a flushed chain that could not be reloaded on a scope change: %v", err)
	}

	ff = setup()
	ff.failing["iptables-restore --noflush"] = true
	if _, err := ff.Update([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); err == nil || errors.Is(err, ErrEgressUnconfined) || errors.Is(err, ErrEgressUnverified) {
		t.Errorf("a failed scope change on an intact chain: %v", err)
	}
	if _, err := ff.Update([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); err == nil || errors.Is(err, ErrEgressUnconfined) {
		t.Errorf("a second failed scope change on the still intact chain: %v", err)
	}

	for _, failing := range []string{"iptables -S", "iptables -S ARTEX-EXEC-0a1b2c3d"} {
		ff = setup()
		ff.failing[failing] = true
		if _, err := ff.Update(nil); !errors.Is(err, ErrEgressUnverified) || errors.Is(err, ErrEgressUnconfined) {
			t.Errorf("a failed %s: %v\n%s", failing, err, strings.Join(ff.calls, "\n"))
		}
	}

	ff = setup()
	other := `-A OUTPUT -m owner --uid-owner 70001-80000 -m comment --comment "artex-cc:pid=300:pidns=9999" -j ARTEX-EXEC-0f0f0f0f`
	ff.listing["iptables"] = ff.listingWith(false, nil, other, ff.jumpLine()) + "-N ARTEX-EXEC-0f0f0f0f\n-A ARTEX-EXEC-0f0f0f0f -j REJECT\n"
	ff.failing["iptables -S ARTEX-EXEC-0f0f0f0f"] = true
	if _, err := ff.Update(nil); !errors.Is(err, ErrEgressUnverified) {
		t.Errorf("another serve's chain that could not be listed: %v", err)
	}
}

func TestExecFirewallUpdateBelowOtherServes(t *testing.T) {
	ff := newFakeFirewall()
	ff.live[200] = true
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	other := `-A OUTPUT -m owner --uid-owner 70001-80000 -m comment --comment "artex-cc:pid=200:pidns=4026531836" -j ARTEX-EXEC-0f0f0f0f`
	foreign := `-A OUTPUT -m owner --uid-owner 90001-99999 -m comment --comment "artex-cc:pid=200:pidns=9999" -j ARTEX-EXEC-0e0e0e0e`
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, other, foreign, ff.jumpLine()) +
			"-N ARTEX-EXEC-0f0f0f0f\n-A ARTEX-EXEC-0f0f0f0f -o lo -j RETURN\n-A ARTEX-EXEC-0f0f0f0f -p tcp -j REJECT --reject-with tcp-reset\n-N ARTEX-EXEC-0e0e0e0e\n-A ARTEX-EXEC-0e0e0e0e -j DROP\n"
	}
	ff.calls = nil
	if repairs, err := ff.Update(nil); err != nil || repairs != nil || len(ff.restores("iptables-restore")) != 0 {
		t.Errorf("a jump below other live serves' jumps was put back: %q, %v\n%s", repairDetails(repairs), err, strings.Join(ff.calls, "\n"))
	}
	ff.listing["iptables"] = ff.listingWith(false, nil, other, "-A OUTPUT -j ACCEPT", ff.jumpLine()) + "-N ARTEX-EXEC-0f0f0f0f\n-A ARTEX-EXEC-0f0f0f0f -j REJECT\n"
	if repairs, err := ff.Update(nil); err != nil || len(repairs) != 1 {
		t.Errorf("a jump below another rule was not put back: %q, %v", repairDetails(repairs), err)
	}
}

func TestExecFirewallUpdateRemovesStaleChains(t *testing.T) {
	ff := newFakeFirewall()
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	dead := `-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-0dead000`
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, dead, "-A OUTPUT -m owner --uid-owner 10001-60000 -j ARTEX-EXEC", ff.jumpLine()) +
			"-N ARTEX-EXEC-0dead000\n-A ARTEX-EXEC-0dead000 -j ACCEPT\n-N ARTEX-EXEC\n-A ARTEX-EXEC -j ACCEPT\n"
	}
	ff.calls = nil
	repairs, err := ff.Update(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"stale_removed iptables: removed the egress chain ARTEX-EXEC-0dead000, whose serve is gone",
		"stale_removed iptables: removed the egress chain ARTEX-EXEC, whose serve is gone",
		"stale_removed ip6tables: removed the egress chain ARTEX-EXEC-0dead000, whose serve is gone",
		"stale_removed ip6tables: removed the egress chain ARTEX-EXEC, whose serve is gone",
	}
	if got := repairDetails(repairs); !slices.Equal(got, want) {
		t.Errorf("repairs %q, want %q", got, want)
	}
	if got := ff.restores("iptables-restore"); len(got) != 2 || !strings.Contains(got[0], "-X ARTEX-EXEC-0dead000") || !strings.Contains(got[1], "-X ARTEX-EXEC |") {
		t.Errorf("restores:\n%s", strings.Join(ff.calls, "\n"))
	}

	ff.listing["iptables"] = ff.listingWith(false, nil, "-A OUTPUT -j ARTEX-EXEC", ff.jumpLine()) + "-N ARTEX-EXEC\n-A ARTEX-EXEC -j REJECT\n"
	ff.failing["iptables-restore --noflush"] = true
	if _, err := ff.Update(nil); !errors.Is(err, ErrEgressUnconfined) {
		t.Errorf("a shared chain that could not be removed and sits above the jump: %v", err)
	}
}

func TestEgressFirewallAlert(t *testing.T) {
	rec := &fakeAuditor{}
	for _, ev := range []EgressFirewallEvent{
		{Kind: EgressRestored, Details: []string{"iptables: x"}, Count: 3},
		{Kind: EgressStaleRemoved, Details: []string{"iptables: y"}, Count: 1},
		{Kind: EgressUnverified, Count: 1, Err: fmt.Errorf("%w: listing", ErrEgressUnverified)},
		{Kind: EgressContested, Details: []string{"iptables: x"}, Count: 12},
		{Kind: EgressLost, Count: 1, Err: fmt.Errorf("%w: boom", ErrEgressUnconfined)},
	} {
		EgressFirewallAlert(rec, "ARTEX-EXEC-0a1b2c3d", ev)
	}
	if len(rec.events) != 5 || slices.ContainsFunc(rec.streams, func(s audit.Stream) bool { return s != audit.StreamAgent }) {
		t.Fatalf("events %+v", rec.events)
	}
	for i, want := range []struct {
		rule     string
		sev      audit.Severity
		severity string
	}{
		{"egress.firewall_restored", audit.SeverityWarn, "warning"},
		{"egress.firewall_stale_removed", audit.SeverityWarn, "warning"},
		{"egress.firewall_unverified", audit.SeverityWarn, "warning"},
		{"egress.firewall_contested", audit.SeverityError, "high"},
		{"egress.firewall_lost", audit.SeverityError, "high"},
	} {
		e := rec.events[i]
		if e.Name != "artex.alert" || e.Severity != want.sev || e.Attrs["security_rule.name"] != want.rule || e.Attrs["artex.alert.severity"] != want.severity || e.Attrs["artex.egress.chain"] != "ARTEX-EXEC-0a1b2c3d" {
			t.Errorf("alert %d: %+v", i, e)
		}
	}
	if !strings.Contains(rec.events[0].Body, "(3 times)") || rec.events[0].Attrs["artex.egress.occurrences"] != 3 {
		t.Errorf("restored alert %+v", rec.events[0])
	}
	if !strings.Contains(rec.events[4].Body, "boom") || rec.events[4].Attrs["error.message"] == nil {
		t.Errorf("lost alert %+v", rec.events[4])
	}
}

func TestExecFirewallRollsBackAFailedIPv6Install(t *testing.T) {
	ff := newFakeFirewall()
	ff.failing["ip6tables-restore --noflush"] = true
	ff.ipv6 = true
	if err := ff.Install(nil); err == nil {
		t.Fatal("a failed IPv6 install with IPv6 configured did not fail")
	}
	if !slices.Contains(ff.calls, "iptables -X ARTEX-EXEC-0a1b2c3d") || slices.Contains(ff.calls, "ip6tables -X ARTEX-EXEC-0a1b2c3d") {
		t.Errorf("rollback:\n%s", strings.Join(ff.calls, "\n"))
	}
}

func TestExecFirewallIPv4OnlyWithoutIPv6(t *testing.T) {
	ff := newFakeFirewall()
	ff.failing["ip6tables-restore --noflush"] = true
	if err := ff.Install(nil); err != nil {
		t.Fatalf("ip6tables unusable without IPv6 failed the install: %v", err)
	}
	if !ff.IPv4Only() || len(ff.warnings) != 1 || !strings.Contains(ff.warnings[0], "IPv4 only") {
		t.Errorf("IPv4Only %v, warnings %q", ff.IPv4Only(), ff.warnings)
	}
	ff.listInstalled(nil)
	ff.calls = nil
	if _, err := ff.Update([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); err != nil || len(ff.calls) != 3 || ff.calls[0] != "iptables -S OUTPUT" || !strings.HasPrefix(ff.calls[2], "iptables-restore") {
		t.Errorf("update ran %v, %v", ff.calls, err)
	}
	ff.calls = nil
	ff.Remove()
	if len(ff.calls) != 3 || strings.Contains(strings.Join(ff.calls, "\n"), "ip6tables") {
		t.Errorf("remove ran %v", ff.calls)
	}

	ff = newFakeFirewall()
	ff.failing["iptables-restore --noflush"] = true
	if err := ff.Install(nil); err == nil {
		t.Error("a failed IPv4 install succeeded")
	}
}

// Without ip6tables, Install refuses only when something listens on ::1 at
// a port the chain closes: serve's own when its listener reaches ::1, or a
// database port that accepts a connection there. Otherwise it restricts
// IPv4 only and names the ports left open on ::1.
func TestExecFirewallClosedPortsWithoutIP6Tables(t *testing.T) {
	for _, tc := range []struct {
		name    string
		on6     map[uint16]bool
		serve6  bool
		fails   string
		warnsOf string
	}{
		{name: "nothing on ::1", warnsOf: "[5432 9400]"},
		{name: "database on ::1", on6: map[uint16]bool{5432: true}, fails: "[5432]"},
		{name: "serve on ::1", serve6: true, fails: "[9400]"},
		{name: "another port on ::1", on6: map[uint16]bool{9400: true}, warnsOf: "[5432 9400]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ff := newFakeFirewall()
			ff.on6 = tc.on6
			ff.failing["ip6tables-restore --noflush"] = true
			var warned []any
			ff.warn = func(msg string, args ...any) { ff.warnings = append(ff.warnings, msg); warned = args }
			ff.CloseLocalPorts([]uint16{5432}, []uint16{9400}, tc.serve6)
			err := ff.Install(nil)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) || len(ff.families) != 0 {
					t.Errorf("install %v, families %v; want a refusal naming %s", err, ff.families, tc.fails)
				}
				return
			}
			if err != nil || !ff.IPv4Only() || len(ff.warnings) != 1 || !strings.Contains(fmt.Sprint(warned...), tc.warnsOf) {
				t.Errorf("install %v, IPv4Only %v, warnings %q %v", err, ff.IPv4Only(), ff.warnings, warned)
			}
		})
	}
}

func TestListensOnLoopback6(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		case "v6only":
			return []netip.Addr{netip.MustParseAddr("::1")}, nil
		}
		return nil, errors.New("no such host")
	}
	for listen, want := range map[string]bool{
		":9400":           true,
		"[::]:9400":       true,
		"0.0.0.0:9400":    true,
		"[::1]:9400":      true,
		"127.0.0.1:9400":  false,
		"192.0.2.1:9400":  false,
		"localhost:9400":  false,
		"v6only:9400":     true,
		"unresolved:9400": true,
		"no port":         true,
	} {
		if got := ListensOnLoopback6(context.Background(), listen, lookup); got != want {
			t.Errorf("ListensOnLoopback6(%q) = %v, want %v", listen, got, want)
		}
	}
}

func TestExecFirewallRemovesStaleChains(t *testing.T) {
	ff := newFakeFirewall()
	ff.live[200] = true
	ff.live[400] = true
	ff.listing["iptables"] = `-P INPUT ACCEPT
-P OUTPUT ACCEPT
-N ARTEX-EXEC
-N ARTEX-EXEC-dead0001
-N ARTEX-EXEC-a11e0002
-N ARTEX-EXEC-0f9a0003
-N ARTEX-EXEC-0de40004
-N ARTEX-EXEC-0dd10005
-N DOCKER
-A OUTPUT -m owner --uid-owner 20001-70000 -m comment --comment "artex-cc:pid=200:pidns=4026531836" -j ARTEX-EXEC-a11e0002
-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-dead0001
-A OUTPUT -m owner --uid-owner 30001-80000 -j ARTEX-EXEC
-A OUTPUT -m owner --uid-owner 70000 -m comment --comment "artex-cc:pid=300:pidns=9999" -j ARTEX-EXEC-0de40004
-A OUTPUT -m owner --uid-owner 90000-99999 -m comment --comment "artex-cc:pid=400:pidns=4026531836" -j ARTEX-EXEC-0dd10005
-A OUTPUT -j DOCKER
-A ARTEX-EXEC-dead0001 -o lo -j ACCEPT
`
	ff.listing["ip6tables"] = ff.listing["iptables"]
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	got := ff.restores("iptables-restore")
	var removed []string
	for _, c := range got {
		for l := range strings.SplitSeq(c, " | ") {
			if x, ok := strings.CutPrefix(l, "-X "); ok {
				removed = append(removed, x)
			}
		}
	}
	if want := []string{"ARTEX-EXEC", "ARTEX-EXEC-dead0001", "ARTEX-EXEC-0f9a0003"}; !slices.Equal(removed, want) {
		t.Errorf("removed %v, want %v\n%s", removed, want, strings.Join(got, "\n"))
	}
	if !slices.Contains(got, `iptables-restore --noflush <*filter | -D OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-dead0001 | -F ARTEX-EXEC-dead0001 | -X ARTEX-EXEC-dead0001 | COMMIT`) {
		t.Errorf("the dead serve's chain was not removed with its jump:\n%s", strings.Join(got, "\n"))
	}
	if len(ff.warnings) != 1 || !strings.Contains(ff.warnings[0], "ARTEX_EXEC_UID") {
		t.Errorf("warnings %q, want one about the live overlapping chain", ff.warnings)
	}
}

func TestParseEgressChains(t *testing.T) {
	got := parseEgressChains(`-N ARTEX-EXEC-0000000a
-N ARTEX-EXECUTOR
-N ARTEX-EXEC-custom
-N ARTEX-EXEC-0000000A
-A OUTPUT -m comment --comment "artex-cc:pid=9" -j ARTEX-EXEC-custom
-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment artex-cc:pid=7:pidns=12 -j ARTEX-EXEC-0000000a
-A OUTPUT -m owner --uid-owner 5 -m comment --comment "artex-cc:pid=8:pidns=12" -j ARTEX-EXEC-0000000b
`)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if a := got[0]; a.name != "ARTEX-EXEC-0000000a" || a.pid != 7 || a.pidNS != "12" || a.uidFrom != 10001 || a.uidTo != 60000 || len(a.jumps) != 1 {
		t.Errorf("a: %+v", a)
	}
	if b := got[1]; b.name != "ARTEX-EXEC-0000000b" || b.pid != 8 || b.uidFrom != 5 || b.uidTo != 5 {
		t.Errorf("b: %+v", b)
	}
}

func TestIPv6InUse(t *testing.T) {
	loAddr := "00000000000000000000000000000001 01 80 10 80       lo\n"
	loRoute := "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo\n"
	ethAddr := "fe800000000000000000000000000001 02 40 20 80     eth0\n"
	ethRoute := "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n"
	for _, tc := range []struct {
		addrs, routes string
		want          bool
	}{
		{"", "", false},
		{loAddr, loRoute, false},
		{loAddr + ethAddr, loRoute, true},
		{loAddr, loRoute + ethRoute, true},
	} {
		if got := ipv6InUse([]byte(tc.addrs), []byte(tc.routes)); got != tc.want {
			t.Errorf("ipv6InUse(%q, %q) = %v, want %v", tc.addrs, tc.routes, got, tc.want)
		}
	}
}

func TestProxyEgressLookupTimeout(t *testing.T) {
	var deadline time.Time
	_, err := ProxyEgress(context.Background(), "proxy.lan:8788", func(ctx context.Context, _ string) ([]netip.Addr, error) {
		var ok bool
		if deadline, ok = ctx.Deadline(); !ok {
			return nil, errors.New("no deadline")
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.80")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(deadline); left <= 0 || left > proxyLookupTimeout {
		t.Errorf("lookup deadline %v away, want within %v", left, proxyLookupTimeout)
	}
}

func TestRuleTokens(t *testing.T) {
	for line, want := range map[string][]string{
		`-A OUTPUT -m comment --comment "x -j ARTEX-EXEC-deadbeef y" -j ACCEPT`: {"-A", "OUTPUT", "-m", "comment", "--comment", "x -j ARTEX-EXEC-deadbeef y", "-j", "ACCEPT"},
		`-A C -m comment --comment "a \"q\" \\ b" -j RETURN`:                    {"-A", "C", "-m", "comment", "--comment", `a "q" \ b`, "-j", "RETURN"},
		"  -A  OUTPUT\t-j  X ":                 {"-A", "OUTPUT", "-j", "X"},
		`-A C -m comment --comment "" -j DROP`: {"-A", "C", "-m", "comment", "--comment", "", "-j", "DROP"},
	} {
		if got := ruleTokens(line); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

func TestServeJump(t *testing.T) {
	for line, want := range map[string]string{
		`-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment "artex-cc:pid=1:pidns=4026531836" -j ARTEX-EXEC-0f0f0f0f`: "ARTEX-EXEC-0f0f0f0f",
		`-A OUTPUT -m owner --uid-owner 10001 -m comment --comment artex-cc:pid=1:pidns=2 -j ARTEX-EXEC-0f0f0f0f`:                  "ARTEX-EXEC-0f0f0f0f",
		`-A OUTPUT -m owner --uid-owner 10001 -m comment --comment artex-cc:pid=1:pidns=2 -j ARTEX-EXEC`:                           "",
		`-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "x -j ARTEX-EXEC-deadbeef y" -j ACCEPT`:                         "",
		`-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=1:pidns=2" -j ACCEPT`:                             "",
		`-A OUTPUT -d 10.0.0.1/32 -m owner --uid-owner 10002 -m comment --comment artex-cc:pid=1:pidns=2 -j ARTEX-EXEC-0f0f0f0f`:   "",
		`-A OUTPUT -m owner --uid-owner 10002 -m comment --comment artex-cc:pid=1:pidns=2 -g ARTEX-EXEC-0f0f0f0f`:                  "",
		`-A OUTPUT -m owner --uid-owner x -m comment --comment artex-cc:pid=1:pidns=2 -j ARTEX-EXEC-0f0f0f0f`:                      "",
	} {
		if got, ok := serveJump(ruleTokens(line)); got != want || ok != (want != "") {
			t.Errorf("%s: %q, %v", line, got, ok)
		}
	}
}

func TestExecFirewallUpdateReadsQuotedComments(t *testing.T) {
	setup := func() *fakeFirewall {
		ff := newFakeFirewall()
		ff.live[300] = true
		if err := ff.Install(nil); err != nil {
			t.Fatal(err)
		}
		ff.listInstalled(nil)
		return ff
	}
	for _, tc := range []struct {
		name, output, chains, want string
	}{
		{"a comment naming a serve's chain on a rule that accepts", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "x -j ARTEX-EXEC-deadbeef y" -j ACCEPT`, "-N ARTEX-EXEC-deadbeef\n-A ARTEX-EXEC-deadbeef -j RETURN\n", "a rule above the jump"},
		{"a serve's chain accepting under a comment naming RETURN", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`, "-N ARTEX-EXEC-cafebabe\n" + `-A ARTEX-EXEC-cafebabe -m comment --comment "x -j RETURN y" -j ACCEPT` + "\n", "ARTEX-EXEC-cafebabe above the jump could let executors out"},
		{"a serve's chain with a bare -j comment", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`, "-N ARTEX-EXEC-cafebabe\n-A ARTEX-EXEC-cafebabe -m comment --comment -j -j RETURN\n", "could let executors out"},
		{"a serve's chain that does not exist", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`, "", "could let executors out"},
		{"a serve's chain with a rule iptables prints without a target", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`, "-N ARTEX-EXEC-cafebabe\n-A ARTEX-EXEC-cafebabe\n", "could let executors out"},
		{"a serve's chain with an unknown target", `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`, "-N ARTEX-EXEC-cafebabe\n-A ARTEX-EXEC-cafebabe -j LOG\n", "could let executors out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ff := setup()
			ff.listing["iptables"] = ff.listingWith(false, nil, tc.output, ff.jumpLine()) + tc.chains
			repairs, err := ff.Update(nil)
			if err != nil || len(repairs) != 1 || !strings.Contains(repairs[0].Detail, tc.want) {
				t.Fatalf("repairs %q, %v", repairDetails(repairs), err)
			}
			if got := ff.restores("iptables-restore"); len(got) != 2 || !strings.Contains(got[1], "-I OUTPUT 1 ") {
				t.Errorf("the jump was not put back first:\n%s", strings.Join(ff.calls, "\n"))
			}
		})
	}

	unlistable := `-A OUTPUT -m owner --uid-owner 10002 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-cafebabe`
	for _, tc := range []struct {
		name   string
		output []string
		want   string
	}{
		{"above a missing jump", []string{unlistable}, "the jump to the chain was missing"},
		{"above the jump", []string{unlistable, ownJumpPlaceholder}, "ARTEX-EXEC-cafebabe above the jump could not be listed"},
	} {
		ff := setup()
		output := slices.Clone(tc.output)
		for i, l := range output {
			if l == ownJumpPlaceholder {
				output[i] = ff.jumpLine()
			}
		}
		ff.listing["iptables"] = ff.listingWith(false, nil, output...) + "-N ARTEX-EXEC-cafebabe\n-A ARTEX-EXEC-cafebabe -j REJECT\n"
		ff.failing["iptables -S ARTEX-EXEC-cafebabe"] = true
		repairs, err := ff.Update(nil)
		if !errors.Is(err, ErrEgressUnverified) || errors.Is(err, ErrEgressUnconfined) || len(repairs) != 1 || !strings.Contains(repairs[0].Detail, tc.want) {
			t.Errorf("an unlistable chain %s: %q, %v", tc.name, repairDetails(repairs), err)
		}
		if got := ff.restores("iptables-restore"); len(got) != 2 || !strings.Contains(got[1], "-I OUTPUT 1 ") {
			t.Errorf("an unlistable chain %s: the jump was not put back first:\n%s", tc.name, strings.Join(ff.calls, "\n"))
		}
	}
}

const ownJumpPlaceholder = "own jump"

func TestListChainMissing(t *testing.T) {
	ff := newFakeFirewall()
	fam := egressFamilies[0]
	for msg, missing := range map[string]bool{
		"iptables -S X: exit status 1: iptables: No chain/target/match by that name.":                                              true,
		"iptables -S X: exit status 1: iptables v1.8.11 (nf_tables): Chain 'X' does not exist":                                     true,
		"iptables -S X: exit status 1: iptables v1.8.11 (nf_tables): Chain 'Y' does not exist":                                     false,
		"iptables -S X: exit status 4: iptables: No chain/target/match by that name.":                                              false,
		"iptables -S X: exit status 1: iptables v1.8.11 (nf_tables): chain `X' in table `filter' is incompatible, use 'nft' tool.": false,
		"iptables -S Y: exit status 1: iptables: No chain/target/match by that name.":                                              false,
	} {
		ff.run = func(string, ...string) (string, error) { return "", errors.New(msg) }
		listing, err := ff.listChain(fam, "X")
		if (err == nil) != missing || listing != "" {
			t.Errorf("%s: %q, %v", msg, listing, err)
		}
	}

	incompatible := "iptables -S X: exit status 1: iptables v1.8.9 (nf_tables): chain `X' in table `filter' is incompatible, use 'nft' tool."
	for all, missing := range map[string]bool{
		"-P OUTPUT ACCEPT\n-N XY\n-A OUTPUT -j XY\n": true,
		"-P OUTPUT ACCEPT\n-N X\n":                   false,
	} {
		ff.run = func(_ string, args ...string) (string, error) {
			if len(args) == 2 {
				return all, nil
			}
			return "", errors.New(incompatible)
		}
		if listing, err := ff.listChain(fam, "X"); (err == nil) != missing || listing != "" {
			t.Errorf("incompatible with a full listing of %q: %q, %v", all, listing, err)
		}
	}
}

func TestEgressRuleKeyNormalizesAddresses(t *testing.T) {
	for a, b := range map[string]string{
		"-A C -d ::1.2.3.4/128 -j RETURN":    "-A C -d ::102:304/128 -j RETURN",
		"-A C -d 2001:DB8::1/128 -j RETURN":  "-A C -d 2001:db8::1/128 -j RETURN",
		"-A C -s ::ffff:1.2.3.4/128 -j DROP": "-A C -s ::ffff:1.2.3.4/128 -j DROP",
	} {
		if ka, kb := egressRuleKey(ruleTokens(a)), egressRuleKey(ruleTokens(b)); ka != kb {
			t.Errorf("%s: %s, %s: %s", a, ka, b, kb)
		}
	}
	if egressRuleKey(ruleTokens("-A C ! -d ::1.2.3.4/128 -j RETURN")) == egressRuleKey(ruleTokens("-A C -d ::102:304/128 -j RETURN")) {
		t.Error("a negated address matched")
	}
}

func TestExecFirewallSweepsStaleChains(t *testing.T) {
	other := `-A OUTPUT -m owner --uid-owner 70001-80000 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-0dead000`
	overlap := `-A OUTPUT -m owner --uid-owner 5001-15000 -m comment --comment "artex-cc:pid=301:pidns=4026531836" -j ARTEX-EXEC-0dead001`
	chains := "-N ARTEX-EXEC-0dead000\n-A ARTEX-EXEC-0dead000 -j ACCEPT\n-N ARTEX-EXEC-0dead001\n-A ARTEX-EXEC-0dead001 -j ACCEPT\n-N ARTEX-EXEC-0dead002\n"

	ff := newFakeFirewall()
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, other, overlap) + chains
	}
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	want := [][2]int{{70001, 80000}, {5001, 15000}, {70001, 80000}, {5001, 15000}}
	if !slices.Equal(ff.sweeps, want) {
		t.Errorf("startup sweeps %v, want %v", ff.sweeps, want)
	}

	ff = newFakeFirewall()
	ff.sweepErr = errors.New("left")
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, other) + chains
	}
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range ff.calls {
		if strings.Contains(c, "-X ARTEX-EXEC-0dead000") {
			t.Errorf("a chain whose executors survived was removed: %s", c)
		}
	}

	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ff.now = func() time.Time { return clock }
	ff.sweepErr, ff.sweeps, ff.calls, ff.sweepFailed = nil, nil, nil, nil
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, ff.jumpLine(), other, overlap) + chains
	}
	ff.sweepErr = errors.New("left")
	if _, err := ff.Update(nil); err != nil {
		t.Fatal(err)
	}
	if want := [][2]int{{70001, 80000}, {5001, 10000}}; !slices.Equal(ff.sweeps, want) {
		t.Errorf("sweeps while running %v, want %v, leaving out its own uids", ff.sweeps, want)
	}
	if len(ff.restores("iptables-restore")) != 0 {
		t.Errorf("chains whose executors survived were removed:\n%s", strings.Join(ff.calls, "\n"))
	}
	ff.sweeps = nil
	clock = clock.Add(30 * time.Second)
	if _, err := ff.Update(nil); err != nil || len(ff.sweeps) != 0 {
		t.Errorf("swept again within the minute: %v, %v", ff.sweeps, err)
	}
	ff.sweepErr = nil
	clock = clock.Add(time.Minute)
	repairs, err := ff.Update(nil)
	if err != nil || len(repairs) != 4 {
		t.Errorf("after the minute: %q, %v", repairDetails(repairs), err)
	}
}

func TestExecFirewallThrottlesStaleRemovalWarnings(t *testing.T) {
	ff := newFakeFirewall()
	if err := ff.Install(nil); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ff.now = func() time.Time { return clock }
	dead := `-A OUTPUT -m owner --uid-owner 70001-80000 -m comment --comment "artex-cc:pid=300:pidns=4026531836" -j ARTEX-EXEC-0dead000`
	for _, fam := range egressFamilies {
		ff.listing[fam.iptables] = ff.listingWith(fam.v6, nil, ff.jumpLine(), dead) + "-N ARTEX-EXEC-0dead000\n-A ARTEX-EXEC-0dead000 -j ACCEPT\n"
	}
	ff.failing["iptables-restore --noflush"] = true
	ff.failing["ip6tables-restore --noflush"] = true
	ff.warnings = nil
	for range 12 {
		if _, err := ff.Update(nil); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(5 * time.Second)
	}
	if len(ff.warnings) != 2 {
		t.Errorf("%d warnings in a minute, want one per family", len(ff.warnings))
	}
	if _, err := ff.Update(nil); err != nil || len(ff.warnings) != 4 {
		t.Errorf("%d warnings after the minute, %v", len(ff.warnings), err)
	}
}

func TestScopeEgressLooksUpTheNameChecked(t *testing.T) {
	var asked []string
	rules := []tools.ScopeRule{{Kind: "root_domain", Value: "Bücher.example."}, {Kind: "subdomain", Value: "*.İstanbul.example"}, {Kind: "root_domain", Value: "my_app.example"}}
	NewScopeEgress(true, nil).Allow(context.Background(), rules, func(_ context.Context, name string) ([]netip.Addr, error) {
		asked = append(asked, name)
		return nil, nil
	})
	if want := []string{"xn--bcher-kva.example", hostname.ASCII("İstanbul.example"), "my_app.example"}; !slices.Equal(asked, want) {
		t.Errorf("looked up %q, want %q", asked, want)
	}
}
