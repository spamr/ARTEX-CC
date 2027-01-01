package api

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestScopeEgressDropsInternalAddresses(t *testing.T) {
	defer func(f func() ([]net.Addr, error)) { interfaceAddrs = f }(interfaceAddrs)
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("172.18.0.3").To4(), Mask: net.CIDRMask(16, 32)},
		}, nil
	}
	resolved := map[string][]string{
		"postgres":    {"10.9.0.2"},
		"imds.test":   {"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "192.0.0.192", "198.51.100.1"},
		"ucloud.test": {"100.80.80.80"},
		"local.test":  {"127.0.0.1"},
		"self.test":   {"172.18.0.3"},
		"net.test":    {"172.18.0.2"},
		"mcast.test":  {"224.0.0.251"},
		"db.test":     {"10.9.0.2"},
		"lab.test":    {"172.18.0.9"},
		"public.test": {"203.0.113.5"},
		"nat64.test":  {"64:ff9b::a9fe:a9fe", "64:ff9b::10.9.0.2", "2002:ac12:3::1", "64:ff9b::203.0.113.5"},
	}
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range resolved[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	var drops []InternalDrop
	s := NewScopeEgress(true, nil)
	s.SetInternal([]string{"postgres"}, func(d InternalDrop) { drops = append(drops, d) })
	rules := []tools.ScopeRule{{Kind: "cidr", Value: "172.18.0.8/30"}, {Kind: "ip", Value: "100.80.80.80"}}
	for name := range resolved {
		if name != "postgres" {
			rules = append(rules, tools.ScopeRule{Kind: "domain", Value: name})
		}
	}
	for range 2 {
		var got []string
		for _, p := range s.Allow(context.Background(), rules, lookup) {
			got = append(got, p.String())
		}
		want := []string{"100.80.80.80/32", "172.18.0.2/32", "172.18.0.8/30", "172.18.0.9/32", "198.51.100.1/32", "203.0.113.5/32", "64:ff9b::cb00:7105/128"}
		if !slices.Equal(got, want) {
			t.Fatalf("allowed %v, want %v", got, want)
		}
	}
	reasons := map[string]string{}
	for _, d := range drops {
		reasons[d.Addr.String()] = d.Reason
	}
	want := map[string]string{
		"169.254.169.254": InternalLinkLocal,
		"fd00:ec2::254":   InternalLinkLocal,
		"100.100.100.200": InternalLinkLocal,
		"192.0.0.192":     InternalLinkLocal,
		"127.0.0.1":       InternalLoopback,
		"172.18.0.3":      InternalOwnAddress,
		"224.0.0.251":     InternalMulticast,
		"10.9.0.2":        InternalDatabase,

		"64:ff9b::a9fe:a9fe": InternalLinkLocal,
		"64:ff9b::a09:2":     InternalDatabase,
		"2002:ac12:3::1":     InternalOwnAddress,
	}
	if len(drops) != len(want) || len(reasons) != len(want) {
		t.Fatalf("drops %v, want one each of %v", drops, want)
	}
	for a, why := range want {
		if reasons[a] != why {
			t.Errorf("%s dropped as %q, want %q", a, reasons[a], why)
		}
	}
	if s.pins["self.test"].addrs != nil {
		t.Errorf("an internal address was pinned: %v", s.pins["self.test"])
	}
}

func TestEgressInternalAlert(t *testing.T) {
	fa := &fakeAuditor{}
	EgressInternalAlert(fa)(InternalDrop{Kind: "domain", Value: "db.test", Name: "db.test", Addr: netip.MustParseAddr("10.9.0.2"), Reason: InternalDatabase})
	if len(fa.events) != 1 || fa.events[0].Name != "artex.alert" || fa.events[0].Attrs["security_rule.name"] != "egress.scope_internal_address" || fa.events[0].Attrs["artex.egress.reason"] != InternalDatabase {
		t.Errorf("events = %+v", fa.events)
	}
}
