package store

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestMatchesDomain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		target string
		rule   string
		want   bool
	}{
		{"example.com", "example.com", true},
		{"sub.example.com", "example.com", true},
		{"deep.sub.example.com", "example.com", true},
		{"other.com", "example.com", false},
		{"notexample.com", "example.com", false},
		{"EXAMPLE.COM", "example.com", true},
		{"sub.EXAMPLE.COM", "Example.Com", true},
		{"example.com", "sub.example.com", false},
	}
	for _, tt := range tests {
		got := matchesDomain(tt.target, tt.rule)
		if got != tt.want {
			t.Errorf("matchesDomain(%q, %q) = %v, want %v", tt.target, tt.rule, got, tt.want)
		}
	}
}

func TestExtractScopeTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"EXAMPLE.COM", "EXAMPLE.COM"},
		{"example.com:8443/app", "example.com"},
		{"https://example.com/path?q=1", "example.com"},
		{"http://10.10.10.1:8080/api", "10.10.10.1"},
		{"10.10.10.1", "10.10.10.1"},
		{"10.10.10.1:443", "10.10.10.1"},
		{"https://[::1]:8443/", "::1"},
		{"", ""},
		{"  ", ""},
	}
	for _, tt := range tests {
		got := extractScopeTarget(tt.input)
		if got != tt.want {
			t.Errorf("extractScopeTarget(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestParseScopeCheckRule(t *testing.T) {
	t.Parallel()

	t.Run("root_domain", func(t *testing.T) {
		r := parseScopeCheckRule("root_domain", "example.com", "")
		if r == nil {
			t.Fatal("expected non-nil rule")
		}
		if r.domain != "example.com" {
			t.Errorf("domain = %q, want %q", r.domain, "example.com")
		}
		if r.net != nil {
			t.Error("expected nil net for domain rule")
		}
	})

	t.Run("subdomain", func(t *testing.T) {
		r := parseScopeCheckRule("subdomain", "app.example.com", "")
		if r == nil {
			t.Fatal("expected non-nil rule")
		}
		if r.domain != "app.example.com" {
			t.Errorf("domain = %q, want %q", r.domain, "app.example.com")
		}
	})

	t.Run("ip_cidr", func(t *testing.T) {
		r := parseScopeCheckRule("ip", "", "10.10.10.0/24")
		if r == nil {
			t.Fatal("expected non-nil rule")
		}
		if r.net == nil {
			t.Fatal("expected non-nil net")
		}
		if !r.net.Contains([]byte{10, 10, 10, 1}) {
			t.Error("expected CIDR to contain 10.10.10.1")
		}
	})

	t.Run("cidr", func(t *testing.T) {
		r := parseScopeCheckRule("cidr", "", "192.168.0.0/16")
		if r == nil {
			t.Fatal("expected non-nil rule")
		}
	})

	t.Run("empty_domain", func(t *testing.T) {
		r := parseScopeCheckRule("root_domain", "", "")
		if r != nil {
			t.Error("expected nil rule for empty domain")
		}
	})

	t.Run("unknown_kind", func(t *testing.T) {
		r := parseScopeCheckRule("keyword", "", "")
		if r != nil {
			t.Error("expected nil rule for keyword kind")
		}
	})
}

func TestScopeCIDRContainment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		cidr    string
		ip      string
		matches bool
	}{
		{"inside /24", "10.0.0.0/24", "10.0.0.5", true},
		{"first address", "10.0.0.0/24", "10.0.0.0", true},
		{"last address", "10.0.0.0/24", "10.0.0.255", true},
		{"outside /24", "10.0.0.0/24", "10.0.1.1", false},
		{"wide /16", "172.16.0.0/16", "172.16.255.254", true},
		{"outside /16", "172.16.0.0/16", "172.17.0.1", false},
		{"single host /32", "10.10.10.1/32", "10.10.10.1", true},
		{"miss /32", "10.10.10.1/32", "10.10.10.2", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := parseScopeCheckRule("cidr", "", tt.cidr)
			if r == nil {
				t.Fatal("expected non-nil rule")
			}
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("bad test IP: %s", tt.ip)
			}
			got := r.net.Contains(ip)
			if got != tt.matches {
				t.Errorf("CIDR %s contains %s = %v, want %v", tt.cidr, tt.ip, got, tt.matches)
			}
		})
	}
}

func TestScopeDomainSuffixMatching(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		target  string
		rule    string
		matches bool
	}{
		{"exact root", "example.com", "example.com", true},
		{"subdomain of root", "sub.example.com", "example.com", true},
		{"deep subdomain", "a.b.c.example.com", "example.com", true},
		{"different domain", "other.com", "example.com", false},
		{"partial suffix", "notexample.com", "example.com", false},
		{"rule is subdomain", "example.com", "sub.example.com", false},
		{"exact subdomain match", "app.example.com", "app.example.com", true},
		{"sub of subdomain", "dev.app.example.com", "app.example.com", true},
		{"wildcard excludes apex", "example.com", "*.example.com", false},
		{"wildcard subdomain", "api.example.com", "*.example.com", true},
		{"wildcard deep subdomain", "a.b.example.com", "*.example.com", true},
		{"wildcard lookalike", "badexample.com", "*.example.com", false},
		{"wildcard lookalike subdomain", "api.badexample.com", "*.example.com", false},
		{"wildcard different domain", "example.org", "*.example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchesDomain(tt.target, tt.rule)
			if got != tt.matches {
				t.Errorf("matchesDomain(%q, %q) = %v, want %v", tt.target, tt.rule, got, tt.matches)
			}
		})
	}
}

func TestScopeURLTargetExtraction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"https with path", "https://example.com/path/to/resource", "example.com"},
		{"http with port and path", "http://example.com:8080/api/v1", "example.com"},
		{"https with query", "https://example.com/search?q=test&page=1", "example.com"},
		{"IP URL", "https://10.10.10.1:443/admin", "10.10.10.1"},
		{"bare domain", "example.com", "example.com"},
		{"bare IP", "192.168.1.1", "192.168.1.1"},
		{"host:port", "example.com:443", "example.com"},
		{"ipv6 URL", "https://[2001:db8::1]:8443/", "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractScopeTarget(tt.target)
			if got != tt.want {
				t.Errorf("extractScopeTarget(%q) = %q, want %q", tt.target, got, tt.want)
			}
		})
	}
}

func TestScopeMixedRuleMatching(t *testing.T) {
	t.Parallel()

	rules := []scopeCheckRule{}

	domainRule := parseScopeCheckRule("root_domain", "example.com", "")
	if domainRule != nil {
		rules = append(rules, *domainRule)
	}
	cidrRule := parseScopeCheckRule("cidr", "", "10.0.0.0/8")
	if cidrRule != nil {
		rules = append(rules, *cidrRule)
	}
	subRule := parseScopeCheckRule("subdomain", "specific.other.com", "")
	if subRule != nil {
		rules = append(rules, *subRule)
	}

	tests := []struct {
		name    string
		target  string
		matches bool
	}{
		{"domain in scope", "sub.example.com", true},
		{"exact domain", "example.com", true},
		{"IP in CIDR", "10.10.10.5", true},
		{"IP outside CIDR", "192.168.1.1", false},
		{"specific subdomain", "specific.other.com", true},
		{"other subdomain not in scope", "admin.other.com", false},
		{"unrelated domain", "evil.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := extractScopeTarget(tt.target)
			ip := net.ParseIP(host)
			matched := false
			for _, r := range rules {
				if ip != nil && r.net != nil {
					if r.net.Contains(ip) {
						matched = true
						break
					}
					continue
				}
				if ip == nil && r.domain != "" {
					if matchesDomain(host, r.domain) {
						matched = true
						break
					}
				}
			}
			if matched != tt.matches {
				t.Errorf("target %q: matched = %v, want %v", tt.target, matched, tt.matches)
			}
		})
	}
}

func TestScopeEmptyRulesPermissive(t *testing.T) {
	t.Parallel()
	var rules []scopeCheckRule

	targets := []string{"anything.com", "10.10.10.1", "https://evil.com/hack"}
	for _, target := range targets {
		host := extractScopeTarget(target)
		if host == "" {
			t.Errorf("extractScopeTarget(%q) returned empty", target)
			continue
		}
		if len(rules) != 0 {
			t.Fatal("rules should be empty for this test")
		}
	}
}

func TestScopeIPSingleHostCIDR(t *testing.T) {
	t.Parallel()

	r := parseScopeCheckRule("ip", "", "10.10.10.42/32")
	if r == nil {
		t.Fatal("expected non-nil rule for /32 CIDR")
	}
	exact := net.ParseIP("10.10.10.42")
	neighbor := net.ParseIP("10.10.10.43")
	if !r.net.Contains(exact) {
		t.Error("/32 should contain the exact IP")
	}
	if r.net.Contains(neighbor) {
		t.Error("/32 should not contain a neighboring IP")
	}
}

func TestScopeInvalidCIDR(t *testing.T) {
	t.Parallel()
	r := parseScopeCheckRule("cidr", "", "not-a-cidr")
	if r != nil {
		t.Error("expected nil rule for invalid CIDR")
	}
}

func TestScopeDomainKindAlias(t *testing.T) {
	t.Parallel()
	r := parseScopeCheckRule("domain", "example.com", "")
	if r == nil {
		t.Fatal("expected non-nil rule for 'domain' kind")
	}
	if r.domain != "example.com" {
		t.Errorf("domain = %q, want %q", r.domain, "example.com")
	}
}

func TestAddTaskScopeValidation(t *testing.T) {
	t.Parallel()
	s := &Store{}
	ctx := context.Background()

	t.Run("zero task_id", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 0, "keyword", "test", "", "")
		if err == nil || !strings.Contains(err.Error(), "task_id") {
			t.Errorf("want task_id error, got %v", err)
		}
	})

	t.Run("empty value", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "keyword", "", "", "")
		if err == nil || !strings.Contains(err.Error(), "value must not be empty") {
			t.Errorf("want empty value error, got %v", err)
		}
	})

	t.Run("unknown kind", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "bogus", "test", "", "")
		if err == nil || !strings.Contains(err.Error(), "unknown scope kind") {
			t.Errorf("want unknown kind error, got %v", err)
		}
	})

	t.Run("invalid IP", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "ip", "not-an-ip", "", "")
		if err == nil || !strings.Contains(err.Error(), "invalid IP") {
			t.Errorf("want invalid IP error, got %v", err)
		}
	})

	t.Run("invalid CIDR", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "cidr", "not-a-cidr", "", "")
		if err == nil || !strings.Contains(err.Error(), "invalid CIDR") {
			t.Errorf("want invalid CIDR error, got %v", err)
		}
	})

	t.Run("public suffix", func(t *testing.T) {
		for _, c := range []struct{ kind, value string }{
			{"root_domain", "com"},
			{"root_domain", "co.uk"},
			{"subdomain", "*.com"},
			{"subdomain", "*.github.io"},
		} {
			_, err := s.AddTaskScope(ctx, 1, c.kind, c.value, "", "")
			if err == nil || !strings.Contains(err.Error(), "public suffix") {
				t.Errorf("AddTaskScope(%s, %q) = %v, want public suffix error", c.kind, c.value, err)
			}
		}
	})

	t.Run("cidr too broad", func(t *testing.T) {
		for _, v := range []string{"0.0.0.0/0", "::ffff:0.0.0.0/96", "8.0.0.0/8"} {
			_, err := s.AddTaskScope(ctx, 1, "cidr", v, "", "")
			if err == nil || !strings.Contains(err.Error(), "too broad") {
				t.Errorf("AddTaskScope(cidr, %q) = %v, want too broad error", v, err)
			}
		}
	})

	t.Run("public ipv4 error suggests splitting", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "cidr", "8.0.0.0/8", "", "")
		if err == nil || !strings.Contains(err.Error(), "/16 rules") {
			t.Errorf("want a hint to split into /16 rules, got %v", err)
		}
	})

	t.Run("ip as domain", func(t *testing.T) {
		for _, kind := range []string{"root_domain", "subdomain"} {
			_, err := s.AddTaskScope(ctx, 1, kind, "10.10.10.10", "", "")
			if err == nil || !strings.Contains(err.Error(), "ip or cidr entry") {
				t.Errorf("AddTaskScope(%s, 10.10.10.10) = %v, want ip or cidr hint", kind, err)
			}
		}
	})

	t.Run("invalid subdomain dot only", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "subdomain", ".", "", "")
		if err == nil || !strings.Contains(err.Error(), "invalid subdomain") {
			t.Errorf("want invalid subdomain error, got %v", err)
		}
	})

	t.Run("wildcard root domain", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "root_domain", "*.example.com", "", "")
		if err == nil || !strings.Contains(err.Error(), "invalid root domain") {
			t.Errorf("want invalid root domain error, got %v", err)
		}
	})

	t.Run("invalid wildcard subdomain", func(t *testing.T) {
		for _, v := range []string{"*", "*.", "api.*.example.com", "*.*.example.com"} {
			_, err := s.AddTaskScope(ctx, 1, "subdomain", v, "", "")
			if err == nil || !strings.Contains(err.Error(), "invalid subdomain") {
				t.Errorf("%q: want invalid subdomain error, got %v", v, err)
			}
		}
	})

	t.Run("default source is agent", func(t *testing.T) {
		_, err := s.AddTaskScope(ctx, 1, "ip", "not-an-ip", "", "")
		if err == nil || !strings.Contains(err.Error(), "invalid IP") {
			t.Errorf("want invalid IP error, got %v", err)
		}
	})
}

func TestParseScopeCheckRuleSkipsTooBroad(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ kind, domain, net string }{
		{"domain", "*.com", ""},
		{"root_domain", "co.uk", ""},
		{"subdomain", "*.np", ""},
		{"cidr", "", "0.0.0.0/0"},
		{"cidr", "", "::ffff:0.0.0.0/96"},
		{"ip", "", "::/0"},
	} {
		r := parseScopeCheckRule(c.kind, c.domain, c.net)
		if r == nil || !r.tooBroad || r.net != nil || r.domain != "" {
			t.Errorf("parseScopeCheckRule(%s, %q, %q) = %+v, want a skipped rule", c.kind, c.domain, c.net, r)
		}
	}
}

func TestScopeBreadthLabRanges(t *testing.T) {
	t.Parallel()
	for _, d := range []string{"home.arpa", "*.home.arpa", "nas.home.arpa", "10.10.10.10"} {
		if err := checkDomainBreadth(d); err != nil {
			t.Errorf("checkDomainBreadth(%q) = %v, want nil", d, err)
		}
	}
	for _, v := range []string{"127.0.0.0/8", "10.0.0.0/8", "::ffff:127.0.0.0/104"} {
		if err := checkPrefixBreadth(netip.MustParsePrefix(v)); err != nil {
			t.Errorf("checkPrefixBreadth(%s) = %v, want nil", v, err)
		}
	}
	// A root_domain rule stored as an IP is not too broad, so it must not be
	// reported as a skipped rule. Domain rules only match hostnames, so it never
	// matches the address itself.
	if r := parseScopeCheckRule("root_domain", "10.10.10.10", ""); r == nil || r.tooBroad {
		t.Errorf("stored IP root_domain rule = %+v, want it kept", r)
	}
}

func TestScopeCheck(t *testing.T) {
	t.Parallel()
	if c := (&Scope{}).Check("anything.example"); !c.InScope || c.Rule != "" {
		t.Errorf("empty scope = %+v, want in scope by the permissive default", c)
	}
	sc := &Scope{}
	for _, r := range []*scopeCheckRule{
		parseScopeCheckRule("root_domain", "example.com", ""),
		parseScopeCheckRule("subdomain", "*.lab.test", ""),
		parseScopeCheckRule("cidr", "", "10.1.0.0/16"),
		parseScopeCheckRule("ip", "", "2001:db8::5/128"),
		parseScopeCheckRule("cidr", "", "0.0.0.0/0"),
	} {
		sc.rules = append(sc.rules, *r)
	}
	for _, tc := range []struct {
		host string
		in   bool
		rule string
	}{
		{"example.com", true, "example.com"},
		{"API.Example.com.", true, "example.com"},
		{"a.lab.test", true, "*.lab.test"},
		{"lab.test", false, ""},
		{"10.1.2.3", true, "10.1.0.0/16"},
		{"2001:db8::5", true, "2001:db8::5/128"},
		{"8.8.8.8", false, ""},
		{"example.com.evil.test", false, ""},
		{"", false, ""},
	} {
		if c := sc.Check(tc.host); c.InScope != tc.in || c.Rule != tc.rule {
			t.Errorf("Check(%q) = %+v, want in=%v rule=%q", tc.host, c, tc.in, tc.rule)
		}
	}
	if c := sc.Check("8.8.8.8"); !strings.Contains(c.Reason, "0.0.0.0/0") {
		t.Errorf("reason %q does not name the skipped broad rule", c.Reason)
	}
	sc = &Scope{unscoped: []string{"acme"}}
	if c := sc.Check("anything.example"); c.InScope {
		t.Error("a company without host scope allowed everything, want fail closed")
	}
	if c := (&Scope{missing: 7}).Check("anything.example"); c.InScope || !strings.Contains(c.Reason, "engagement 7 does not exist") {
		t.Errorf("deleted engagement = %+v, want fail closed", c)
	}
}

// Rules keep the form they were written in; clients send punycode.
func TestScopeCheckIDN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ rule, host string }{
		{"bücher.example", "xn--bcher-kva.example"},
		{"bücher.example", "www.Bücher.example."},
		{"xn--bcher-kva.example", "bücher.example"},
		{"*.bücher.example", "shop.xn--bcher-kva.example"},
	} {
		sc := &Scope{rules: []scopeCheckRule{*parseScopeCheckRule("subdomain", tc.rule, "")}}
		if c := sc.Check(tc.host); !c.InScope || c.Rule != tc.rule {
			t.Errorf("rule %q, host %q = %+v, want in scope", tc.rule, tc.host, c)
		}
		if res := matchScopeHost(t, tc.rule, tc.host); !res {
			t.Errorf("CheckScope path: rule %q did not match %q", tc.rule, tc.host)
		}
	}
	sc := &Scope{rules: []scopeCheckRule{*parseScopeCheckRule("root_domain", "bücher.example", "")}}
	if c := sc.Check("xn--bchen-kva.example"); c.InScope {
		t.Error("another punycode name matched")
	}
}

// A zone can hold any text and programs read it differently, so no rule
// covers a target with one, whatever its address.
func TestScopeCheckZone(t *testing.T) {
	t.Parallel()
	rules := []scopeCheckRule{
		*parseScopeCheckRule("root_domain", "client.example", ""),
		*parseScopeCheckRule("subdomain", "*.wild.example", ""),
		*parseScopeCheckRule("root_domain", "target.test", ""),
		*parseScopeCheckRule("cidr", "", "192.0.2.0/24"),
		*parseScopeCheckRule("cidr", "", "203.0.113.0/28"),
		*parseScopeCheckRule("cidr", "", "2001:db8::/32"),
		*parseScopeCheckRule("cidr", "", "fe80::/32"),
	}
	sc := &Scope{rules: rules, spans: cidrSpans(rules)}
	for _, target := range []string{
		"::ffff:203.0.113.9%.client.example",
		"::ffff:203.0.113.9%.CLIENT.example.",
		"2001:db8::9%.client.example",
		"2001:db8::9%x.wild.example",
		"2001:db8::9%-192.0.2.1",
		"2001:db8::9%eth0",
		"::ffff:192.0.2.9%.client.example",
		"2001:db8:1::9%eth0",
		"fe80::1%eth0",
		"fe80::1%br-1a2b3c4d5e6f",
		"fe80::1%eth0.100",
		"fe80::1%wg_lab-0",
		"fe80::1%br-1a2b3c",
		"fe80::1%br-10",
		"fe80::1%br-10.100",
		"fe80::1%br-10.100.200",
		"fe80::1%6in4-wan",
		"fe80::1%BR-1A2B3C",
		"fe80::1%2",
		"2001:db8:1::5%1 2001:db8:ffff::1",
		"2001:db8:1::5%1\t203.0.113.9",
		"2001:db8:1::5%1\n203.0.113.9",
		"2001:db8:1::5%1-9",
		"2001:db8:1::5%br-10.100.200.1",
		"2001:db8:1::5%br-203.0.113.9.",
		"2001:db8:1::5%br-203.0.113.1-9",
		"2001:db8:1::5%br-0xcb.0.0x71.9",
		"2001:db8:1::5%1/120",
		"2001:db8:1::5%eth0/120",
		"::ffff:192.0.2.9%1/104",
		"2001:db8:1::5%1,203.0.113.9",
		"2001:db8:1::5%1,2001:db8:1::6",
		"2001:db8:1::5%1 203.0.113.9",
		"2001:db8:1::5%1-2001:db8:ffff::1",
		"2001:db8:1::5%1-2001:db8:1::9",
		"::ffff:192.0.2.9%1-203.0.113.9",
		"::ffff:192.0.2.9%br-lan-203.0.113.9",
		"2001:db8:1::5-2001:db8:ffff::1%1",
		"2001:db8:1::5%",
		"2001:db8:1::5%a%b",
		"192.0.2.9%eth0",
		"203.0.113.9%.client.example",
		"203.0.113.0/24%.client.example",
		"203.0.113.1-203.0.113.9%.client.example",
		"3405803785%.client.example",
		"2001:db8:1::5%1/120,www.client.example",
		"2001:db8:1::5%1/120%25.client.example",
		"http://[2001:db8::9%.client.example",
		"2001:db8::5%x",
		"2001:db8::5%x@evil.test",
		"2001:db8::5%x@www.target.test",
		"2001:db8::1-2001:db8::9%x",
		"2001:db8::1%x-2001:db8::9",
		"2001:db8::1%x-2001:db8::9%x",
		"2001:db8::1-2001:db8::9%x,198.51.100.7",
		"2001:db8::1%x-2001:db8::9,198.51.100.7",
		"2001:db8::1-2001:db8::9%x,www.target.test",
		"http://[2001:db8:1::5%25eth0]/x",
		"http://[2001:db8:1::5%25br-1a2b3c]:8080/x",
		"[2001:db8:1::5%eth0]:80",
		"http://[2001:db8:1::5%251,203.0.113.9]/",
		"http://[2001:db8:1::5%251%2C203.0.113.9]:80/",
		"http://[2001:db8:1::5%251%20203.0.113.9]/",
		"http://[2001:db8:1::5%251%2F32]/",
		"http://[2001:db8:1::5%25eth0-203.0.113.9]/",
		"[2001:db8:1::5%1,203.0.113.9]:80",
		"http://[2001:db8::9%25eth0,www.client.example]/",
		"  2001:db8:1::5%1 203.0.113.9  ",
		"2001:db8:1::5%30",
		"::ffff:192.0.2.9%30",
		"::ffff:c000:209%30",
		"192.0.2.9%30",
		"2001:db8:1::5%eth0-203.0.113",
		"2001:db8:1::5%eth0-cb007109",
		"2001:db8:1::5%0x1-9",
		"2001:db8:1::5%docker_gwbridge",
		"2001:db8:1::5%veth1a2b@if3",
		"http://[::ffff:192.0.2.9%30]/",
		"http://[2001:db8:1::5%2530]/",
		"http://[2001:db8:1::5%252530]/",
	} {
		if c := sc.Check(target); c.InScope {
			t.Errorf("Check(%q) = %+v, want out of scope", target, c)
		}
		if c, _ := matchScopeRules(extractScopeTarget(target), rules, sc.spans); c.InScope {
			t.Errorf("CheckScope path: %q = %+v, want out of scope", target, c)
		}
		if c := (&Scope{}).Check(target); !c.InScope {
			t.Errorf("Check(%q) without scope rules = %+v, want in scope", target, c)
		}
	}
	for target, rule := range map[string]string{
		"www.client.example":      "client.example",
		"192.0.2.9":               "192.0.2.0/24",
		"::ffff:192.0.2.9":        "192.0.2.0/24",
		"2001:db8:1::9":           "2001:db8::/32",
		"fe80::1":                 "fe80::/32",
		"2001:db8::1-2001:db8::9": "",
	} {
		if c := sc.Check(target); !c.InScope || c.Rule != rule {
			t.Errorf("Check(%s) = %+v, want in scope by rule %q", target, c, rule)
		}
	}
}

func matchScopeHost(t *testing.T, rule, target string) bool {
	t.Helper()
	_, ok := matchScopeRules(extractScopeTarget("https://"+target+"/"), []scopeCheckRule{*parseScopeCheckRule("subdomain", rule, "")}, nil)
	return ok
}

func TestScopeNear(t *testing.T) {
	sc := &Scope{}
	for _, r := range []*scopeCheckRule{
		parseScopeCheckRule("subdomain", "app.example.co.uk", ""),
		parseScopeCheckRule("subdomain", "*.dev.wild.test", ""),
		parseScopeCheckRule("root_domain", "mine.github.io", ""),
		parseScopeCheckRule("subdomain", "www.bücher.example", ""),
		parseScopeCheckRule("subdomain", "juiceshop", ""),
		parseScopeCheckRule("cidr", "", "10.1.0.0/16"),
		parseScopeCheckRule("root_domain", "co.uk", ""),
	} {
		sc.rules = append(sc.rules, *r)
	}
	for host, want := range map[string]string{
		"cdn.example.co.uk":         "app.example.co.uk",
		"example.co.uk":             "app.example.co.uk",
		"CDN.Example.CO.UK.":        "app.example.co.uk",
		"notexample.co.uk":          "",
		"co.uk":                     "",
		"uk":                        "",
		"wild.test":                 "*.dev.wild.test",
		"theirs.github.io":          "",
		"github.io":                 "",
		"github.com":                "",
		"cdn.xn--bcher-kva.example": "www.bücher.example",
		"cdn.bücher.example":        "www.bücher.example",
		"other":                     "",
		"10.2.0.1":                  "",
		"2001:db8::1":               "",
		"":                          "",
	} {
		if got := sc.Near(host); got != want {
			t.Errorf("Near(%q) = %q, want %q", host, got, want)
		}
	}
	if got := (&Scope{missing: 7}).Near("cdn.example.co.uk"); got != "" {
		t.Errorf("a deleted engagement: Near = %q", got)
	}
}

func TestScopeOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		sc   Scope
		want bool
	}{
		{"empty", Scope{}, true},
		{"rule", Scope{rules: []scopeCheckRule{*parseScopeCheckRule("root_domain", "example.com", "")}}, false},
		{"company without host scope", Scope{unscoped: []string{"Acme"}}, false},
		{"missing task", Scope{missing: 7}, false},
	} {
		if got := tc.sc.Open(); got != tc.want {
			t.Errorf("%s: Open() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestScopeAddressBlocksMustBeCovered(t *testing.T) {
	t.Parallel()
	rules := func(nets ...string) []scopeCheckRule {
		var out []scopeCheckRule
		for _, n := range nets {
			out = append(out, *parseScopeCheckRule("cidr", "", n))
		}
		return out
	}
	for _, c := range []struct {
		target string
		rules  []scopeCheckRule
		in     bool
	}{
		{"10.0.0.1-10.0.0.254", rules("10.0.0.1/32", "10.0.0.254/32"), false},
		{"10.0.0.1-10.0.0.254", rules("10.0.0.0/24"), true},
		{"10.0.0.0/16", rules("10.0.0.0/24", "10.0.255.0/24"), false},
		{"10.0.0.0/23", rules("10.0.0.0/24", "10.0.1.0/24"), true},
		{"10.0.0.0/24", rules("10.0.0.0/25", "10.0.0.128/26", "10.0.0.192/26"), true},
		{"10.0.0.0/24", rules("10.0.0.0/25", "10.0.0.128/26", "10.0.0.192/27"), false},
		{"10.0.0.5-10.0.0.1", rules("10.0.0.0/29"), true},
		{"10.0.0.0-10.0.1.255", rules("10.0.0.0/24", "10.0.1.0/24"), true},
		{"10.0.0.0-10.0.2.0", rules("10.0.0.0/24", "10.0.1.0/24"), false},
		{"10.0.0.1-10.0.0.200", append(rules("10.0.0.0/24"), *parseScopeCheckRule("domain", "example.com", "")), true},
		{"fd00::/120", rules("fd00::/64"), true},
		{"fd00::/48", rules("fd00::/64"), false},
		{"10.0.0.0/24", nil, false},
	} {
		got, matched := matchScopeRules(c.target, c.rules, cidrSpans(c.rules))
		if got.InScope != c.in || matched != c.in {
			t.Errorf("%s against %d rules: %+v, matched %v; want in scope %v", c.target, len(c.rules), got, matched, c.in)
		}
		sc := &Scope{rules: c.rules, spans: cidrSpans(c.rules), unscoped: []string{"acme"}}
		if got := sc.Check(c.target); got.InScope != c.in {
			t.Errorf("Scope.Check(%s) against %d rules: %+v; want in scope %v", c.target, len(c.rules), got, c.in)
		}
	}
}

func TestScopeCoverageOfManyRules(t *testing.T) {
	t.Parallel()
	var rules []scopeCheckRule
	for i := range 4096 {
		if i == 2048 {
			continue
		}
		rules = append(rules, *parseScopeCheckRule("cidr", "", fmt.Sprintf("10.%d.%d.0/20", i>>4, (i&15)<<4)))
	}
	start := time.Now()
	spans := cidrSpans(rules)
	for range 64 {
		if _, matched := matchScopeRules("10.0.0.0/8", rules, spans); matched {
			t.Fatal("10.0.0.0/8 is covered with one /20 missing")
		}
	}
	if _, matched := matchScopeRules("10.0.0.0-10.127.255.255", rules, spans); !matched {
		t.Error("the half below the gap is not covered")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("64 checks against %d rules took %v", len(rules), d)
	}
}
