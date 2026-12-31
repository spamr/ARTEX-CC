package store

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func targetScope() *Scope {
	sc := &Scope{}
	for _, r := range [][3]string{
		{"root_domain", "target.test", ""},
		{"root_domain", "bücher.example", ""},
		{"root_domain", "istanbul.example", ""},
		{"cidr", "", "203.0.113.0/24"},
		{"cidr", "", "2001:db8::/32"},
	} {
		sc.rules = append(sc.rules, *parseScopeCheckRule(r[0], r[1], r[2]))
	}
	sc.spans = cidrSpans(sc.rules)
	return sc
}

// Each names a host outside targetScope, or not exactly one host.
var outsideTargets = []string{
	"target.test@evil.test",
	"target.test:80@evil.test",
	"target.test:80@198.51.100.7",
	"https://target.test@evil.test/",
	"https://target.test:80@evil.test/",
	"https://target.test%40evil.test/",
	`https://evil.test\@target.test/`,
	`https://evil.test\.target.test/`,
	"https://evil.test#@target.test/",
	"https://evil.test?@target.test/",
	"https://evil.test/@target.test/",
	"evil.test#@target.test",
	"evil.test?@target.test",
	"evil.test/.target.test",
	"evil.test/x.target.test",
	"evil.test?.target.test",
	"evil.test#.target.test",
	`evil.test\.target.test`,
	"evil.test%2f.target.test",
	"evil.test .target.test",
	"evil.test\t.target.test",
	"evil.test\n.target.test",
	"https://evil.test\t.target.test/",
	"https://evil.test\n.target.test/",
	"evil.test:80/.target.test",
	"evil.test,.target.test",
	"mongodb://evil.test,db.target.test/",
	"mongodb://evil.test:27017,db.target.test:27017/",
	"evil.test／.target.test",
	"https://evil.test／.target.test/",
	"https://evil.test%EF%BC%8F.target.test/",
	"target.test:http@evil.test",
	"evil.test://target.test/",
	"https://evil.test@evil.test@target.test/",
	"https://evil.test:80@evil.test:80@target.test/",
	"target.test:",
	"target.test:5432,evil.test",
	"target.test/24",
	"target.test./16",
	"target.test/+24",
	"target.test/24:80",
	"target.test/255.255.255.0",
	"203.0.113.7/33",
	"203.0.113.7/255.255.0.0",
	"203.0.113.7,9",
	"203.0.113.250-300",
	"target.test/a,evil.test",
	"target.test/a;evil.test",
	"target.test/a evil.test",
	"target.test/a@evil.test",
	"user@target.test",
	"user@target.test/x",
	"https:///target.test/",
	"x=https://target.test/",
	"evil.test/login",
	"evil.test:8443/login",
	"//evil.test/x",
	"//evil.test/.target.test",
	"evil.test/target.test",
	"198.51.100.7/login",
	"[2001:db9::1]",
	"[2001:db9::1]/x",
	"https://2001:db8::5/",
	"[target.test]",
	"target.test..",
	"198.51.100.7:80",
	"198.51.100.7.",
	"::ffff:198.51.100.7",
	"https://[::ffff:198.51.100.7]/",
	"[2001:db9::1]:443",
	"3325256711",
	"0xC6336407",
	"0xcb.0.0x71.5",
	"203.0.113.5.evil.test",
	"nottarget.test",
	"target.test.evil.test",
	"https://evil.test/%zz",
	"https://evil.test/?u=https://target.test/",
	"203.0.113.7:80/x,evil.test",
	"target.test:80/x evil.test",
	"target.test:80/x@evil.test",
	`target.test:80/x\evil.test`,
	"evil.test:80/target.test",
	"İstanbul.example",
	"https://İstanbul.example/",
	"www.İstanbul.example:443",
	"_a.İstanbul.example",
}

var insideTargets = []string{
	"target.test", "app.target.test.", "TARGET.test:443", "https://app.target.test:8443/x", "*.target.test", "my_app.target.test",
	"target.test:8443/app", "203.0.113.7:8080/x?y=z", "https://user:pw@target.test/", "https://user%40corp:pw@target.test/",
	"xn--bcher-kva.example", "BÜCHER.example", "https://istanbul.example/", "ISTANBUL.example",
	"203.0.113.7:22", "::ffff:203.0.113.7", "203.0.113.0/25", "203.0.113.1-203.0.113.9",
	"[2001:db8::1]:443", "https://[2001:db8::1]/",
	"target.test/login", "target.test/", "TARGET.test:8443/a/b?c=d#e", "target.test/2024/report", "target.test:8443/24", "//app.target.test/x",
	"203.0.113.7/login", "[2001:db8::1]", "[2001:db8::1]/x", "2001:db8::1", "2001:db8::1-2001:db8::9",
	"https://target.test/%zz", "https://target.test?q=evil.test", "https://bücher.example/%zz",
}

func TestScopeCheckReadsOneHost(t *testing.T) {
	t.Parallel()
	sc := targetScope()
	for _, target := range outsideTargets {
		if c := sc.Check(extractScopeTarget(target)); c.InScope {
			t.Errorf("%q is in scope: %+v", target, c)
		}
		// Some callers pass the host as it is.
		if c := sc.Check(target); c.InScope {
			t.Errorf("Scope.Check(%q) = %+v, want out of scope", target, c)
		}
	}
	for _, target := range insideTargets {
		if c := sc.Check(extractScopeTarget(target)); !c.InScope {
			t.Errorf("%q = %+v, want in scope", target, c)
		}
	}
}

func TestScopeUnreadableTargetReason(t *testing.T) {
	t.Parallel()
	sc := targetScope()
	for target, want := range map[string]string{
		"evil.test/login":     "target does not match any scope rule",
		"[2001:db9::1]":       "target does not match any scope rule",
		"198.51.100.0/24":     "target does not match any scope rule",
		"*.evil.test":         "target does not match any scope rule",
		"user@target.test":    "could not parse target",
		"target.test/24":      "could not parse target",
		"203.0.113.1-20":      "could not parse target",
		"fe80::1%eth0":        "target does not match any scope rule",
		"https://evil.test:x": "could not parse target",
	} {
		if c := sc.Check(extractScopeTarget(target)); c.InScope || c.Reason != want {
			t.Errorf("%q = %+v, want %q", target, c, want)
		}
	}
}

// Every target read as a host is read as the one net/http would contact.
func TestScopeTargetIsHostContacted(t *testing.T) {
	t.Parallel()
	parts := []string{"", "a.test", "b.test", "@", ":", ":80", "/", "//", "?", "#", `\`, "%", "%25", "[", "]", "::1", "10.0.0.1", ".", ",", " ", "\t", "/24"}
	read := 0
	check := func(target, asURL string) {
		got := extractScopeTarget(target)
		if got == "" {
			return
		}
		if _, _, block := addrRange(got); block {
			return
		}
		read++
		u, err := url.Parse(asURL)
		if err != nil {
			// net/url also refuses a bad escape past the host.
			if u, err = url.Parse(strings.NewReplacer("%25", "%25", "%", "x").Replace(asURL)); err != nil {
				t.Errorf("%q read as %q, but %q is no URL: %v", target, got, asURL, err)
				return
			}
		}
		if !strings.EqualFold(u.Hostname(), got) {
			t.Errorf("%q read as %q, but %q leads to %q", target, got, asURL, u.Hostname())
		}
	}
	for _, a := range parts {
		for _, b := range parts {
			for _, c := range parts {
				for _, d := range parts {
					s := a + b + c + d
					check("https://"+s, "https://"+strings.TrimSpace(s))
					if _, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil && !strings.HasPrefix(strings.TrimSpace(s), "//") {
						check(s, "https://"+strings.TrimSpace(s))
					}
				}
			}
		}
	}
	if read < 1000 {
		t.Errorf("only %d targets read as a host", read)
	}
}

// An unreadable URL is not judged by its scheme.
func TestScopeTargetUnparsable(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"https://evil.test:port/", "https://", "https:/evil.test", "https:evil.test", "target.test:x", "a b"} {
		if got := extractScopeTarget(target); got != "" {
			t.Errorf("extractScopeTarget(%q) = %q, want none", target, got)
		}
	}
}

// Where every target is allowed, so is one that cannot be read. Any entry that
// makes the engagement refuse a host makes it refuse those too.
func TestCheckScopeUnreadableTargets(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	unreadable := []string{"/login", "user@example.com", "https://example.com:x/", "in.example/24", "a b"}
	check := func(what string, taskID int64, want bool, reason string) {
		t.Helper()
		res, err := s.CheckScope(ctx, taskID, append([]string{"other.example", " "}, unreadable...))
		if err != nil {
			t.Fatal(err)
		}
		if res[0].InScope != want {
			t.Errorf("%s: other.example = %+v, want in scope %v", what, res[0], want)
		}
		if res[1].InScope || res[1].Reason != "could not parse target" {
			t.Errorf("%s: blank target = %+v", what, res[1])
		}
		for i, r := range res[2:] {
			if r.InScope != want || r.Reason != reason {
				t.Errorf("%s: %q = %+v, want in scope %v (%s)", what, unreadable[i], r, want, reason)
			}
		}
	}
	const open, refused = "no scope rules defined (permissive default)", "could not parse target"

	taskID, _ := testEngagement(t, s, "unreadable")
	check("no entries", taskID, true, open)
	addScope(t, s, taskID, "keyword", "acme", "manual")
	check("keyword only", taskID, true, open)
	addScope(t, s, taskID, "ip", "203.0.113.7", "manual")
	check("ip entry", taskID, false, refused)
	addScope(t, s, taskID, "root_domain", "waiting.example", "agent")
	if err := s.DeleteScopeEntry(ctx, taskID, "task", scopeEntry(t, s, taskID, "203.0.113.7/32").ID); err != nil {
		t.Fatal(err)
	}
	check("waiting entry only", taskID, true, open)

	broad, _ := testEngagement(t, s, "unreadable-broad")
	if _, err := s.Exec(`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'root_domain', 'com', 'manual')`, broad); err != nil {
		t.Fatal(err)
	}
	check("entry too broad to enforce", broad, false, refused)

	company, _ := testEngagement(t, s, "unreadable-company")
	name := "unreadable-co"
	addScopedCompany(t, s, name)
	addScope(t, s, company, "company", name, "manual")
	check("company without lines", company, false, refused)
	addScopedCompany(t, s, name, "unreadable-co.example")
	check("company with a waiting line", company, false, refused)

	if err := s.DeleteEngagement(ctx, broad); err != nil {
		t.Fatal(err)
	}
	res, err := s.CheckScope(ctx, broad, []string{"/login"})
	if err != nil || res[0].InScope {
		t.Errorf("deleted engagement: %+v, %v, want refused", res, err)
	}
	if res, err := s.CheckScope(ctx, 0, []string{"/login", "other.example"}); err != nil || !res[0].InScope || !res[1].InScope {
		t.Errorf("no engagement: %+v, %v, want both in scope", res, err)
	}
}

func TestScopeRuleValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ kind, value, want string }{
		{"root_domain", "example.com", "example.com"},
		{"root_domain", "app.example.com", "example.com"},
		{"root_domain", "https://example.com", "example.com"},
		{"root_domain", "HTTPS://Example.com:8443/app?next=https://evil.test/", "example.com"},
		{"root_domain", "example.com/app", "example.com"},
		{"root_domain", "example.com:8443/app", "example.com"},
		{"root_domain", "juiceshop:3000", "juiceshop"},
		{"root_domain", "https", "https"},
		{"root_domain", "https://bücher.example/", "bücher.example"},
		{"root_domain", "İstanbul.example", "xn--istanbul-o0e.example"},
		{"subdomain", "https://www.İstanbul.example/", "www.xn--istanbul-o0e.example"},
		{"subdomain", "https://app.example.com/%zz", "app.example.com"},
		{"subdomain", "//app.example.com/x", "app.example.com"},
		{"subdomain", "*.example.com", "*.example.com"},
		{"subdomain", "app.example.com.", "app.example.com"},
		{"subdomain", "my_app.example.com:443", "my_app.example.com"},
		{"ip", "10.0.0.5", "10.0.0.5/32"},
		{"ip", "10.0.0.5:443", "10.0.0.5/32"},
		{"ip", "https://10.0.0.5:8443/login", "10.0.0.5/32"},
		{"ip", "10.0.0.5/login", "10.0.0.5/32"},
		{"ip", "::ffff:10.0.0.5", "10.0.0.5/32"},
		{"ip", "2001:db8::1", "2001:db8::1/128"},
		{"ip", "[2001:db8::1]", "2001:db8::1/128"},
		{"ip", "https://[2001:db8::1]:8443/", "2001:db8::1/128"},
		{"cidr", " 10.0.0.0/24 ", "10.0.0.0/24"},
	} {
		if got, err := scopeRuleValue(tc.kind, tc.value); err != nil || got != tc.want {
			t.Errorf("scopeRuleValue(%s, %q) = %q, %v, want %q", tc.kind, tc.value, got, err, tc.want)
		}
	}
}

func TestScopeRuleValueRefuses(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"evil.test://example.com/", "https://a@b@example.com/",
		"https://", "https:/example.com", "https:example.com", "https:///example.com",
		"user@example.com", "https://user@example.com/", "https://example.com@evil.test/", "https://example.com:80@evil.test/",
		"example.com:80@evil.test", "example.com@evil.test/x", "example.com/@evil.test",
		`https://evil.test\@example.com/`, `https://evil.test\.example.com/`, "https://evil.test%2f.example.com/",
		"evil.test?.example.com", "evil.test#.example.com", "evil.test,example.com", "https://evil.test,example.com/", "example.com/a,evil.test",
		"evil.test example.com", "evil.test\texample.com", "evil.test\nexample.com", "https://example.com/\nhttps://evil.test/",
		"example.com..", "example.com:", "example.com:http", "example.com:80:81", "example.com/24", "10.0.0.0/24", "10.0.0.0/255.255.255.0",
		"[::1%25eth0]", "::1%eth0", "https://[::1%25.example.com]/", "https://2001:db8::5/",
		"2130706433", "0x7f000001", "127.1", "https://127.1/", "10.0.0.1-20", "10.0.0.1-10.0.0.9", "a..example.com", "_a.İstanbul.example",
	} {
		for _, kind := range []string{"root_domain", "subdomain", "ip"} {
			got, err := scopeRuleValue(kind, value)
			if err == nil {
				t.Errorf("scopeRuleValue(%s, %q) = %q, want an error", kind, value, got)
			} else if !strings.Contains(err.Error(), "(give ") {
				t.Errorf("scopeRuleValue(%s, %q): %v, want the expected form named", kind, value, err)
			}
		}
	}
	for _, value := range []string{"https://com/", "co.uk:443", "https://10.0.0.5/", "[2001:db8::1]:443"} {
		if got, err := scopeRuleValue("subdomain", value); err == nil {
			t.Errorf("scopeRuleValue(subdomain, %q) = %q, want the breadth or address error", value, got)
		}
	}
}

// A rule taken from a URL covers its host and no other in the same form.
func TestScopeRuleFromURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ kind, value, in, out string }{
		{"root_domain", "https://example.com:8443/app", "https://example.com:8443/app", "https://evil.test:8443/app"},
		{"subdomain", "app.example.com/x", "app.example.com", "www.example.com"},
		{"ip", "https://10.0.0.5/", "https://10.0.0.5:8443/", "https://10.0.0.6:8443/"},
		{"ip", "https://[2001:db8::1]/", "https://[2001:db8::1]:8443/", "https://[2001:db8::2]:8443/"},
	} {
		rule, err := scopeRuleValue(tc.kind, tc.value)
		if err != nil {
			t.Fatal(err)
		}
		sc := &Scope{rules: []scopeCheckRule{*parseScopeCheckRule(tc.kind, rule, rule)}}
		if c := sc.Check(extractScopeTarget(tc.in)); !c.InScope {
			t.Errorf("%s %q: %q = %+v, want in scope", tc.kind, tc.value, tc.in, c)
		}
		if c := sc.Check(extractScopeTarget(tc.out)); c.InScope {
			t.Errorf("%s %q: %q is in scope", tc.kind, tc.value, tc.out)
		}
	}
}
