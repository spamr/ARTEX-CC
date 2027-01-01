package traffic

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func exfilHosts(t *testing.T, v string) *ExfilHosts {
	t.Helper()
	l, err := ParseExfilHosts(v)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func alertsOf(fa *fakeAuditor, rule string) []audit.Event {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	var out []audit.Event
	for _, ev := range fa.events {
		if ev.Attrs["security_rule.name"] == rule {
			out = append(out, ev)
		}
	}
	return out
}

func post(t *testing.T, c *http.Client, u string, body io.Reader) int {
	t.Helper()
	res, err := c.Post(u, "application/octet-stream", body)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

func TestBundledExfilHosts(t *testing.T) {
	l := exfilHosts(t, "")
	for _, tc := range []struct {
		host       string
		port       int
		path       string
		ok, byPath bool
	}{
		{"pastebin.com", 443, "", true, false},
		{"PasteBin.com.", 80, "/raw/x", true, false},
		{"www.pastebin.com", 8443, "", true, false},
		{"abc-1-2-3-4.ngrok-free.app", 443, "", true, false},
		{"eo1.m.pipedream.net", 443, "", true, false},
		{"api.telegram.org", 443, "", true, false},
		{"termbin.com", 9999, "", true, false},
		{"abcde-203-0-113-9.run.pinggy-free.link", 443, "", true, false},
		{"contoso.webhook.office.com", 443, "", true, false},
		{"outlook.office.com", 443, "", false, false},
		{"notpastebin.example", 443, "", false, false},
		{"notpastebin.com", 443, "", false, false},
		{"pastebin.com.evil.example", 443, "", false, false},
		{"pastebin", 443, "", false, false},
		{"pipedream.net", 443, "", false, false},
		{"beeceptor.com", 443, "", false, false},
		{"x.beeceptor.com", 443, "", true, false},
		{"203.0.113.9", 443, "", false, false},
		{"2001:db8::1", 443, "", false, false},
		{"", 443, "", false, false},
		{"discord.com", 443, "", false, false},
		{"discord.com", 443, "/api/v10/users/@me", false, false},
		{"discord.com", 443, "/api/webhooks-docs", false, false},
		{"discord.com", 443, "/api/webhooks/1/secret", true, true},
		{"canary.discord.com", 443, "/api/v10/webhooks/1/secret", true, true},
		{"discord.com", 443, "//api/x/../webhooks/1/secret", true, true},
		{"chat.googleapis.com", 443, "/v1/spaces/AAA/messages", true, true},
		{"chat.googleapis.com", 443, "/v1/spaces/AAA/members", false, false},
		{"github.com", 443, "/x/y", false, false},
		{"registry.npmjs.org", 443, "", false, false},
		{"pypi.org", 443, "", false, false},
	} {
		if ok, byPath := l.match(tc.host, tc.port, tc.path); ok != tc.ok || byPath != tc.byPath {
			t.Errorf("match(%q, %d, %q) = %v, %v, want %v, %v", tc.host, tc.port, tc.path, ok, byPath, tc.ok, tc.byPath)
		}
	}
}

func TestExfilDomainsVariable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "exfil.txt")
	if err := os.WriteFile(file, []byte("# ours\n-*\ndrop.example/up/*/in # path\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v, host string
		port    int
		path    string
		want    bool
	}{
		{"Drop.Example", "a.drop.example", 443, "", true},
		{"drop.example", "pastebin.com", 443, "", true},
		{"*.drop.example", "drop.example", 443, "", false},
		{"*.drop.example", "a.drop.example", 443, "", true},
		{"drop.example:8443", "drop.example", 8443, "", true},
		{"drop.example:8443", "drop.example", 443, "", false},
		{"Bücher.example", "www.xn--bcher-kva.example", 443, "", true},
		{"198.51.100.7 203.0.113.0/24", "198.51.100.7", 80, "", true},
		{"198.51.100.7 203.0.113.0/24", "203.0.113.200", 80, "", true},
		{"203.0.113.0/24", "203.0.113.200", 80, "", true},
		{"[2001:db8::1]:443", "2001:0DB8::1", 443, "", true},
		{" drop.example/api/hooks ", "drop.example", 443, "/api/hooks/1", true},
		{"drop.example/api/hooks", "drop.example", 443, "/api", false},
		{"drop.example/api/hooks", "pastebin.com", 443, "", true},
		{"-203.0.113.0/24", "pastebin.com", 443, "", true},
		{"203.0.113.0/24, -203.0.113.128/25", "203.0.113.200", 443, "", false},
		{"203.0.113.0/24, -203.0.113.128/25", "203.0.113.1", 443, "", true},
		{"drop.example/hook.php,", "drop.example", 443, "/hook.php", true},
		{"-pastebin.com", "pastebin.com", 443, "", false},
		{"-pastebin.com", "www.pastebin.com", 443, "", false},
		{"-pastebin.com", "paste.ee", 443, "", true},
		{"-discord.com", "discord.com", 443, "/api/webhooks/1/x", false},
		{"-own.ngrok.app", "own.ngrok.app", 443, "", false},
		{"-own.ngrok.app", "other.ngrok.app", 443, "", true},
		{"-*", "pastebin.com", 443, "", false},
		{"-*, drop.example", "drop.example", 443, "", true},
		{"drop.example, -*", "drop.example", 443, "", true},
		{"-*, drop.example/hook", "drop.example", 443, "/hook/1", true},
		{"-*, drop.example/hook", "drop.example", 443, "/hooks", false},
		{file, "drop.example", 443, "/up/7/in", true},
		{file, "drop.example", 443, "/up", false},
		{file, "pastebin.com", 443, "", false},
	} {
		if got, _ := exfilHosts(t, tc.v).match(tc.host, tc.port, tc.path); got != tc.want {
			t.Errorf("%q: match(%q, %d, %q) = %v, want %v", tc.v, tc.host, tc.port, tc.path, got, tc.want)
		}
	}
	for _, bad := range []string{"-", "--x", "*.", "https://x.example/", "x.example/", "x.example/a*", "x.example/../a", "x.example/a?b", "-x.example/a", "host:99999", "a.*.example", "10.0.0.0/33", "10.0.0.1/hook", "x.example/a%2Fb", "x.example?a=b", "user@x.example", "user:pw@x.example/a", "../x/a", `x\y`} {
		if _, err := ParseExfilHosts("ok.example, " + bad); err == nil || !strings.Contains(err.Error(), "ARTEX_EXFIL_DOMAINS") {
			t.Errorf("entry %q: err = %v, want one naming the variable", bad, err)
		}
	}
	for _, bad := range []string{filepath.Join(t.TempDir(), "missing"), "/etc/artex/exfil.txt", "/etc/artex/exfil", "./exfil.txt", "./exfil", "../exfil", "exfil/list", "conf.d/exfil.txt", ".config/exfil", "~/exfil", `C:\artex\exfil.txt`, `conf\exfil`, "https://x.example/a"} {
		if _, err := ParseExfilHosts(bad); err == nil || !strings.Contains(err.Error(), "file") {
			t.Errorf("value %q: err = %v, want one saying it names no file", bad, err)
		}
	}
	for _, lone := range []string{"x.example/api", `conf\allow`} {
		if _, err := EgressAllowList(lone); err == nil {
			t.Errorf("ARTEX_EGRESS_ALLOW accepted %q, which names no file", lone)
		}
	}
}

// A listed destination raises dest.exfil once, whether the request is plain
// HTTP or inside a tunnel, recorded or not, with no scope loaded, and the
// alert holds neither the path, the query nor the body.
func TestDestExfilThroughTheProxy(t *testing.T) {
	plain, _ := countingTarget(t, false)
	secure, _ := countingTarget(t, true)
	raw := serveConns(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	for _, tc := range []struct{ name, base string }{
		{"plain HTTP", plain.URL},
		{"intercepted tunnel", secure.URL},
		{"unrecorded tunnel", ""},
	} {
		tr, fa := startTaggedProxy(t)
		tr.SetExfilHosts(exfilHosts(t, "127.0.0.1"))
		if tc.base == "" {
			addr, err := tr.TaggedProxyAddr("chat/a")
			if err != nil {
				t.Fatal(err)
			}
			echoTunnel(t, addr, raw)
		} else if code := post(t, taggedClient(t, tr, "chat/a"), tc.base+"/hook/PATHSECRET?k=QUERYSECRET", strings.NewReader("BODYSECRET")); code != http.StatusOK {
			t.Fatalf("%s: POST = %d", tc.name, code)
		}
		alerts := alertsOf(fa, "dest.exfil")
		if len(alerts) != 1 {
			t.Fatalf("%s: %d dest.exfil alerts, want 1", tc.name, len(alerts))
		}
		a := alerts[0]
		if a.Attrs["artex.alert.severity"] != "high" || a.Attrs["server.address"] != "127.0.0.1" || a.Attrs["artex.identity"] != "chat/a" || a.Attrs["security_rule.category"] != "exfil" {
			t.Errorf("%s: alert %v", tc.name, a.Attrs)
		}
		b, _ := json.Marshal(a)
		if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "hook") {
			t.Errorf("%s: alert holds request content: %s", tc.name, b)
		}
	}
}

// Only the path makes some hosts a drop: the CONNECT raises nothing, and the
// request inside the tunnel does.
func TestDestExfilByPathInsideATunnel(t *testing.T) {
	target, _ := countingTarget(t, true)
	tr, fa := startTaggedProxy(t)
	tr.SetExfilHosts(exfilHosts(t, "-*, localhost/api/webhooks"))
	client := proxyClient(t, tr)
	base := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	if post(t, client, base+"/api/users", nil); len(alertsOf(fa, "dest.exfil")) != 0 {
		t.Error("a request to another path raised dest.exfil")
	}
	post(t, client, base+"/api/webhooks/1/PATHSECRET", nil)
	alerts := alertsOf(fa, "dest.exfil")
	if len(alerts) != 1 {
		t.Fatalf("%d dest.exfil alerts, want 1", len(alerts))
	}
	if b, _ := json.Marshal(alerts[0]); strings.Contains(string(b), "webhooks") || strings.Contains(string(b), "PATHSECRET") {
		t.Errorf("alert holds the path: %s", b)
	}
}

// Block refuses the request before the name is resolved, so a bundled name
// is safe to use here.
func TestDestExfilWhenBlocked(t *testing.T) {
	tr, fa := startTaggedProxy(t)
	tr.SetExfilHosts(exfilHosts(t, ""))
	tr.SetEgressPolicy(EgressBlock, nil)
	tr.SetScope(scopeOf("in.example"))
	if code := get(t, proxyClient(t, tr), "http://pastebin.com/x"); code != http.StatusForbidden {
		t.Fatalf("GET = %d, want 403", code)
	}
	if code, _ := rawProxyRequest(t, tr, "CONNECT webhook.site:443 HTTP/1.1\r\nHost: webhook.site:443\r\n\r\n"); code != http.StatusForbidden {
		t.Fatalf("CONNECT = %d, want 403", code)
	}
	alerts := alertsOf(fa, "dest.exfil")
	if len(alerts) != 2 {
		t.Fatalf("%d dest.exfil alerts, want 2", len(alerts))
	}
	for _, a := range alerts {
		wantScopeAttrs(t, "alert", a.Attrs, false, destOther, actionBlock, "")
		if !strings.HasSuffix(a.Body, ", blocked") {
			t.Errorf("reason %q does not say it was blocked", a.Body)
		}
	}
}

// The CONNECT went to a host in scope, so it raised nothing; once the scope
// narrows, the blocked request inside the tunnel does.
func TestDestExfilBlockedInsideATunnel(t *testing.T) {
	target, hits := countingTarget(t, true)
	tr, fa := startTaggedProxy(t)
	tr.SetExfilHosts(exfilHosts(t, "127.0.0.1"))
	tr.SetEgressPolicy(EgressBlock, nil)
	tr.SetScope(scopeOf("127.0.0.1"))
	host := strings.TrimPrefix(target.URL, "https://")
	req := "GET /x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if code := rawTunnel(t, tr, host, "localhost", req, func() { tr.SetScope(scopeOf("in.example")) }); code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("GET = %d with %d hits, want 403 and none", code, hits.Load())
	}
	alerts := alertsOf(fa, "dest.exfil")
	if len(alerts) != 1 {
		t.Fatalf("%d dest.exfil alerts, want 1", len(alerts))
	}
	wantScopeAttrs(t, "alert", alerts[0].Attrs, false, destOther, actionBlock, "")
}

func TestDestExfilExemptions(t *testing.T) {
	open := func(string) ScopeCheck { return ScopeCheck{InScope: true, Open: true} }
	stale := func(string) ScopeCheck { return ScopeCheck{InScope: true, Stale: true} }
	for _, tc := range []struct {
		name   string
		policy EgressPolicy
		allow  []string
		scope  ScopeFunc
		want   int
	}{
		{"no scope", EgressAlert, nil, nil, 1},
		{"out of scope", EgressAlert, nil, scopeOf("in.example"), 1},
		{"observe", EgressObserve, nil, scopeOf("in.example"), 1},
		{"scope without hosts", EgressAlert, nil, open, 1},
		{"stale scope", EgressAlert, nil, stale, 1},
		{"in scope", EgressAlert, nil, scopeOf("oob.webhook.site"), 0},
		{"in scope under block", EgressBlock, nil, scopeOf("oob.webhook.site"), 0},
		{"allow-listed", EgressAlert, []string{"*.webhook.site"}, scopeOf("in.example"), 0},
		{"allow-listed with no scope", EgressAlert, []string{"oob.webhook.site:443"}, nil, 0},
	} {
		tr, fa := &Traffic{}, &fakeAuditor{}
		tr.SetAudit(fa)
		tr.SetExfilHosts(exfilHosts(t, ""))
		tr.SetEgressPolicy(tc.policy, tc.allow)
		tr.SetScope(tc.scope)
		tr.checkEgress("oob.webhook.site", 443, Attribution{})
		if n := len(alertsOf(fa, "dest.exfil")); n != tc.want {
			t.Errorf("%s: %d dest.exfil alerts, want %d", tc.name, n, tc.want)
		}
	}
}

func TestDestExfilNeverForAnthropic(t *testing.T) {
	tr, fa := &Traffic{}, &fakeAuditor{}
	tr.SetAudit(fa)
	tr.SetExfilHosts(exfilHosts(t, "anthropic.com"))
	f := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "api.anthropic.com", Path: "/v1/messages"}}}
	tr.gateRequest(f)
	req := httptest.NewRequest(http.MethodConnect, "http://api.anthropic.com:443", nil)
	req.Host = "api.anthropic.com:443"
	if ok, err := tr.admitConnect(httptest.NewRecorder(), req); !ok {
		t.Fatal(err)
	}
	if n := fa.count(audit.EventAlert); n != 0 {
		t.Errorf("%d alerts for an Anthropic host, want none", n)
	}
}
