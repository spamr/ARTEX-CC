package traffic

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func scopeOf(hosts ...string) ScopeFunc {
	return func(host string) ScopeCheck {
		if slices.Contains(hosts, host) {
			return ScopeCheck{InScope: true, Rule: host}
		}
		return ScopeCheck{}
	}
}

func countingTarget(t *testing.T, tls bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewUnstartedServer(h)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, &n
}

func scopeAlerts(fa *fakeAuditor) []audit.Event {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	var out []audit.Event
	for _, ev := range fa.events {
		if ev.Name == audit.EventAlert && ev.Attrs["security_rule.name"] == "scope.out" {
			out = append(out, ev)
		}
	}
	return out
}

func wantScopeAttrs(t *testing.T, what string, attrs map[string]any, in bool, class, action, rule string) {
	t.Helper()
	if attrs["artex.in_scope"] != in || attrs["artex.destination_class"] != class || attrs["artex.policy_action"] != action {
		t.Errorf("%s: in_scope=%v class=%v action=%v, want %v %s %s", what, attrs["artex.in_scope"], attrs["artex.destination_class"], attrs["artex.policy_action"], in, class, action)
	}
	if got, _ := attrs["artex.scope_rule"].(string); got != rule {
		t.Errorf("%s: scope_rule = %q, want %q", what, got, rule)
	}
}

func TestParseEgressPolicy(t *testing.T) {
	for in, want := range map[string]EgressPolicy{"": EgressAlert, "alert": EgressAlert, " Block ": EgressBlock, "OBSERVE": EgressObserve} {
		if got, err := ParseEgressPolicy(in); got != want || err != nil {
			t.Errorf("ParseEgressPolicy(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if _, err := ParseEgressPolicy("deny"); err == nil {
		t.Error("ParseEgressPolicy accepted deny")
	}
}

func TestEgressAllowList(t *testing.T) {
	got, err := EgressAllowList(" proxy.golang.org, *.pypi.org  oob.example:8443\n")
	if err != nil || !slices.Equal(got, []string{"proxy.golang.org", "*.pypi.org", "oob.example:8443"}) {
		t.Errorf("list = %q, %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "allow.txt")
	if err := os.WriteFile(path, []byte("# registries\nregistry.npmjs.org # npm\n\n203.0.113.7, *.oob.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = EgressAllowList(path)
	if err != nil || !slices.Equal(got, []string{"registry.npmjs.org", "203.0.113.7", "*.oob.example"}) {
		t.Errorf("file = %q, %v", got, err)
	}
	if _, err := EgressAllowList(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file was accepted")
	}
	for _, bad := range []string{"a.*.example", "https://x.example/", "*.", ":443", "foo:bar:baz", "host:99999", "host:0", "*.x.example:443"} {
		if _, err := EgressAllowList("ok.example, " + bad); err == nil {
			t.Errorf("entry %q was accepted", bad)
		}
		path := filepath.Join(t.TempDir(), "bad.txt")
		_ = os.WriteFile(path, []byte(bad), 0o600)
		if _, err := EgressAllowList(path); err == nil {
			t.Errorf("entry %q in a file was accepted", bad)
		}
	}
	got, err = EgressAllowList("a.example # c.example, d.example")
	if err != nil || !slices.Equal(got, []string{"a.example"}) {
		t.Errorf("comment in the value = %q, %v, want a.example only", got, err)
	}
	got, err = EgressAllowList("10.0.0.0/8")
	if err != nil || !slices.Equal(got, []string{"10.0.0.0/8"}) {
		t.Errorf("CIDR = %q, %v", got, err)
	}
	got, err = EgressAllowList("Bücher.example, [2001:db8::1]:443, 2001:db8::2")
	if err != nil || !slices.Equal(got, []string{"xn--bcher-kva.example", "[2001:db8::1]:443", "2001:db8::2"}) {
		t.Errorf("normalized = %q, %v", got, err)
	}
	got, err = EgressAllowList("İstanbul.example")
	if err != nil || slices.Contains(got, "istanbul.example") {
		t.Errorf("a name lowercased to another one = %q, %v", got, err)
	}
	if _, err := EgressAllowList("_a.İstanbul.example"); err == nil {
		t.Error("a name with no ASCII form was accepted")
	}
	got, err = EgressAllowList("My_Host.Example, Svc_A.Example:8443")
	if err != nil || !slices.Equal(got, []string{"my_host.example", "svc_a.example:8443"}) {
		t.Errorf("names IDNA rejects = %q, %v, want them lowercased", got, err)
	}
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressBlock, got)
	tr.SetScope(scopeOf())
	if v := tr.egressVerdict("my_host.example", 80); v.class != destInfra {
		t.Errorf("my_host.example class %s, want %s", v.class, destInfra)
	}
	if _, err := EgressAllowList("10.0.0.0/33"); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Errorf("bad CIDR error = %v, want it named as an invalid entry", err)
	}
}

// Out of scope under the default policy: allowed, recorded with the scope
// fields, and alerted.
func TestEgressAlertByDefault(t *testing.T) {
	target, hits := countingTarget(t, false)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in.example"))

	if code := get(t, taggedClient(t, tr, "chat/a"), target.URL+"/x"); code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("out-of-scope GET = %d with %d hits, want 200 reaching the target", code, hits.Load())
	}
	ev := fa.wait(t, audit.EventHTTP, 1)[0]
	wantScopeAttrs(t, "http event", ev.Attrs, false, destOther, actionFlag, "")
	alerts := scopeAlerts(fa)
	if len(alerts) != 1 {
		t.Fatalf("%d scope.out alerts, want 1", len(alerts))
	}
	a := alerts[0].Attrs
	wantScopeAttrs(t, "alert", a, false, destOther, actionFlag, "")
	if a["server.address"] != "127.0.0.1" || a["artex.identity"] != "chat/a" || a["artex.alert.severity"] != "warning" {
		t.Errorf("alert attrs = %v", a)
	}
}

func TestEgressBlock(t *testing.T) {
	plain, plainHits := countingTarget(t, false)
	tlsTarget, tlsHits := countingTarget(t, true)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in.example"))
	tr.SetEgressPolicy(EgressBlock, nil)
	client := proxyClient(t, tr)

	res, err := client.Get(plain.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || strings.TrimSpace(string(body)) != egressBlockedMessage {
		t.Errorf("blocked GET = %d %q, want 403 %q", res.StatusCode, body, egressBlockedMessage)
	}
	if res, err := client.Get(tlsTarget.URL + "/x"); err == nil {
		res.Body.Close()
		t.Error("blocked CONNECT succeeded")
	}
	if plainHits.Load() != 0 || tlsHits.Load() != 0 {
		t.Errorf("blocked requests reached the targets: plain %d, tls %d", plainHits.Load(), tlsHits.Load())
	}
	alerts := scopeAlerts(fa)
	if len(alerts) != 2 {
		t.Fatalf("%d scope.out alerts, want one per blocked request", len(alerts))
	}
	for _, al := range alerts {
		wantScopeAttrs(t, "alert", al.Attrs, false, destOther, actionBlock, "")
		if !strings.HasSuffix(al.Body, ", blocked") {
			t.Errorf("alert reason %q does not say it was blocked", al.Body)
		}
	}
	if n := fa.count(audit.EventHTTP); n != 0 {
		t.Errorf("%d http events for blocked requests, want none", n)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://203.0.113.9:443", nil)
	req.Host = "203.0.113.9:443"
	if ok, _ := tr.admitConnect(rec, req); ok || rec.Code != http.StatusForbidden || strings.TrimSpace(rec.Body.String()) != egressBlockedMessage {
		t.Errorf("CONNECT to an out-of-scope IP = %v %d %q, want refused with 403", ok, rec.Code, rec.Body.String())
	}
}

// Requests inside an intercepted tunnel go where the CONNECT said, so only
// the CONNECT raises the alert.
func TestEgressTunnelAlertsOnce(t *testing.T) {
	target, hits := countingTarget(t, true)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in.example"))
	client := taggedClient(t, tr, "chat/a")

	for range 3 {
		if code := get(t, client, target.URL+"/x"); code != http.StatusOK {
			t.Fatalf("GET = %d", code)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("%d hits, want 3", hits.Load())
	}
	for _, ev := range fa.wait(t, audit.EventHTTP, 3) {
		wantScopeAttrs(t, "http event", ev.Attrs, false, destOther, actionFlag, "")
	}
	if n := len(scopeAlerts(fa)); n != 1 {
		t.Errorf("%d scope.out alerts for one tunnel, want 1", n)
	}
}

func TestEgressAllowListNeverFlagged(t *testing.T) {
	target, hits := countingTarget(t, false)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in.example"))
	tr.SetEgressPolicy(EgressBlock, []string{"127.0.0.1"})

	if code := get(t, proxyClient(t, tr), target.URL+"/x"); code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allow-listed GET = %d with %d hits, want 200", code, hits.Load())
	}
	ev := fa.wait(t, audit.EventHTTP, 1)[0]
	wantScopeAttrs(t, "http event", ev.Attrs, false, destInfra, actionObserve, "")
	if n := len(scopeAlerts(fa)); n != 0 {
		t.Errorf("%d scope.out alerts for an allow-listed host, want none", n)
	}
}

func TestEgressObserveAndInScope(t *testing.T) {
	target, _ := countingTarget(t, false)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in.example"))
	tr.SetEgressPolicy(EgressObserve, nil)
	client := proxyClient(t, tr)

	if code := get(t, client, target.URL+"/x"); code != http.StatusOK {
		t.Fatalf("observed GET = %d", code)
	}
	wantScopeAttrs(t, "observed", fa.wait(t, audit.EventHTTP, 1)[0].Attrs, false, destOther, actionObserve, "")

	tr.SetScope(scopeOf("127.0.0.1"))
	tr.SetEgressPolicy(EgressBlock, nil)
	if code := get(t, client, target.URL+"/x"); code != http.StatusOK {
		t.Fatalf("in-scope GET under block = %d", code)
	}
	wantScopeAttrs(t, "in scope", fa.wait(t, audit.EventHTTP, 2)[1].Attrs, true, destTarget, actionObserve, "127.0.0.1")
	if n := len(scopeAlerts(fa)); n != 0 {
		t.Errorf("%d scope.out alerts, want none", n)
	}
}

// A new scope applies to the next request, without restarting the proxy.
func TestEgressScopeChangeApplies(t *testing.T) {
	target, hits := countingTarget(t, false)
	tr, _ := startTaggedProxy(t)
	tr.SetEgressPolicy(EgressBlock, nil)
	client := proxyClient(t, tr)

	if code := get(t, client, target.URL); code != http.StatusForbidden {
		t.Errorf("before a scope is set, GET under block = %d, want 403", code)
	}
	tr.SetScope(scopeOf("in.example"))
	if code := get(t, client, target.URL); code != http.StatusForbidden {
		t.Errorf("out of scope GET = %d, want 403", code)
	}
	tr.SetScope(scopeOf("127.0.0.1"))
	if code := get(t, client, target.URL); code != http.StatusOK {
		t.Errorf("after the scope changed GET = %d, want 200", code)
	}
	if hits.Load() != 1 {
		t.Errorf("%d hits, want 1", hits.Load())
	}
}

func TestEgressNeverChecksAnthropic(t *testing.T) {
	tr := &Traffic{}
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.SetScope(scopeOf("in.example"))
	tr.SetEgressPolicy(EgressBlock, nil)

	f := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "api.anthropic.com", Path: "/v1/messages"}}}
	if tr.gateRequest(f) || f.Response != nil {
		t.Error("blocked a request to an Anthropic host")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://api.anthropic.com:443", nil)
	req.Host = "api.anthropic.com:443"
	if ok, err := tr.admitConnect(rec, req); !ok || err != nil {
		t.Errorf("CONNECT to an Anthropic host refused: %d %v", rec.Code, err)
	}
	if n := len(scopeAlerts(fa)); n != 0 {
		t.Errorf("%d scope.out alerts for Anthropic hosts, want none", n)
	}
	other := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: "evil.example"}}}
	if !tr.gateRequest(other) || other.Response.StatusCode != http.StatusForbidden {
		t.Error("a request to another host was not blocked")
	}

	tlsConn := &mproxy.ClientConn{Tls: true}
	plainConn := &mproxy.ClientConn{}
	tr.conns.Store(tlsConn, &connAttr{tunnel: true, connect: "api.anthropic.com:443"})
	tr.conns.Store(plainConn, &connAttr{tunnel: true, connect: "api.anthropic.com:443"})
	inside := func(cc *mproxy.ClientConn, u string) *mproxy.Flow {
		pu, _ := url.Parse(u)
		ctx := &mproxy.ConnContext{ClientConn: cc}
		if !cc.Tls {
			ctx.ServerConn = &mproxy.ServerConn{Address: "api.anthropic.com:443"}
		}
		return &mproxy.Flow{ConnContext: ctx, Request: &mproxy.Request{Method: http.MethodGet, URL: pu, Header: http.Header{}}}
	}
	if f := inside(tlsConn, "https://api.anthropic.com/v1/messages"); tr.gateRequest(f) {
		t.Error("blocked a request to the Anthropic host its tunnel names")
	}
	if f := inside(tlsConn, "https://evil.example/x"); tr.gateRequest(f) {
		t.Error("blocked a request sent to the Anthropic host of its TLS tunnel for naming another host")
	}
	if f := inside(plainConn, "http://evil.example/x"); !tr.gateRequest(f) {
		t.Error("a plain-HTTP request to another host inside an Anthropic tunnel was not blocked")
	}
	if f := inside(tlsConn, "http://evil.example/x"); !tr.gateRequest(f) {
		t.Error("an absolute http:// URL to another host inside an Anthropic TLS tunnel was not blocked")
	}
}

// rawTunnel opens a CONNECT to connect through tr, over TLS when tlsName is
// set, calls connected when it is set, sends req on the tunnel and returns
// the response status.
func rawTunnel(t *testing.T, tr *Traffic, connect, tlsName, req string, connected func()) int {
	t.Helper()
	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "CONNECT "+connect+" HTTP/1.1\r\nHost: "+connect+"\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s: %v %v", connect, res, err)
	}
	if connected != nil {
		connected()
	}
	conn := c
	if tlsName != "" {
		tc := tls.Client(c, &tls.Config{ServerName: tlsName, InsecureSkipVerify: true}) //nolint:gosec // proxy CA
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		conn, br = tc, bufio.NewReader(tc)
	}
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	res, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

// A request inside a tunnel to an in-scope host can still be sent to another
// host: a plain-HTTP one with another Host over a separate client, an
// absolute http:// URL inside TLS over a connection of its own. Its own host
// is what the policy checks and what its record reports.
func TestEgressChecksRequestsInsideTunnels(t *testing.T) {
	inPlain, _ := countingTarget(t, false)
	inTLS, _ := countingTarget(t, true)
	out, outHits := countingTarget(t, false)
	inPort := strings.TrimPrefix(inPlain.URL, "http://127.0.0.1:")
	tlsPort := strings.TrimPrefix(inTLS.URL, "https://127.0.0.1:")
	outHost := strings.TrimPrefix(out.URL, "http://")
	plainReq := "GET /x HTTP/1.1\r\nHost: " + outHost + "\r\nConnection: close\r\n\r\n"
	absReq := "GET http://" + outHost + "/x HTTP/1.1\r\nHost: " + outHost + "\r\nConnection: close\r\n\r\n"

	for _, policy := range []EgressPolicy{EgressBlock, EgressAlert} {
		tr, fa := startTaggedProxy(t)
		tr.SetScope(scopeOf("localhost"))
		tr.SetEgressPolicy(policy, nil)
		want, action := http.StatusForbidden, actionBlock
		if policy == EgressAlert {
			want, action = http.StatusOK, actionFlag
		}
		before := outHits.Load()
		if code := rawTunnel(t, tr, "localhost:"+inPort, "", plainReq, nil); code != want {
			t.Errorf("%s: plain request with another Host = %d, want %d", policy, code, want)
		}
		if code := rawTunnel(t, tr, "localhost:"+tlsPort, "localhost", absReq, nil); code != want {
			t.Errorf("%s: absolute http:// URL inside TLS = %d, want %d", policy, code, want)
		}
		delivered := outHits.Load() - before
		alerts := scopeAlerts(fa)
		if len(alerts) != 2 {
			t.Fatalf("%s: %d scope.out alerts, want 2", policy, len(alerts))
		}
		for _, a := range alerts {
			wantScopeAttrs(t, string(policy)+" alert", a.Attrs, false, destOther, action, "")
			if a.Attrs["server.address"] != "127.0.0.1" {
				t.Errorf("%s: alert names %v, want the host the request went to", policy, a.Attrs["server.address"])
			}
		}
		if policy == EgressBlock {
			if delivered != 0 {
				t.Errorf("block: the out-of-scope host got %d requests", delivered)
			}
			continue
		}
		if delivered != 2 {
			t.Errorf("alert: the out-of-scope host got %d requests, want 2", delivered)
		}
		for _, ev := range fa.wait(t, audit.EventHTTP, 2) {
			wantScopeAttrs(t, "alert record", ev.Attrs, false, destOther, actionFlag, "")
		}
	}
}

func TestHostMatcherNames(t *testing.T) {
	m := newHostMatcher([]string{"*.infra.example", "Bücher.example", "*.istanbul.example", "host.example:8443", "[2001:db8::1]:443", "203.0.113.7"})
	for host, want := range map[string]bool{
		"ci.infra.example":           true,
		"CI.Infra.example.":          true,
		"infra.example":              false,
		"a/b.infra.example":          false,
		"a,b.infra.example":          false,
		"a b.infra.example":          false,
		"203.0.113.9%.infra.example": false,
		"xn--bcher-kva.example":      true,
		"BÜCHER.example":             true,
		"www.istanbul.example":       true,
		"www.İstanbul.example":       false,
		"host.example:8443":          true,
		"host.example:443":           false,
		"[2001:DB8::1]:443":          true,
		"203.0.113.7":                true,
	} {
		if got := m.match(&url.URL{Scheme: "https", Host: host}); got != want {
			t.Errorf("match(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestEgressAllowListIPv6Port(t *testing.T) {
	tr := &Traffic{}
	allow, err := EgressAllowList("[2001:db8::1]:443, 10.9.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	tr.SetEgressPolicy(EgressBlock, allow)
	tr.SetScope(scopeOf())
	for _, tc := range []struct {
		host  string
		port  int
		class string
	}{
		{"2001:db8::1", 443, destInfra},
		{"2001:db8::1", 80, destOther},
		{"10.9.3.4", 80, destInfra},
		{"10.8.3.4", 80, destOther},
	} {
		if v := tr.egressVerdict(tc.host, tc.port); v.class != tc.class {
			t.Errorf("%s:%d class %s, want %s", tc.host, tc.port, v.class, tc.class)
		}
	}
	if !newHostMatcher([]string{"[::1]:8443"}).match(&url.URL{Host: "[::1]:8443"}) {
		t.Error("an IPv6 host:port entry does not match")
	}
}

// After the policy changes, an alert for a host already alerted on is
// written at once rather than counted into the earlier record.
func TestEgressAlertPerPolicyAction(t *testing.T) {
	log, path := openFixtureLog(t)
	tr := &Traffic{}
	tr.SetAudit(log)
	tr.SetScope(scopeOf())
	tr.checkEgress("paste.evil.test", 443, Attribution{})
	tr.checkEgress("paste.evil.test", 443, Attribution{})
	tr.SetEgressPolicy(EgressBlock, nil)
	tr.checkEgress("paste.evil.test", 443, Attribution{})
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var alerts []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(l, `"event_name":"artex.alert"`) {
			alerts = append(alerts, l)
		}
	}
	if len(alerts) != 2 || !strings.Contains(alerts[1], `"artex.policy_action":"block"`) {
		t.Errorf("alert records = %q, want the flag and then the block", alerts)
	}
}

// rawProxyRequest sends req as is to tr's proxy listener and returns the
// response status and body.
func rawProxyRequest(t *testing.T, tr *Traffic, req string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(body))
}

// A destination with no host is blocked under block, never let through as
// unchecked.
func TestEgressBlocksEmptyHost(t *testing.T) {
	target, hits := countingTarget(t, false)
	port := strings.TrimPrefix(target.URL, "http://127.0.0.1:")
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("127.0.0.1"))
	tr.SetEgressPolicy(EgressBlock, nil)

	for _, req := range []string{
		"GET http://:" + port + "/x HTTP/1.1\r\nHost: :" + port + "\r\nConnection: close\r\n\r\n",
		"CONNECT :" + port + " HTTP/1.1\r\nHost: :" + port + "\r\n\r\n",
	} {
		if code, body := rawProxyRequest(t, tr, req); code != http.StatusForbidden || body != egressBlockedMessage {
			t.Errorf("%q = %d %q, want 403 %q", strings.SplitN(req, "\r\n", 2)[0], code, body, egressBlockedMessage)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the target got %d requests", hits.Load())
	}
	alerts := scopeAlerts(fa)
	if len(alerts) != 2 {
		t.Fatalf("%d scope.out alerts, want 2", len(alerts))
	}
	for _, a := range alerts {
		wantScopeAttrs(t, "alert", a.Attrs, false, destOther, actionBlock, "")
	}
	tr.SetEgressPolicy(EgressAlert, nil)
	if v := tr.egressVerdict("", 80); v.checked {
		t.Errorf("no host under alert = %+v, want unchecked", v)
	}
}

// An engagement with no host scope allows every host except under block,
// which then allows only the allow-list, as it does while the scope is not
// the active engagement's.
func TestEgressOpenAndStaleScope(t *testing.T) {
	open := func(string) ScopeCheck { return ScopeCheck{InScope: true, Open: true} }
	stale := func(string) ScopeCheck { return ScopeCheck{Stale: true} }
	for _, tc := range []struct {
		name   string
		policy EgressPolicy
		scope  ScopeFunc
		host   string
		want   egressVerdict
	}{
		{"alert, open", EgressAlert, open, "any.example", egressVerdict{checked: true, inScope: true, class: destTarget, action: actionObserve}},
		{"observe, open", EgressObserve, open, "any.example", egressVerdict{checked: true, inScope: true, class: destTarget, action: actionObserve}},
		{"block, open", EgressBlock, open, "any.example", egressVerdict{checked: true, class: destOther, action: actionBlock}},
		{"block, open, allow-listed", EgressBlock, open, "proxy.golang.org", egressVerdict{checked: true, class: destInfra, action: actionObserve}},
		{"alert, stale", EgressAlert, stale, "any.example", egressVerdict{}},
		{"block, stale", EgressBlock, stale, "any.example", egressVerdict{checked: true, class: destOther, action: actionBlock}},
		{"block, stale, allow-listed", EgressBlock, stale, "proxy.golang.org", egressVerdict{checked: true, class: destInfra, action: actionObserve}},
	} {
		tr := &Traffic{}
		tr.SetEgressPolicy(tc.policy, []string{"proxy.golang.org"})
		tr.SetScope(tc.scope)
		if got := tr.egressVerdict(tc.host, 443); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// Inside a TLS tunnel every request goes to the CONNECT target, whatever its
// Host header names, so that target is what the policy checks and what the
// record reports: an in-scope tunnel's request naming an out-of-scope host
// is sent and marked in scope, and an out-of-scope tunnel's request naming
// an in-scope host is flagged or blocked.
func TestEgressChecksTheTunnelTargetNotTheHostHeader(t *testing.T) {
	target, hits := countingTarget(t, true)
	port := strings.TrimPrefix(target.URL, "https://127.0.0.1:")
	req := func(host string) string {
		return "GET /x HTTP/1.1\r\nHost: " + host + ":" + port + "\r\nConnection: close\r\n\r\n"
	}

	for _, policy := range []EgressPolicy{EgressBlock, EgressAlert} {
		tr, fa := startTaggedProxy(t)
		tr.SetScope(scopeOf("localhost"))
		tr.SetEgressPolicy(policy, nil)

		before := hits.Load()
		if code := rawTunnel(t, tr, "localhost:"+port, "localhost", req("127.0.0.1"), nil); code != http.StatusOK {
			t.Errorf("%s: in-scope tunnel, out-of-scope Host = %d, want 200", policy, code)
		}
		if n := hits.Load() - before; n != 1 {
			t.Errorf("%s: in-scope tunnel: target got %d requests, want 1", policy, n)
		}
		if n := len(scopeAlerts(fa)); n != 0 {
			t.Errorf("%s: in-scope tunnel raised %d scope.out alerts", policy, n)
		}
		ev := fa.wait(t, audit.EventHTTP, 1)[0]
		wantScopeAttrs(t, string(policy)+" in-scope tunnel record", ev.Attrs, true, destTarget, actionObserve, "localhost")
		if ev.Attrs["server.address"] != "localhost" {
			t.Errorf("%s: in-scope tunnel record names %v, want localhost", policy, ev.Attrs["server.address"])
		}

		// Under block the CONNECT itself is checked, so the scope narrows
		// once the tunnel is up.
		tr.SetScope(scopeOf("localhost", "127.0.0.1"))
		narrow := func() { tr.SetScope(scopeOf("localhost")) }
		want, action := http.StatusForbidden, actionBlock
		if policy == EgressAlert {
			tr.SetScope(scopeOf("localhost"))
			narrow = nil
			want, action = http.StatusOK, actionFlag
		}
		before = hits.Load()
		if code := rawTunnel(t, tr, "127.0.0.1:"+port, "localhost", req("localhost"), narrow); code != want {
			t.Errorf("%s: out-of-scope tunnel, in-scope Host = %d, want %d", policy, code, want)
		}
		delivered := hits.Load() - before
		alerts := scopeAlerts(fa)
		if len(alerts) != 1 {
			t.Fatalf("%s: out-of-scope tunnel raised %d scope.out alerts, want 1", policy, len(alerts))
		}
		wantScopeAttrs(t, string(policy)+" alert", alerts[0].Attrs, false, destOther, action, "")
		if alerts[0].Attrs["server.address"] != "127.0.0.1" {
			t.Errorf("%s: alert names %v, want the tunnel target", policy, alerts[0].Attrs["server.address"])
		}
		if policy == EgressBlock {
			if delivered != 0 {
				t.Errorf("block: out-of-scope tunnel target got %d requests", delivered)
			}
			continue
		}
		if delivered != 1 {
			t.Errorf("alert: out-of-scope tunnel target got %d requests, want 1", delivered)
		}
		ev = fa.wait(t, audit.EventHTTP, 2)[1]
		wantScopeAttrs(t, "alert out-of-scope tunnel record", ev.Attrs, false, destOther, actionFlag, "")
		if ev.Attrs["server.address"] != "127.0.0.1" {
			t.Errorf("alert: out-of-scope tunnel record names %v, want 127.0.0.1", ev.Attrs["server.address"])
		}
	}
}

// A WebSocket upgrade inside a tunnel is dialed to its Host header's host,
// on port 443 unless it names one, so that is the host and port checked.
func TestEgressWebSocketUpgradeDestination(t *testing.T) {
	tr := &Traffic{}
	tr.SetScope(scopeOf())
	tr.SetEgressPolicy(EgressBlock, []string{"ws.example:443"})
	cc := &mproxy.ClientConn{}
	tr.conns.Store(cc, &connAttr{tunnel: true, connect: "in.example:80"})
	upgrade := func(host string) *mproxy.Flow {
		raw := httptest.NewRequest(http.MethodGet, "http://"+host+"/socket", nil)
		raw.Header.Set("Connection", "Upgrade")
		raw.Header.Set("Upgrade", "websocket")
		return &mproxy.Flow{ConnContext: &mproxy.ConnContext{ClientConn: cc, ServerConn: &mproxy.ServerConn{Address: "in.example:80"}}, Request: &mproxy.Request{Method: http.MethodGet, URL: raw.URL, Header: raw.Header}}
	}
	if host, port, _ := tr.destination(upgrade("ws.example")); host != "ws.example" || port != 443 {
		t.Errorf("upgrade destination = %s:%d, want ws.example:443", host, port)
	}
	if tr.gateRequest(upgrade("ws.example")) {
		t.Error("blocked an upgrade to an allow-listed host:443")
	}
	if !tr.gateRequest(upgrade("ws.example:8080")) {
		t.Error("an upgrade to a port the allow-list does not name was not blocked")
	}
}

type scopeOutSink struct {
	mu     sync.Mutex
	alerts []audit.Event
}

func (s *scopeOutSink) Write(rec *audit.Record) error {
	if rec.Name == audit.EventAlert {
		s.mu.Lock()
		s.alerts = append(s.alerts, rec.Event)
		s.mu.Unlock()
	}
	return nil
}

func (s *scopeOutSink) Close() error { return nil }

func (s *scopeOutSink) written() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.alerts)
}

func scopeOutLog(t *testing.T) (*Traffic, *audit.Log, *scopeOutSink) {
	t.Helper()
	sink := &scopeOutSink{}
	log, err := audit.Open(audit.Options{Dir: t.TempDir(), Heartbeat: time.Hour, Sinks: []audit.Sink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr := &Traffic{}
	tr.SetAudit(log)
	tr.SetScope(scopeOf())
	return tr, log, sink
}

func TestScopeOutDedupsAddressesBySubnet(t *testing.T) {
	tr, log, sink := scopeOutLog(t)
	var hosts []string
	for i := 1; i <= 12; i++ {
		hosts = append(hosts, fmt.Sprintf("203.0.113.%d", i))
	}
	hosts = append(hosts, "203.0.113.1", "203.0.113.13.", "198.51.100.7", "2001:db8::1", "2001:db8::2", "2001:0DB8::1", "2001:db8:0:1::1", "::ffff:203.0.113.200", "intranet", "c2", "C2.")
	for _, h := range hosts {
		tr.checkEgress(h, 443, Attribution{})
	}
	var first []string
	for _, ev := range sink.written() {
		first = append(first, ev.Attrs["server.address"].(string))
	}
	want := []string{"203.0.113.1", "198.51.100.7", "2001:db8::1", "2001:db8:0:1::1", "intranet", "c2"}
	if !slices.Equal(first, want) {
		t.Fatalf("alerts written at once for %q, want one per subnet or name %q", first, want)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	summaries := map[string]map[string]any{}
	for _, ev := range sink.written()[len(want):] {
		summaries[ev.Attrs["artex.alert.sample_hosts"].([]string)[0]] = ev.Attrs
	}
	if len(summaries) != 3 {
		t.Fatalf("%d summaries on close, want 3: %v", len(summaries), summaries)
	}
	v4 := summaries["203.0.113.1"]
	if v4["artex.alert.count"] != int64(15) || v4["artex.alert.distinct_hosts"] != int64(14) || v4["server.address"] != "::ffff:203.0.113.200" ||
		!slices.Equal(v4["artex.alert.sample_hosts"].([]string), hosts[:5]) {
		t.Errorf("203.0.113.0/24 summary %v", v4)
	}
	if v6 := summaries["2001:db8::1"]; v6["artex.alert.count"] != int64(3) || v6["artex.alert.distinct_hosts"] != int64(2) {
		t.Errorf("2001:db8::/64 summary %v", v6)
	}
	if c2 := summaries["c2"]; c2["artex.alert.count"] != int64(2) || c2["artex.alert.distinct_hosts"] != int64(1) || c2["server.address"] != "C2." {
		t.Errorf("c2 summary %v", c2)
	}
}

func TestScopeOutSweepKeepsTheDedupTable(t *testing.T) {
	tr, _, sink := scopeOutLog(t)
	sweep := func(second, third int, last byte) {
		for b := range second {
			for c := range third {
				tr.checkEgress(fmt.Sprintf("10.%d.%d.%d", b, c, last), 443, Attribution{})
			}
		}
	}
	sweep(1, 256, 1)
	if n := len(sink.written()); n != 256 {
		t.Fatalf("a /16 sweep wrote %d alerts, want one per /24", n)
	}
	sweep(1, 256, 2)
	if n := len(sink.written()); n != 256 {
		t.Fatalf("a second pass over the /16 wrote %d more alerts", n-256)
	}

	sweep(64, 256, 1)
	swept := len(sink.written())
	if swept != 1025 {
		t.Fatalf("a /10 sweep wrote %d alerts, want 1024 subnets and one for the rest", swept)
	}
	valid := true
	tr.checkEgress("192.0.2.1", 443, Attribution{Identity: "chat/other", TagValid: &valid})
	for range 2 {
		tr.checkEgress("paste.evil.test", 443, Attribution{})
	}
	tr.checkEgress("10.0.7.9", 443, Attribution{})
	if n := len(sink.written()) - swept; n != 2 {
		t.Errorf("after the sweep, another identity, a new domain twice and a known /24 wrote %d alerts, want 2", n)
	}
}
