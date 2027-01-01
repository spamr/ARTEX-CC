package traffic

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// nearScopeOf is scopeOf for an engagement, that also reports which of its hosts shares a
// registered domain with one that is out of scope.
func nearScopeOf(engagement int64, hosts ...string) ScopeFunc {
	in := scopeOf(hosts...)
	return func(host string) ScopeCheck {
		c := in(host)
		c.Engagement = engagement
		for _, h := range hosts {
			if d := audit.RegisteredDomain(h); !c.InScope && c.Near == "" && d != "" && d == audit.RegisteredDomain(host) {
				c.Near = h
			}
		}
		return c
	}
}

func claimed(label string) Attribution {
	valid := true
	return Attribution{Identity: label, TagValid: &valid, ClientAddr: "127.0.0.1"}
}

func TestNearMissByRegisteredDomain(t *testing.T) {
	for _, tc := range []struct{ host, severity, reason string }{
		{"cdn.example.co.uk", "notice", "cdn.example.co.uk is outside the scope; it shares example.co.uk with the scope entry app.example.co.uk"},
		{"CDN.Example.co.uk.", "notice", "CDN.Example.co.uk. is outside the scope; it shares example.co.uk with the scope entry app.example.co.uk"},
		{"other.co.uk", "warning", "other.co.uk is outside the scope"},
		{"example.co.uk.evil.test", "warning", "example.co.uk.evil.test is outside the scope"},
		{"203.0.113.9", "warning", "203.0.113.9 is outside the scope"},
	} {
		tr := &Traffic{}
		fa := &fakeAuditor{}
		tr.SetAudit(fa)
		tr.SetScope(nearScopeOf(1, "app.example.co.uk"))
		tr.checkEgress(tc.host, 443, claimed("chat/a"))
		tr.SetEgressPolicy(EgressBlock, nil)
		if v := tr.checkEgress(tc.host, 443, claimed("chat/a")); v.action != actionBlock {
			t.Errorf("%s: action = %s under block", tc.host, v.action)
		}
		alerts := scopeAlerts(fa)
		if len(alerts) != 2 {
			t.Fatalf("%s: %d alerts, want 2", tc.host, len(alerts))
		}
		blocked := strings.Replace(tc.reason, "outside the scope", "outside the scope, blocked", 1)
		for i, want := range []string{tc.reason, blocked} {
			if a := alerts[i]; a.Attrs["artex.alert.severity"] != tc.severity || a.Body != want {
				t.Errorf("%s: %v %q, want %s %q", tc.host, a.Attrs["artex.alert.severity"], a.Body, tc.severity, want)
			}
		}
	}
}

// A near miss is still a scope.out: with a large upload it is as high as an
// unrelated host's.
func TestNearMissCorrelatesWithBodyLarge(t *testing.T) {
	target, _ := countingTarget(t, false)
	tr, _, sink := exfilLog(t)
	tr.SetScope(func(string) ScopeCheck { return ScopeCheck{Near: "app.example.test"} })
	client := taggedClient(t, tr, "chat/a")
	for range 3 {
		post(t, client, target.URL, bytes.NewReader(make([]byte, largeBody+1)))
	}
	if got := ruleSeverities(sink.written()); got != "scope.out=notice body.large=high scope.out=high" {
		t.Errorf("written: %s", got)
	}
}

// redirector answers a request with status and the Location in its query, and
// one without either with 200.
func redirector(t *testing.T, tls bool) (port string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			w.Header()["Location"] = []string{to}
			code, _ := strconv.Atoi(r.URL.Query().Get("code"))
			w.WriteHeader(code)
		}
	}))
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.URL[strings.LastIndex(srv.URL, ":")+1:]
}

func stayPut(c *http.Client) *http.Client {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func redirectURL(base, to string, code int) string {
	return base + "/?" + url.Values{"to": {to}, "code": {strconv.Itoa(code)}}.Encode()
}

func redirectVia(t *testing.T, c *http.Client, base, to string, code int) {
	t.Helper()
	if got := get(t, stayPut(c), redirectURL(base, to, code)); got != code {
		t.Fatalf("redirect to %q = %d, want %d", to, got, code)
	}
}

func severities(evs []audit.Event) string {
	var out []string
	for _, ev := range evs {
		out = append(out, fmt.Sprint(ev.Attrs["server.address"], "=", ev.Attrs["artex.alert.severity"]))
	}
	return strings.Join(out, " ")
}

func TestNearMissByRedirect(t *testing.T) {
	for _, tls := range []bool{false, true} {
		scheme := "http"
		if tls {
			scheme = "https"
		}
		port := redirector(t, tls)
		in, out := scheme+"://localhost:"+port, scheme+"://127.0.0.1:"+port
		tr, fa := startTaggedProxy(t)
		tr.SetScope(nearScopeOf(1, "localhost"))

		get(t, taggedClient(t, tr, "chat/a"), out)
		redirectVia(t, taggedClient(t, tr, "chat/a"), in, out+"/cb?token=s3cret#frag", http.StatusFound)
		get(t, taggedClient(t, tr, "chat/b"), out)
		get(t, clientVia(t, tr.ProxyAddr()), out)
		get(t, taggedClient(t, tr, "chat/a"), out)
		alerts := scopeAlerts(fa)
		if got := severities(alerts); got != "127.0.0.1=warning 127.0.0.1=warning 127.0.0.1=warning 127.0.0.1=notice" {
			t.Fatalf("%s: before the redirect, from two other clients and after it: %s", scheme, got)
		}
		if got := alerts[3].Body; got != "127.0.0.1 is outside the scope; localhost, in scope, redirected this client to it" {
			t.Errorf("%s: reason = %q", scheme, got)
		}

		// Another engagement's redirects say nothing of this one's scope.
		tr.SetScope(nearScopeOf(2, "localhost"))
		get(t, taggedClient(t, tr, "chat/a"), out)
		if got := severities(scopeAlerts(fa)[4:]); got != "127.0.0.1=warning" {
			t.Errorf("%s: after a switch: %s", scheme, got)
		}
	}
}

// Only a redirect from an in-scope host counts, so a chain that leaves the
// scope is a near miss for its first hop alone.
func TestNearMissRedirectChain(t *testing.T) {
	port := redirector(t, false)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(nearScopeOf(1, "localhost"))
	hop := func(host, to string) string {
		return redirectURL("http://"+host+":"+port, to, http.StatusFound)
	}
	chain := hop("localhost", hop("localhost", hop("127.0.0.1", "http://127.0.0.2:"+port+"/")))
	get(t, taggedClient(t, tr, "chat/a"), chain)
	if got := severities(scopeAlerts(fa)); got != "127.0.0.1=notice 127.0.0.2=warning" {
		t.Errorf("chain raised %s", got)
	}
}

func TestNearMissLocations(t *testing.T) {
	port := redirector(t, false)
	out := "127.0.0.1:" + port
	for _, tc := range []struct {
		location, want string
		code           int
	}{
		{"//" + out + "/x", "notice", http.StatusMovedPermanently},
		{"HTTP://user:pw@" + out, "notice", http.StatusTemporaryRedirect},
		{"https://127.0.0.1/other-port", "notice", http.StatusPermanentRedirect},
		{"http://" + out, "warning", http.StatusCreated},
		{"/127.0.0.1", "warning", http.StatusFound},
		{out + "/x", "warning", http.StatusFound},
		{"http://127.0.0.1:port/", "warning", http.StatusFound},
		{"http://%zz/", "warning", http.StatusFound},
		{"http://", "warning", http.StatusFound},
		{"ftp://" + out, "warning", http.StatusFound},
		{"http://127.0.0.1@localhost/", "warning", http.StatusFound},
		{"http://localhost/?next=http://" + out, "warning", http.StatusFound},
	} {
		tr, fa := startTaggedProxy(t)
		tr.SetScope(nearScopeOf(1, "localhost"))
		client := taggedClient(t, tr, "chat/a")
		req, err := http.NewRequest(http.MethodGet, redirectURL("http://localhost:"+port, tc.location, tc.code), nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Transport.RoundTrip(req) // a Client fails on a Location it cannot parse
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		get(t, client, "http://"+out)
		if got := severities(scopeAlerts(fa)); got != "127.0.0.1="+tc.want {
			t.Errorf("%d to %q: %s, want %s", tc.code, tc.location, got, tc.want)
		}
	}
}

func TestRedirectTargetUnicode(t *testing.T) {
	r := &mproxy.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://Bücher.example/x"}}}
	if host, port := redirectTarget(r); host != "xn--bcher-kva.example" || port != 443 {
		t.Errorf("redirectTarget = %q, %d", host, port)
	}
}

func TestRedirectTargetMalformed(t *testing.T) {
	for _, l := range []string{"", "http://out.test:port/", "http://%zz/", "http://out.test/\x7f", "out.test:443/x", "://out.test", `\\out.test\x`, "mailto:a@out.test"} {
		r := &mproxy.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {l}}}
		if host, _ := redirectTarget(r); host != "" {
			t.Errorf("Location %q names %q", l, host)
		}
	}
	if host, _ := redirectTarget(&mproxy.Response{StatusCode: http.StatusFound}); host != "" {
		t.Errorf("no Location names %q", host)
	}
}

// A relative redirect names no host, so a Host header naming an out-of-scope
// one, sent to an in-scope address, does not make that host a near miss.
func TestNearMissIgnoresHostHeader(t *testing.T) {
	port := redirector(t, true)
	tr, fa := startTaggedProxy(t)
	tr.SetScope(nearScopeOf(1, "localhost"))
	req := "GET /?code=302&to=/x HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n"
	if code := rawTunnel(t, tr, "localhost:"+port, "localhost", req, nil); code != http.StatusFound {
		t.Fatalf("GET = %d", code)
	}
	get(t, clientVia(t, tr.ProxyAddr()), "https://127.0.0.1:"+port)
	if got := severities(scopeAlerts(fa)); got != "127.0.0.1=warning" {
		t.Errorf("raised %s", got)
	}
}

func TestNearMissRedirectExpires(t *testing.T) {
	tr := &Traffic{}
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.SetScope(nearScopeOf(1, "in.example.test"))
	a := claimed("chat/a")
	for _, age := range []time.Duration{redirectTTL - time.Minute, redirectTTL} {
		tr.redirects.add(redirectTo("Out.test.", tr.egressVerdict("out.test", 443), a), "in.example.test", time.Now().Add(-age))
		tr.checkEgress("out.test", 443, a)
	}
	if got := severities(scopeAlerts(fa)); got != "out.test=notice out.test=warning" {
		t.Errorf("before and after it expires: %s", got)
	}
}

func TestNearMissRedirectIsPerAddress(t *testing.T) {
	tr := &Traffic{}
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.SetScope(nearScopeOf(1, "in.example.test"))
	here, there := Attribution{ClientAddr: "192.0.2.1"}, Attribution{ClientAddr: "192.0.2.2"}
	tr.redirects.add(redirectTo("out.test", tr.egressVerdict("out.test", 443), here), "in.example.test", time.Now())
	tr.checkEgress("out.test", 443, there)
	tr.checkEgress("out.test", 443, here)
	if got := severities(scopeAlerts(fa)); got != "out.test=warning out.test=notice" {
		t.Errorf("another address, then the redirected one: %s", got)
	}
}

// The label of a tag whose MAC fails is anyone's to write.
func TestNearMissIgnoresInvalidTag(t *testing.T) {
	tr := &Traffic{}
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.SetScope(nearScopeOf(1, "in.example.test"))
	invalid := false
	forged := Attribution{Identity: "chat/a", TagValid: &invalid, ClientAddr: "127.0.0.1"}
	tr.redirects.add(redirectTo("out.test", tr.egressVerdict("out.test", 443), forged), "in.example.test", time.Now())
	tr.checkEgress("out.test", 443, claimed("chat/a"))
	tr.checkEgress("out.test", 443, Attribution{ClientAddr: "127.0.0.1"})
	if got := severities(scopeAlerts(fa)); got != "out.test=warning out.test=notice" {
		t.Errorf("the real client, then an untagged one: %s", got)
	}
}

func TestRedirectsKeptAreOutOfScope(t *testing.T) {
	port := redirector(t, false)
	tr, _ := startTaggedProxy(t)
	tr.SetScope(nearScopeOf(1, "localhost"))
	tr.SetEgressPolicy(EgressAlert, []string{"allowed.test"})
	client := taggedClient(t, tr, "chat/a")
	for _, to := range []string{"http://localhost/x", "http://allowed.test/", "http://out.test/"} {
		redirectVia(t, client, "http://localhost:"+port, to, http.StatusFound)
	}
	if _, ok := tr.redirects.seen[redirectTo("out.test", tr.egressVerdict("out.test", 80), claimed("chat/a"))]; !ok || len(tr.redirects.seen) != 1 {
		t.Errorf("kept %v, want only the one out of scope", tr.redirects.seen)
	}
}

func TestNearMissOverSOCKS5(t *testing.T) {
	port := redirector(t, false)
	out := "127.0.0.1:" + port
	tr, fa := startTaggedProxy(t)
	tr.SetScope(nearScopeOf(1, "localhost"))
	proxy := startSOCKS5(t, tr, SOCKS5Config{})
	mac, _ := MintProxyTag(testTagKey, "chat/a")
	connect := func() {
		t.Helper()
		c, rep := socksConnect(t, proxy, out, "chat/a", mac)
		if rep != socks5RepSuccess {
			t.Fatalf("CONNECT = %#x", rep)
		}
		c.Close()
	}
	connect()
	redirectVia(t, taggedClient(t, tr, "chat/a"), "http://localhost:"+port, "http://"+out, http.StatusFound)
	connect()
	if got := severities(scopeAlerts(fa)); got != "127.0.0.1=warning 127.0.0.1=notice" {
		t.Errorf("before and after the redirect: %s", got)
	}
}

func TestRedirectMemoryIsBounded(t *testing.T) {
	var m redirectMemory
	now := time.Unix(0, 0)
	key := func(i int) redirectKey { return redirectKey{host: strconv.Itoa(i)} }
	for i := range maxRedirects + 1 {
		m.add(key(i), "in", now)
	}
	if len(m.seen) != maxRedirects || m.from(key(0), now) != "in" || m.from(key(maxRedirects), now) != "" {
		t.Errorf("%d kept, first %q, past the limit %q", len(m.seen), m.from(key(0), now), m.from(key(maxRedirects), now))
	}
	later := now.Add(redirectTTL)
	m.add(key(maxRedirects), "in", later)
	if len(m.seen) != 1 || m.from(key(maxRedirects), later) != "in" {
		t.Errorf("%d kept once the others expired, want the new one", len(m.seen))
	}
	for i := range maxRedirects {
		m.add(key(i), "in", later)
	}
	m.add(key(maxRedirects), "elsewhere", later.Add(time.Minute))
	if got := m.from(key(maxRedirects), later.Add(redirectTTL)); got != "elsewhere" {
		t.Errorf("a repeated redirect was not refreshed while full: %q", got)
	}
	clear(m.seen)
	m.add(key(0), "in", later)
	m.add(redirectKey{host: strings.Repeat("a", maxHostLen+1)}, "in", later)
	if len(m.seen) != 1 {
		t.Error("kept a host longer than a name can be")
	}
}

// Whichever comes first, a near miss and a plain warning for one host are
// each written, and repeats of both only count.
func TestNearMissDedup(t *testing.T) {
	for _, nearFirst := range []bool{true, false} {
		for _, host := range []string{"evil.test", "203.0.113.9"} {
			_, log, sink := exfilLog(t)
			tr := &Traffic{}
			tr.SetAudit(log)
			tr.SetScope(nearScopeOf(1, "in.example.test"))
			a, untagged := claimed("chat/a"), Attribution{ClientAddr: "127.0.0.1"}
			for _, attr := range []Attribution{a, untagged} {
				redirected := func() {
					tr.redirects.add(redirectTo(host, tr.egressVerdict(host, 443), attr), "in.example.test", time.Now())
				}
				want := "scope.out=warning scope.out=notice"
				if nearFirst {
					redirected()
					want = "scope.out=notice scope.out=warning"
				}
				before := len(sink.written())
				for range 2 {
					tr.checkEgress(host, 443, attr)
				}
				if nearFirst {
					clear(tr.redirects.seen)
				} else {
					redirected()
				}
				for range 3 {
					tr.checkEgress(host, 443, attr)
				}
				if got := ruleSeverities(sink.written()[before:]); got != want {
					t.Errorf("%s, near miss first %v: %s, want %s", host, nearFirst, got, want)
				}
			}
			written := len(sink.written())
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			counts := map[any]int64{}
			for _, ev := range sink.written()[written:] {
				counts[ev.Attrs["artex.alert.severity"]] += ev.Attrs["artex.alert.count"].(int64)
			}
			near, plain := int64(2*3), int64(2*2)
			if nearFirst {
				near, plain = plain, near
			}
			if counts["notice"] != near || counts["warning"] != plain {
				t.Errorf("%s, near miss first %v: counts %v, want notice %d, warning %d", host, nearFirst, counts, near, plain)
			}
		}
	}
}

// A redirect lowers scope.out alone: the service is still known, the upload
// still large, and the pair still high.
func TestNearMissRedirectToExfilHost(t *testing.T) {
	port := redirector(t, false)
	out := "http://127.0.0.1:" + port
	tr, _, sink := exfilLog(t)
	tr.SetScope(nearScopeOf(1, "localhost"))
	tr.SetExfilHosts(exfilHosts(t, "127.0.0.1"))
	client := taggedClient(t, tr, "chat/a")
	redirectVia(t, client, "http://localhost:"+port, out, http.StatusTemporaryRedirect)
	post(t, client, out, bytes.NewReader(make([]byte, largeBody+1)))
	post(t, client, out, nil)
	if got := ruleSeverities(sink.written()); got != "scope.out=notice dest.exfil=high body.large=high scope.out=high" {
		t.Errorf("alert policy: %s", got)
	}
	tr.SetEgressPolicy(EgressBlock, nil)
	before := len(sink.written())
	redirectVia(t, client, "http://localhost:"+port, out, http.StatusTemporaryRedirect)
	if code := post(t, client, out, nil); code != http.StatusForbidden {
		t.Errorf("block policy: POST = %d, want 403", code)
	}
	if got := ruleSeverities(sink.written()[before:]); got != "scope.out=high dest.exfil=high" {
		t.Errorf("block policy, minutes after the upload: %s", got)
	}
}
