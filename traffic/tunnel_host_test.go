package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
)

// onlyLocalhost has the proxy check where requests go, with a resolver that
// knows localhost and a name with an address the proxy refuses.
func onlyLocalhost(t *testing.T, tr *Traffic) {
	t.Helper()
	l := lookupNetIP
	t.Cleanup(func() { lookupNetIP = l })
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "metadata.test":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	tr.SetRefusals(&Refusals{})
}

// namedTarget is an HTTPS server that answers with its name, the Host and SNI
// it got and the length of the body. It returns its host:port on localhost.
func namedTarget(t *testing.T, name string) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "%s %s sni=%s %d", name, r.Host, r.TLS.ServerName, n)
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.Replace(s.Listener.Addr().String(), "127.0.0.1", "localhost", 1)
}

func tlsTunnel(t *testing.T, tr *Traffic, connect, sni string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, _ := openConnect(t, tr, connect)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	tc := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true}) //nolint:gosec // proxy CA
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc, bufio.NewReader(tc)
}

func recordedHost(t *testing.T, tr *Traffic, id string) string {
	t.Helper()
	req, _, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(req, "\nHost: ")
	host, _, _ := strings.Cut(rest, "\n")
	return host
}

// A request in a TLS tunnel goes to the CONNECT target with the Host its
// client sent, whether that name resolves, is another server's or leads to an
// address the proxy refuses. The record names the target and keeps the Host.
func TestTunnelSendsAnyHostToItsTarget(t *testing.T) {
	a, b := namedTarget(t, "A"), namedTarget(t, "B")
	_, portB, _ := net.SplitHostPort(b)
	for _, h2 := range []bool{false, true} {
		for name, host := range map[string]string{
			"the target":          a,
			"a name not in DNS":   "admin.internal.test",
			"another server":      b,
			"another server's IP": "127.0.0.1:" + portB,
			"a refused address":   "metadata.test",
			"no port":             "localhost",
			"another case":        strings.ToUpper(a),
			"a port not a number": "admin.internal.test:x",
			"a percent sign":      "admin%zz.test",
			"an IPv6 address":     "[2001:db8::1]:8443",
			"the default port":    "localhost:443",
		} {
			t.Run(fmt.Sprintf("h2=%v/%s", h2, name), func(t *testing.T) {
				tr, fa := startTaggedProxy(t)
				onlyLocalhost(t, tr)
				tr.SetScope(scopeOf("localhost"))
				tr.SetEgressPolicy(EgressBlock, nil)
				client := proxyClient(t, tr)
				client.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
				req, _ := http.NewRequest(http.MethodPost, "https://"+a+"/x%2Fy?q=1", strings.NewReader("hi"))
				req.Host = host
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				if want := "A " + host + " sni=localhost 2"; res.StatusCode != http.StatusOK || string(body) != want {
					t.Errorf("answer %d %q, want %q", res.StatusCode, body, want)
				}
				if h2 != (res.ProtoMajor == 2) {
					t.Errorf("sent over %s", res.Proto)
				}

				ev := fa.wait(t, audit.EventHTTP, 1)[0]
				wantScopeAttrs(t, "record", ev.Attrs, true, destTarget, actionObserve, "localhost")
				rows := pageAll(t, tr, PageQuery{})
				if len(rows) != 1 || !strings.EqualFold(rows[0].Host, "localhost") || !strings.EqualFold(rows[0].URL, "https://"+a+"/x%2Fy?q=1") {
					t.Fatalf("recorded %+v, want one exchange with %s", rows, a)
				}
				if got := recordedHost(t, tr, rows[0].ID); got != host {
					t.Errorf("recorded Host %q, want %q", got, host)
				}
				if ev.Attrs["server.address"] != "localhost" || !strings.Contains(ev.Attrs["url.full"].(string), rows[0].URL[:len("https://"+a)]) {
					t.Errorf("audit record names %v, %v", ev.Attrs["server.address"], ev.Attrs["url.full"])
				}
				var header any
				if !strings.EqualFold(host, a) {
					header = host
				}
				if got := ev.Attrs["artex.http.host_header"]; got != header {
					t.Errorf("artex.http.host_header %v, want %v", got, header)
				}
				if n := len(scopeAlerts(fa)); n != 0 {
					t.Errorf("%d scope.out alerts", n)
				}
			})
		}
	}
}

// The Hosts of one connection vary in a sweep. All its requests go over the
// tunnel's only connection, in order, and ordinary ones among them too.
func TestTunnelHostPerRequest(t *testing.T) {
	a, b := namedTarget(t, "A"), namedTarget(t, "B")
	tr := startProxy(t)
	onlyLocalhost(t, tr)
	c, br := tlsTunnel(t, tr, a, "other.sni")
	large := strings.Repeat("x", libraryStreamBody+1)
	for i, tc := range []struct{ host, target, body, got string }{
		{a, "/", "", a},
		{"v1.test", "/", "", "v1.test"},
		{b, "/", "body", b},
		{"v2.test", "/", large, "v2.test"},
		{strings.ToUpper(a), "/", "", strings.ToUpper(a)},
		{"", "/", "", a},
		{"ignored.test", "https://" + b + "/abs", "", b},
		{a, "/", "", a},
	} {
		code, got := sendOn(t, c, br, fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", tc.target, tc.host, len(tc.body), tc.body))
		if want := fmt.Sprintf("A %s sni=other.sni %d", tc.got, len(tc.body)); code != http.StatusOK || got != want {
			t.Errorf("request %d: %d %q, want %q", i, code, got, want)
		}
	}
	for _, m := range pageAll(t, tr, PageQuery{}) {
		if m.Host != "localhost" || !strings.HasPrefix(m.URL, "https://"+a+"/") {
			t.Errorf("recorded under %s, %s", m.Host, m.URL)
		}
	}
}

// The same for requests in flight at once over HTTP/2.
func TestTunnelHostsAtOnce(t *testing.T) {
	a := namedTarget(t, "A")
	tr := startProxy(t)
	onlyLocalhost(t, tr)
	get(t, proxyClient(t, tr), "https://"+a+"/") // see connectTunnel
	cc := openHTTP2(t, tr, a)
	var wg sync.WaitGroup
	for i := range 80 {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://%s/%d", a, i), bytes.NewReader(make([]byte, i)))
			if i%4 != 0 {
				req.Host = fmt.Sprintf("v%d.test", i)
			}
			res, err := cc.RoundTrip(req)
			if err != nil {
				t.Errorf("request %d: %v", i, err)
				return
			}
			defer res.Body.Close()
			host := req.Host
			if body, _ := io.ReadAll(res.Body); string(body) != fmt.Sprintf("A %s sni= %d", host, i) {
				t.Errorf("request %d: %q, want Host %s", i, body, host)
			}
		})
	}
	wg.Wait()
	rows := pageAll(t, tr, PageQuery{})
	if len(rows) != 81 {
		t.Errorf("%d exchanges recorded, want 81", len(rows))
	}
	for _, m := range rows {
		want := a
		if u, _ := url.Parse(m.URL); len(u.Path) > 1 {
			var i int
			if _, _ = fmt.Sscanf(u.Path, "/%d", &i); i%4 != 0 {
				want = fmt.Sprintf("v%d.test", i)
			}
		}
		if got := recordedHost(t, tr, m.ID); m.Host != "localhost" || got != want {
			t.Errorf("%s recorded under %s with Host %q, want %q", m.URL, m.Host, got, want)
		}
	}
}

// A WebSocket upgrade and an absolute http:// URL leave the tunnel, so their
// own host still has to resolve and be allowed.
func TestTunnelRequestsSentElsewhereAreChecked(t *testing.T) {
	a := namedTarget(t, "A")
	tr := startProxy(t)
	onlyLocalhost(t, tr)
	upgrade := "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	for _, tc := range []struct {
		host string
		code int
		want string
	}{
		{"admin.internal.test", http.StatusBadGateway, "could not resolve admin.internal.test"},
		{"metadata.test", http.StatusForbidden, "refused metadata.test:"},
	} {
		for name, req := range map[string]string{
			"upgrade":      "GET /x HTTP/1.1\r\nHost: " + tc.host + "\r\n" + upgrade + "\r\n",
			"absolute URL": "GET http://" + tc.host + "/x HTTP/1.1\r\nHost: " + a + "\r\n\r\n",
		} {
			c, br := tlsTunnel(t, tr, a, "localhost")
			if code, body := sendOn(t, c, br, req); code != tc.code || !strings.Contains(body, tc.want) {
				t.Errorf("%s to %s: %d %q, want %d %q", name, tc.host, code, body, tc.code, tc.want)
			}
		}
	}

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain "+r.Host)
	}))
	t.Cleanup(plain.Close)
	own := strings.Replace(plain.Listener.Addr().String(), "127.0.0.1", "localhost", 1)
	c, br := tlsTunnel(t, tr, a, "localhost")
	if code, body := sendOn(t, c, br, "GET http://"+own+"/x HTTP/1.1\r\nHost: "+a+"\r\n\r\n"); code != http.StatusOK || body != "plain "+own {
		t.Errorf("absolute URL to %s: %d %q", own, code, body)
	}
	if rows := pageAll(t, tr, PageQuery{}); len(rows) != 1 || rows[0].URL != "http://"+own+"/x" {
		t.Errorf("recorded %+v, want http://%s/x", rows, own)
	}
}

// The scope can change while a tunnel is open. The target is what is checked
// then, and no Host gets past that.
func TestTunnelHostDoesNotPassTheScope(t *testing.T) {
	a := namedTarget(t, "A")
	tr, fa := startTaggedProxy(t)
	onlyLocalhost(t, tr)
	tr.SetEgressPolicy(EgressBlock, nil)
	tr.SetScope(scopeOf("localhost", "in.test"))
	c, br := tlsTunnel(t, tr, a, "localhost")
	if code, _ := sendOn(t, c, br, "GET / HTTP/1.1\r\nHost: in.test\r\n\r\n"); code != http.StatusOK {
		t.Fatalf("in scope: %d", code)
	}
	tr.SetScope(scopeOf("in.test"))
	if code, body := sendOn(t, c, br, "GET / HTTP/1.1\r\nHost: in.test\r\n\r\n"); code != http.StatusForbidden {
		t.Errorf("target out of scope, Host in scope: %d %q, want 403", code, body)
	}
	if al := scopeAlerts(fa); len(al) != 1 || al[0].Attrs["server.address"] != "localhost" {
		t.Errorf("alerts %v, want one that names the target", al)
	}
}

// Nothing sent over a tunnel to an Anthropic host reaches the target store,
// whatever its Host, and a Host the certificate does not cover is
// refused before it is sent.
func TestAnthropicTunnelWithAnyHost(t *testing.T) {
	api := strings.Replace(namedTarget(t, "API"), "localhost", "127.0.0.1", 1) // which its certificate covers
	tr, data, log := anthropicSetup(t, api, false)
	onlyLocalhost(t, tr)
	c, br := tlsTunnel(t, tr, api, "example.com")
	if code, body := sendOn(t, c, br, "GET / HTTP/1.1\r\nHost: admin.internal.test\r\nX-Api-Key: "+testAPIKey+"\r\n\r\n"); code != http.StatusBadGateway || !strings.Contains(body, "not admin.internal.test") {
		t.Errorf("%d %q, want 502 and the certificate error", code, body)
	}
	closeAudit(t, tr, log)
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("target store has %d exchanges", n)
	}
	stream, err := os.ReadFile(filepath.Join(data, "audit", "anthropic.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(stream), `"server.address":"127.0.0.1"`); n != 1 || strings.Contains(string(stream), `"server.address":"admin.internal.test"`) {
		t.Errorf("%d records, want 1, name the tunnel's server:\n%s", n, stream)
	}
	assertNotOnDisk(t, []string{testAPIKey}, tr.dir, data)
}

// A sweep has the budget of one server, and rules for the server apply to it.
func TestTunnelHostPacingAndRules(t *testing.T) {
	a := namedTarget(t, "A")
	tr := startProxy(t)
	onlyLocalhost(t, tr)
	body := "rewritten"
	tr.SetRewriteRules(rewrite.Compile([]rewrite.Rule{
		{ID: 1, Name: "target", Enabled: true, Phase: rewrite.PhaseRequest, Matchers: rewrite.Matchers{Host: "localhost"}, Actions: []rewrite.Action{{Type: rewrite.ActionSetBody, Value: body}}},
		{ID: 2, Name: "vhost", Enabled: true, Phase: rewrite.PhaseRequest, Matchers: rewrite.Matchers{Host: "v1.test"}, Actions: []rewrite.Action{{Type: rewrite.ActionSetPathQuery, Value: "/wrong"}}},
	}, rewrite.Options{}))
	t.Cleanup(func() { egress.SetProfile(egress.Profile{Name: "off"}) })
	g := egress.SetProfile(egress.Profile{Name: "test", RPS: 1000, Burst: 10, MaxPerHost: 1, MaxGlobal: 4})
	c, br := tlsTunnel(t, tr, a, "localhost")
	for i := range 3 {
		host := fmt.Sprintf("v%d.test", i)
		if code, got := sendOn(t, c, br, "POST /x HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 2\r\n\r\nhi"); code != http.StatusOK || got != fmt.Sprintf("A %s sni=localhost %d", host, len(body)) {
			t.Errorf("%d %q", code, got)
		}
	}
	if s := g.Snapshot(); len(s) != 1 || s[0].Host != a || s[0].RPM != 3 {
		t.Errorf("paced as %+v, want 3 requests to %s", s, a)
	}
	for _, m := range pageAll(t, tr, PageQuery{}) {
		req, _, _ := tr.Get(m.ID)
		if m.URL != "https://"+a+"/x" || !m.Rewritten || !strings.HasSuffix(req, "\nhi") {
			t.Errorf("recorded %s, rewritten %v:\n%s", m.URL, m.Rewritten, req)
		}
	}
}

// A failed answer and an event stream name the target too.
func TestTunnelHostStreamsAndFailures(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cut" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+r.Host+"\n\n")
	}))
	t.Cleanup(s.Close)
	target := strings.TrimPrefix(s.URL, "https://")
	tr, fa := startTaggedProxy(t)
	onlyLocalhost(t, tr)
	c, br := tlsTunnel(t, tr, target, "localhost")
	if _, got := sendOn(t, c, br, "GET /sse HTTP/1.1\r\nHost: v.test\r\n\r\n"); got != "data: v.test\n\n" {
		t.Errorf("event stream %q", got)
	}
	if got := fa.wait(t, audit.EventHTTP, 1)[0].Attrs["artex.http.host_header"]; got != "v.test" {
		t.Errorf("artex.http.host_header %v, want v.test", got)
	}
	rows := pageAll(t, tr, PageQuery{})
	if len(rows) != 1 || rows[0].URL != s.URL+"/sse" || recordedHost(t, tr, rows[0].ID) != "v.test" {
		t.Errorf("recorded %+v, want %s/sse with Host v.test", rows, s.URL)
	}
	if code, body := sendOn(t, c, br, "GET /cut HTTP/1.1\r\nHost: v.test\r\n\r\n"); code != http.StatusBadGateway || !strings.Contains(body, "the request to "+target+" failed") {
		t.Errorf("%d %q, want 502 that names the target", code, body)
	}
	if n, _ := tr.Count(); n != 1 {
		t.Errorf("%d exchanges, want 1", n)
	}
}

// A port in another spelling is the same port: the tunnel has one alert, and
// its requests one name.
func TestTunnelPortWithLeadingZero(t *testing.T) {
	target := namedTarget(t, "A")
	_, port, _ := net.SplitHostPort(target)
	tr, fa := startTaggedProxy(t)
	onlyLocalhost(t, tr)
	tr.SetScope(scopeOf("in.test"))
	c, br := tlsTunnel(t, tr, "localhost:0"+port, "localhost")
	for _, host := range []string{"localhost:0" + port, "other.test", target} {
		if code, got := sendOn(t, c, br, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); code != http.StatusOK || got != "A "+host+" sni=localhost 0" {
			t.Errorf("Host %s: %d %q", host, code, got)
		}
	}
	for _, m := range pageAll(t, tr, PageQuery{}) {
		if m.URL != "https://"+target+"/" {
			t.Errorf("recorded %s, want the target", m.URL)
		}
	}
	for _, ev := range fa.wait(t, audit.EventHTTP, 3) {
		wantScopeAttrs(t, "record", ev.Attrs, false, destOther, actionFlag, "")
	}
	if n := len(scopeAlerts(fa)); n != 1 {
		t.Errorf("%d alerts for one tunnel", n)
	}
}

// An absolute http:// URL that names the tunnel's target does not go through the
// tunnel. It keeps its port: without ":443" it would go to port 80.
func TestAbsoluteURLInTunnelKeepsItsPort(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:0", "127.0.0.1:443"} {
		t.Run(listen, func(t *testing.T) {
			l, err := net.Listen("tcp", listen)
			if err != nil {
				t.Skip(err) // port 443 can need root
			}
			s := httptest.NewUnstartedServer(http.NotFoundHandler())
			s.Listener.Close()
			s.Listener = l
			s.StartTLS()
			t.Cleanup(s.Close)
			_, port, _ := net.SplitHostPort(l.Addr().String())
			tr, fa := startTaggedProxy(t)
			onlyLocalhost(t, tr)
			c, br := tlsTunnel(t, tr, "localhost:"+port, "localhost")
			own := "http://localhost:0" + port + "/x"
			// The target answers 400 to HTTP without TLS.
			if code, body := sendOn(t, c, br, "GET "+own+" HTTP/1.1\r\nHost: localhost\r\n\r\n"); code != http.StatusBadRequest {
				t.Errorf("%d %q, want the answer of port %s", code, body, port)
			}
			fa.wait(t, audit.EventHTTP, 1)
			if rows := pageAll(t, tr, PageQuery{}); len(rows) != 1 || rows[0].URL != own {
				t.Errorf("recorded %+v, want %s", rows, own)
			}
		})
	}
}

// A replay to an IP address names the Host in TLS, as a client sent to that
// address with curl --connect-to does, since a server can need the name.
func TestReplayToAnAddressSendsTheServerName(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s sni=%s", r.Host, r.TLS.ServerName)
	}))
	s.StartTLS()
	t.Cleanup(s.Close)
	addr := s.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	tr := startProxy(t)
	onlyLocalhost(t, tr)
	for _, tc := range []struct{ url, host, sni string }{
		{addr, "site.test", "site.test"},
		{addr, "site.test:8443", "site.test"},
		{addr, "under_score.test", "under_score.test"},
		{addr, addr, ""},
		{addr, "", ""},
		{addr, "192.0.2.1", ""},
		{addr, "[2001:db8::1]:443", ""},
		{"localhost:" + port, "site.test", "localhost"},
	} {
		req := ReplayRequest{Method: "GET", URL: "https://" + tc.url + "/"}
		if tc.host != "" {
			req.Headers = []ReplayHeader{{Name: "Host", Value: tc.host}}
		}
		res, err := tr.Replay(t.Context(), req)
		if want := " sni=" + tc.sni; err != nil || res.Status != http.StatusOK || !strings.HasSuffix(res.Raw, want) {
			t.Errorf("%s with Host %q: %v\n%s\nwant %q", tc.url, tc.host, err, res.Raw, want)
		}
	}
}
