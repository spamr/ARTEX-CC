package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

type alertSink struct {
	mu     sync.Mutex
	alerts []audit.Event
}

func (a *alertSink) Emit(stream audit.Stream, ev audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if stream == audit.StreamAgent && ev.Name == "artex.alert" {
		a.alerts = append(a.alerts, ev)
	}
	return nil
}

func (a *alertSink) Alert(stream audit.Stream, al audit.Alert) error {
	return a.Emit(stream, al.Event())
}

func (a *alertSink) reasons() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, ev := range a.alerts {
		out = append(out, ev.Attrs["artex.egress.reason"].(string))
	}
	return out
}

func TestRefusalsRefused(t *testing.T) {
	ctx := context.Background()
	own := netip.MustParseAddr("172.18.0.3")
	defer func(l func(context.Context, string, string) ([]netip.Addr, error), i func() ([]net.Addr, error)) {
		lookupNetIP, interfaceAddrs = l, i
	}(lookupNetIP, interfaceAddrs)
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "postgres":
			return []netip.Addr{netip.MustParseAddr("172.18.0.2")}, nil
		case "loopback.example":
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		case "metadata.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}, &net.IPNet{IP: own.AsSlice(), Mask: net.CIDRMask(16, 32)}}, nil
	}
	tr := &Traffic{}
	if why, _, _, _ := tr.refusal(ctx, "postgres", 5432); why != "" {
		t.Errorf("no refusals set refused %q", why)
	}
	inScope := []netip.Prefix{netip.MustParsePrefix("169.254.10.0/24"), netip.MustParsePrefix("100.80.80.80/32")}
	tr.SetRefusals(&Refusals{
		Database: []string{"postgres:5432"},
		OwnPorts: []int{9400, 8788},
		InScope: func(_ context.Context, a netip.Addr) bool {
			return slices.ContainsFunc(inScope, func(p netip.Prefix) bool { return p.Contains(a) })
		},
	})
	for _, tc := range []struct {
		host string
		port int
		want string
	}{
		{"postgres", 5432, RefusedDatabase},
		{"172.18.0.2", 5432, RefusedDatabase},
		{"::ffff:172.18.0.2", 5432, RefusedDatabase},
		{"postgres", 80, ""},
		{"172.18.0.3", 9400, RefusedOwnListener},
		{"172.18.0.3", 8788, RefusedOwnListener},
		{"0.0.0.0", 9400, RefusedOwnListener},
		{"172.18.0.3", 8080, ""},
		{"127.0.0.1", 9400, RefusedOwnListener},
		{"127.8.9.10", 8788, RefusedOwnListener},
		{"::1", 9400, RefusedOwnListener},
		{"::ffff:127.0.0.1", 9400, RefusedOwnListener},
		{"loopback.example", 9400, RefusedOwnListener},
		{"127.0.0.1", 8080, ""},
		{"::1", 8080, ""},
		{"loopback.example", 8080, ""},
		{"169.254.169.254", 80, RefusedLinkLocal},
		{"fe80::1", 80, RefusedLinkLocal},
		{"fd00:ec2::254", 80, RefusedLinkLocal},
		{"100.100.100.200", 80, RefusedLinkLocal},
		{"::ffff:100.100.100.200", 80, RefusedLinkLocal},
		{"192.0.0.192", 80, RefusedLinkLocal},
		{"168.63.129.16", 32526, RefusedLinkLocal},
		{"fd00:ec2::23", 80, RefusedLinkLocal},
		{"fd20:ce::254", 80, RefusedLinkLocal},
		{"fd00:c1::a9fe:a9fe", 80, RefusedLinkLocal},
		{"fd00:a9fe:a9fe::1", 80, RefusedLinkLocal},
		{"fd00:42::42", 80, RefusedLinkLocal},
		{"100.80.80.80", 80, ""}, // in scope
		{"100.100.100.201", 80, ""},
		{"192.0.0.191", 80, ""},
		{"metadata.example", 443, RefusedLinkLocal},
		{"169.254.10.5", 80, ""},
		{"93.184.216.34", 443, ""},
	} {
		if why, _, _, err := tr.refusal(ctx, tc.host, tc.port); why != tc.want || err != nil {
			t.Errorf("refusal(%s, %d) = %q, %v, want %q", tc.host, tc.port, why, err, tc.want)
		}
	}
	for _, addr := range []string{
		"fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "168.63.129.16", "100.100.100.200", "192.0.0.192",
		"fd00:c1::a9fe:a9fe", "fd00:a9fe:a9fe::1", "fd00:42::42", "100.80.80.80",
	} {
		a := netip.MustParseAddr(addr)
		tr.SetRefusals(&Refusals{})
		if why, _, _, err := tr.refusal(ctx, a.String(), 80); why != RefusedLinkLocal || err != nil {
			t.Errorf("refusal(%s) without a scope rule = %q, %v", a, why, err)
		}
		tr.SetRefusals(&Refusals{InScope: func(_ context.Context, in netip.Addr) bool { return in == a }})
		if why, _, _, err := tr.refusal(ctx, a.String(), 80); why != "" || err != nil {
			t.Errorf("refusal(%s) with a scope rule = %q, %v", a, why, err)
		}
	}
	for _, tc := range []struct {
		db, host, want string
	}{
		{"127.0.0.1", "0.0.0.0", RefusedDatabase},
		{"127.0.0.1", "::ffff:0.0.0.0", RefusedDatabase},
		{"::1", "::", RefusedDatabase},
		{"172.18.0.3", "0.0.0.0", RefusedDatabase},
		{"0.0.0.0", "127.0.0.1", RefusedDatabase},
		{"0.0.0.0", "172.18.0.3", RefusedDatabase},
		{"0.0.0.0", "::", RefusedDatabase},
		{"0.0.0.0", "172.18.0.2", ""},
		{"postgres", "0.0.0.0", ""},
		{"postgres", "::", ""},
	} {
		tr.SetRefusals(&Refusals{Database: []string{net.JoinHostPort(tc.db, "5432")}})
		if why, _, _, err := tr.refusal(ctx, tc.host, 5432); why != tc.want || err != nil {
			t.Errorf("database at %s: refusal(%s, 5432) = %q, %v, want %q", tc.db, tc.host, why, err, tc.want)
		}
		if why, _, _, _ := tr.refusal(ctx, tc.host, 5433); why != "" {
			t.Errorf("database at %s: refusal(%s, 5433) = %q, want none", tc.db, tc.host, why)
		}
	}
	if _, _, _, err := tr.refusal(ctx, "unknown.example", 443); err == nil {
		t.Error("an unresolvable name was not refused")
	}
}

// listen accepts connections on loopback and counts them.
func listen(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_, _ = c.Write([]byte("hello\n"))
			c.Close()
		}
	}()
	return ln.Addr().String(), &n
}

func TestProxyRefusesTheDatabase(t *testing.T) {
	db, dbConns := listen(t)
	other, otherConns := listen(t)
	tr := startProxy(t)
	alerts := &alertSink{}
	tr.SetAudit(alerts)
	tr.SetRefusals(&Refusals{Database: []string{db}})

	connect := func(target string) (int, string) {
		c, err := net.Dial("tcp", tr.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode == http.StatusOK {
			return res.StatusCode, ""
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return res.StatusCode, string(body)
	}
	if code, body := connect(db); code != http.StatusForbidden || !strings.Contains(body, "the database ARTEX uses") {
		t.Errorf("CONNECT to the database = %d %q, want 403", code, body)
	}
	if code, _ := connect(other); code != http.StatusOK {
		t.Errorf("CONNECT elsewhere = %d, want 200", code)
	}

	res, err := proxyClient(t, tr).Get("http://" + db + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "the database ARTEX uses") {
		t.Errorf("GET of the database = %d %q, want 403", res.StatusCode, body)
	}

	deadline := time.Now().Add(5 * time.Second)
	for otherConns.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := dbConns.Load(); n != 0 {
		t.Errorf("the proxy connected to the database %d times", n)
	}
	if otherConns.Load() == 0 {
		t.Error("the proxy never connected to the other listener")
	}
	if got := alerts.reasons(); len(got) != 1 || got[0] != RefusedDatabase {
		t.Errorf("alert reasons = %v, want one %q, the second refusal held back", got, RefusedDatabase)
	}
}

func TestRefusalLimiter(t *testing.T) {
	var l refusalLimiter
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	k := refusalKey{why: RefusedDatabase, addr: "10.0.0.5", identity: "chat/a", client: "127.0.0.1", trust: "claimed"}
	if ok, n := l.allow(k, now); !ok || n != 1 {
		t.Fatalf("first: %v %d", ok, n)
	}
	for range 5 {
		if ok, _ := l.allow(k, now.Add(time.Second)); ok {
			t.Fatal("a repeat within the minute was written")
		}
	}
	other := k
	other.identity = "chat/b"
	if ok, n := l.allow(other, now.Add(time.Second)); !ok || n != 1 {
		t.Errorf("another conversation's refusal was held back: %v %d", ok, n)
	}
	other = k
	other.addr = "10.0.0.6"
	if ok, _ := l.allow(other, now.Add(time.Second)); !ok {
		t.Error("another address's refusal was held back")
	}
	if ok, n := l.allow(k, now.Add(refusedAlertEvery)); !ok || n != 6 {
		t.Errorf("after the minute: %v %d, want true 6", ok, n)
	}
	for i := range refusedAlertKeys + 10 {
		l.allow(refusalKey{addr: strconv.Itoa(i)}, now.Add(time.Hour))
	}
	if len(l.last) > refusedAlertKeys {
		t.Errorf("%d keys held", len(l.last))
	}
}

// A connection the proxy made to a refused address, as a name can resolve
// to after the check, is closed before anything goes over it.
func TestProxyClosesConnectionToRefusedPeer(t *testing.T) {
	db, _ := listen(t)
	tr := startProxy(t)
	alerts := &alertSink{}
	tr.SetAudit(alerts)
	host, port, _ := net.SplitHostPort(db)
	p, _ := strconv.Atoi(port)
	r := &Refusals{Database: []string{db}}
	tr.SetRefusals(r)
	if why := r.refused(context.Background(), netip.MustParseAddr(host), p, false); why != RefusedDatabase {
		t.Fatalf("refused = %q", why)
	}

	c, err := net.Dial("tcp", db)
	if err != nil {
		t.Fatal(err)
	}
	tr.checkServerConn(&mproxy.ConnContext{ServerConn: &mproxy.ServerConn{Address: "db.example:" + port, Conn: c}})
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("the connection to the database stayed open")
	}
	if got := alerts.reasons(); len(got) != 1 || got[0] != RefusedDatabase {
		t.Errorf("alert reasons = %v", got)
	}
}

// A tunnel passed through without interception is dialed to the address the
// check saw, since nothing checks it after the dial.
func TestAdmitConnectPinsPassthrough(t *testing.T) {
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	tr := &Traffic{}
	tr.SetRefusals(&Refusals{})
	connect := func() *http.Request {
		r, _ := http.NewRequest(http.MethodConnect, "", nil)
		r.URL = &url.URL{Host: "pinned.example:443"}
		r.Host = r.URL.Host
		return r
	}
	r := connect()
	if ok, err := tr.admitConnect(nil, r); !ok || err != nil || r.URL.Host != "pinned.example:443" {
		t.Errorf("intercepted CONNECT: %v %v, dials %s", ok, err, r.URL.Host)
	}
	tr.pass.Store("pinned.example", time.Now().Add(time.Minute))
	r = connect()
	if ok, err := tr.admitConnect(nil, r); !ok || err != nil || r.URL.Host != "93.184.216.34:443" || r.Host != "pinned.example:443" {
		t.Errorf("passthrough CONNECT: %v %v, dials %s for %s", ok, err, r.URL.Host, r.Host)
	}
}

// A passthrough tunnel to a name the check cannot resolve is refused, since
// it would otherwise be dialed by name with nothing checking the peer.
func TestProxyRefusesUnresolvedPassthrough(t *testing.T) {
	db, dbConns := listen(t)
	_, port, _ := net.SplitHostPort(db)
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, context.DeadlineExceeded
	}
	tr := startProxy(t)
	tr.SetRefusals(&Refusals{Database: []string{db}})
	tr.pass.Store("localhost", time.Now().Add(time.Minute))

	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "CONNECT localhost:"+port+" HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("CONNECT = %d, want 502", res.StatusCode)
	}
	if n := dbConns.Load(); n != 0 {
		t.Errorf("the proxy connected to the database %d times", n)
	}
}

// go-mitmproxy's separate client, which a keep-alive plain-HTTP request to a
// second host goes out through, is checked at connect time, so a name that
// passed the check before the dial cannot then lead to a refused address.
func TestProxyChecksSeparateClientDial(t *testing.T) {
	secret := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "secret") }))
	t.Cleanup(secret.Close)
	benign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(benign.Close)
	db := strings.TrimPrefix(secret.URL, "http://")
	_, port, _ := net.SplitHostPort(db)
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	tr := startProxy(t)
	alerts := &alertSink{}
	tr.SetAudit(alerts)
	tr.SetRefusals(&Refusals{Database: []string{db}})

	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	get := func(hostport string) (int, string) {
		_, _ = io.WriteString(c, "GET http://"+hostport+"/ HTTP/1.1\r\nHost: "+hostport+"\r\n\r\n")
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, string(body)
	}
	if code, body := get(strings.TrimPrefix(benign.URL, "http://")); code != http.StatusOK || body != "ok" {
		t.Fatalf("first request = %d %q", code, body)
	}
	if code, body := get("localhost:" + port); code != http.StatusBadGateway || body == "secret" {
		t.Errorf("second request = %d %q, want 502", code, body)
	}
	if got := alerts.reasons(); len(got) != 1 || got[0] != RefusedDatabase {
		t.Errorf("alert reasons = %v", got)
	} else if attrs := alerts.alerts[0].Attrs; attrs["client.address"] != "127.0.0.1" || attrs["artex.attribution.identity_trust"] != "none" {
		t.Errorf("the dial-time refusal lost the client's attribution: %v", attrs)
	}
}

// inTLSTunnel opens an intercepted TLS tunnel to connect through tr, sends req
// on it and returns the response status and body.
func inTLSTunnel(t *testing.T, tr *Traffic, connect, req string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, connectReq(connect))
	res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s: %v %v", connect, res, err)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // proxy CA
	if _, err := io.WriteString(tc, req); err != nil {
		t.Fatal(err)
	}
	res, err = http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// An absolute http:// URL inside a TLS tunnel goes to its own host, so the
// address that connection reaches is checked too, whatever the tunnel is to.
func TestProxyChecksHTTPInTLSTunnelDial(t *testing.T) {
	var secretHits atomic.Int32
	secret := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secretHits.Add(1)
		_, _ = io.WriteString(w, "secret")
	}))
	t.Cleanup(secret.Close)
	benign, benignHits := countingTarget(t, false)
	tunnel, tunnelHits := countingTarget(t, true)
	tunnelAddr := strings.TrimPrefix(tunnel.URL, "https://")
	db := strings.TrimPrefix(secret.URL, "http://")
	_, port, _ := net.SplitHostPort(db)
	_, benignPort, _ := net.SplitHostPort(strings.TrimPrefix(benign.URL, "http://"))
	// The check before the dial sees a harmless address for localhost, and the
	// dial 127.0.0.1.
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	for _, anthropic := range []bool{false, true} {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			tr := startProxy(t)
			tr.SetTagKey(testTagKey)
			alerts := &alertSink{}
			tr.SetAudit(alerts)
			tr.SetRefusals(&Refusals{Database: []string{db}})
			if anthropic {
				if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{tunnelAddr}, Roots: httptestRoots(t)}); err != nil {
					t.Fatal(err)
				}
			}
			req := func(p string) string {
				return method + " http://localhost:" + p + "/x HTTP/1.1\r\nHost: localhost:" + p + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
			}
			if code, body := inTLSTunnel(t, tr, tunnelAddr, req(port)); code != http.StatusBadGateway || body == "secret" {
				t.Errorf("%s in a tunnel, Anthropic %v = %d %q, want 502", method, anthropic, code, body)
			}
			if got := alerts.reasons(); len(got) != 1 || got[0] != RefusedDatabase {
				t.Errorf("%s in a tunnel, Anthropic %v: alert reasons = %v, want one %q", method, anthropic, got, RefusedDatabase)
			} else if attrs := alerts.alerts[0].Attrs; attrs["client.address"] != "127.0.0.1" || attrs["server.address"] != "localhost" || attrs["artex.egress.address"] != "127.0.0.1" {
				t.Errorf("alert attributes = %v", attrs)
			}
			before := benignHits.Load()
			if code, body := inTLSTunnel(t, tr, tunnelAddr, req(benignPort)); code != http.StatusOK || body != "ok" || benignHits.Load() != before+1 {
				t.Errorf("%s of an allowed address = %d %q, %d requests, want 200", method, code, body, benignHits.Load()-before)
			}
			before = tunnelHits.Load()
			if code, _ := inTLSTunnel(t, tr, tunnelAddr, strings.Replace(req(port), "http://localhost:"+port, "https://"+tunnelAddr, 1)); code != http.StatusOK || tunnelHits.Load() != before+1 {
				t.Errorf("%s of an https:// URL = %d, %d requests to the tunnel's server, want 200 and one", method, code, tunnelHits.Load()-before)
			}
		}
	}
	if n := secretHits.Load(); n != 0 {
		t.Errorf("the refused server got %d requests", n)
	}
}

// Connecting to the unspecified address reaches the host itself, so on the
// database's port it is refused like the database's own address.
func TestProxyRefusesTheDatabaseByUnspecifiedAddress(t *testing.T) {
	db, dbConns := listen(t)
	_, port, _ := net.SplitHostPort(db)
	other, _ := listen(t)
	_, otherPort, _ := net.SplitHostPort(other)
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "zero.example":
			return []netip.Addr{netip.MustParseAddr("0.0.0.0")}, nil
		case "zero6.example":
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	for _, host := range []string{"0.0.0.0", "[::]", "[0000::0]", "[::0.0.0.0]", "[::ffff:0.0.0.0]", "[::%25eth0]", "[::ffff:0.0.0.0%25.anthropic.com]", "zero.example", "zero6.example"} {
		tr := startProxy(t)
		alerts := &alertSink{}
		tr.SetAudit(alerts)
		tr.SetRefusals(&Refusals{Database: []string{db}})
		socks := startSOCKS5(t, tr, SOCKS5Config{})
		if code, body := rawProxyRequest(t, tr, connectReq(host+":"+port)); code != http.StatusForbidden || !strings.Contains(body, "the database ARTEX uses") {
			t.Errorf("CONNECT %s = %d %q, want 403", host, code, body)
		}
		if code, body := rawProxyRequest(t, tr, getReq(host+":"+port)); code != http.StatusForbidden || !strings.Contains(body, "the database ARTEX uses") {
			t.Errorf("GET %s = %d %q, want 403", host, code, body)
		}
		if _, rep := socksConnect(t, socks, strings.Replace(host, "%25", "%", 1)+":"+port, "", ""); rep != socks5RepNotAllowed {
			t.Errorf("SOCKS5 CONNECT %s = %#x, want %#x", host, rep, socks5RepNotAllowed)
		}
		if got := alerts.reasons(); len(got) != 1 || got[0] != RefusedDatabase {
			t.Errorf("%s: alert reasons = %v, want one %q", host, got, RefusedDatabase)
		}
		// A tunnel passed through without interception has no check after its dial.
		tr.pass.Store(strings.Trim(strings.Replace(host, "%25", "%", 1), "[]"), time.Now().Add(time.Minute))
		if code, _ := rawProxyRequest(t, tr, connectReq(host+":"+port)); code != http.StatusForbidden {
			t.Errorf("passthrough CONNECT %s = %d, want 403", host, code)
		}
	}
	if n := dbConns.Load(); n != 0 {
		t.Errorf("the proxy connected to the database %d times", n)
	}

	tr := startProxy(t)
	tr.SetRefusals(&Refusals{Database: []string{db}})
	socks := startSOCKS5(t, tr, SOCKS5Config{})
	if c, rep := socksConnect(t, socks, "0.0.0.0:"+otherPort, "", ""); rep != socks5RepSuccess {
		t.Errorf("SOCKS5 CONNECT to 0.0.0.0 on another port = %#x, want success", rep)
	} else {
		c.Close()
	}
}

// TestSeparateClientGuarded is the upgrade guard for guardSeparateClient,
// which reaches unexported go-mitmproxy fields.
func TestSeparateClientGuarded(t *testing.T) {
	p, err := mproxy.NewProxy(&mproxy.Options{Addr: "127.0.0.1:0", CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Traffic{}).guardSeparateClient(p); err != nil {
		t.Fatal(err)
	}
}

func TestRefusalsControl(t *testing.T) {
	r := &Refusals{Database: []string{"127.0.0.1:5432"}}
	var refused *RefusedError
	if err := r.Control(context.Background(), "tcp4", "127.0.0.1:5432", nil); !errors.As(err, &refused) || refused.Reason != RefusedDatabase {
		t.Errorf("database: %v", err)
	}
	if err := r.Control(context.Background(), "tcp6", "[fd00:ec2::254]:80", nil); !errors.As(err, &refused) || refused.Reason != RefusedLinkLocal {
		t.Errorf("IPv6 metadata: %v", err)
	}
	if err := r.Control(context.Background(), "tcp4", "127.0.0.1:5433", nil); err != nil {
		t.Errorf("another port: %v", err)
	}
}

// A host marked for passthrough between admitConnect and the intercept
// decision is intercepted, since admitConnect did not pin its tunnel.
func TestPassThroughOnlyWhenPinned(t *testing.T) {
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	tr := &Traffic{}
	tr.SetRefusals(&Refusals{})
	connect := func() *http.Request {
		r, _ := http.NewRequest(http.MethodConnect, "", nil)
		r.URL = &url.URL{Host: "marked.example:443"}
		r.Host = r.URL.Host
		return r
	}
	r := connect()
	if ok, err := tr.admitConnect(nil, r); !ok || err != nil {
		t.Fatal(ok, err)
	}
	tr.pass.Store("marked.example", time.Now().Add(time.Minute))
	if tr.passThrough(r) {
		t.Error("an unpinned CONNECT was passed through")
	}
	r = connect()
	if ok, err := tr.admitConnect(nil, r); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if !tr.passThrough(r) {
		t.Errorf("a pinned CONNECT to %s was intercepted", r.URL.Host)
	}
	tr.SetRefusals(nil)
	if !tr.passThrough(connect()) {
		t.Error("without refusals, a marked host was intercepted")
	}
}

// Marking a host for passthrough while CONNECTs to it are in flight never
// relays the database's bytes, whichever way each is decided.
func TestPassthroughMarkRace(t *testing.T) {
	db, _ := listen(t)
	_, port, _ := net.SplitHostPort(db)
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
	}
	tr := startProxy(t)
	tr.SetRefusals(&Refusals{Database: []string{db}})
	var stop atomic.Bool
	go func() {
		for !stop.Load() {
			tr.pass.Store("localhost", time.Now().Add(time.Minute))
			tr.pass.Delete("localhost")
		}
	}()
	defer stop.Store(true)
	var relayed atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				c, err := net.Dial("tcp", tr.Addr())
				if err != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
				_, _ = io.WriteString(c, "CONNECT localhost:"+port+" HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
				br := bufio.NewReader(c)
				if res, err := http.ReadResponse(br, nil); err == nil && res.StatusCode == http.StatusOK {
					if line, _ := br.ReadString('\n'); line == "hello\n" {
						relayed.Add(1)
					}
				}
				c.Close()
			}
		})
	}
	wg.Wait()
	if n := relayed.Load(); n > 0 {
		t.Errorf("the database's banner was relayed %d times", n)
	}
}

func TestReachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}
	if got := reachable(context.Background(), addrs, port); got != addrs[1] {
		t.Errorf("reachable = %s, want 127.0.0.1", got)
	}
}

// The probes that pick a passthrough tunnel's address wait on the host's
// pacing budget, and the choice is kept, so CONNECTs to a multi-address
// host do not each probe the target.
func TestPinAddrPacedAndCached(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() { time.Sleep(3 * time.Second); c.Close() }()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	lookup := lookupNetIP
	t.Cleanup(func() { lookupNetIP = lookup })
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.3")}, nil
	}
	tr := startProxy(t)
	tr.SetRefusals(&Refusals{})
	tr.pass.Store("probe.example", time.Now().Add(time.Hour))
	egress.SetProfile(egress.Profile{Name: "test", RPS: 1, Burst: 1, MaxPerHost: 1, MaxGlobal: 1})
	t.Cleanup(func() { egress.SetProfile(egress.Profile{Name: "off"}) })

	var wg sync.WaitGroup
	hp := "probe.example:" + strconv.Itoa(port)
	for range 20 {
		wg.Go(func() {
			c, err := net.Dial("tcp", tr.Addr())
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "CONNECT "+hp+" HTTP/1.1\r\nHost: "+hp+"\r\n\r\n")
			time.Sleep(time.Second)
		})
	}
	time.Sleep(700 * time.Millisecond)
	if n := accepts.Load(); n > 2 {
		t.Errorf("the target accepted %d connections within 700ms at 1 request/s", n)
	}
	wg.Wait()
	if v, ok := tr.pinned.Load(hp); !ok || v.(pinnedAddr).addr != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("pinned = %v", v)
	}
}

// An Anthropic gateway the operator named in ANTHROPIC_BASE_URL or
// ARTEX_ANTHROPIC_HOSTS stays reachable at a link-local address or the
// host's own address; other names at those addresses, the database and
// the server's own listeners stay refused.
func TestRefusalsLetConfiguredAnthropicHostsThrough(t *testing.T) {
	ctx := context.Background()
	own := netip.MustParseAddr("172.18.0.3")
	defer func(l func(context.Context, string, string) ([]netip.Addr, error), i func() ([]net.Addr, error)) {
		lookupNetIP, interfaceAddrs = l, i
	}(lookupNetIP, interfaceAddrs)
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "gw.internal", "other.internal":
			return []netip.Addr{netip.MustParseAddr("169.254.1.10")}, nil
		case "local-gw.internal":
			return []netip.Addr{own}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: own.AsSlice(), Mask: net.CIDRMask(16, 32)}}, nil
	}
	tr := &Traffic{dir: t.TempDir()}
	hosts := AnthropicHosts(func(k string) string {
		return map[string]string{"ANTHROPIC_BASE_URL": "https://gw.internal:8443", "ARTEX_ANTHROPIC_HOSTS": "local-gw.internal,169.254.1.20"}[k]
	})
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: hosts}); err != nil {
		t.Fatal(err)
	}
	tr.SetRefusals(&Refusals{Database: []string{"local-gw.internal:5432"}, OwnPorts: []int{9400}})
	for _, tc := range []struct {
		host string
		port int
		want string
	}{
		{"gw.internal", 8443, ""},
		{"gw.internal", 443, RefusedLinkLocal},
		{"169.254.1.20", 443, ""},
		{"other.internal", 8443, RefusedLinkLocal},
		{"169.254.169.254", 80, RefusedLinkLocal},
		{"local-gw.internal", 443, ""},
		{"local-gw.internal", 9400, RefusedOwnListener},
		{"local-gw.internal", 5432, RefusedDatabase},
	} {
		if why, _, _, err := tr.refusal(ctx, tc.host, tc.port); why != tc.want || err != nil {
			t.Errorf("%s:%d refused %q (%v), want %q", tc.host, tc.port, why, err, tc.want)
		}
	}
	if err := tr.refusals.Load().Control(ctx, "tcp", "169.254.1.20:443", nil); err == nil {
		t.Error("the enrichment probes' dial check let a link-local address through")
	}
}

type streamRecorder struct {
	mu     sync.Mutex
	events map[audit.Stream][]audit.Event
}

func (r *streamRecorder) Emit(stream audit.Stream, ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.events == nil {
		r.events = map[audit.Stream][]audit.Event{}
	}
	r.events[stream] = append(r.events[stream], ev)
	return nil
}

func (r *streamRecorder) Alert(stream audit.Stream, a audit.Alert) error {
	return r.Emit(stream, a.Event())
}

func (r *streamRecorder) named(stream audit.Stream, name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events[stream] {
		if ev.Name == name {
			n++
		}
	}
	return n
}

// A passthrough tunnel to an Anthropic host belongs to the anthropic stream
// although admitConnect pointed it at the address it checked.
func TestPinnedAnthropicTunnelStaysInItsStream(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	u, _ := url.Parse(target.URL)
	defer func(l func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = l }(lookupNetIP)
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "api.anthropic.com" {
			return []netip.Addr{netip.MustParseAddr(u.Hostname())}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	tr := startProxy(t)
	rec := &streamRecorder{}
	tr.SetAudit(rec)
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: DefaultAnthropicHosts}); err != nil {
		t.Fatal(err)
	}
	tr.SetRefusals(&Refusals{})
	tr.pass.Store("api.anthropic.com", time.Now().Add(time.Minute))

	c, err := net.Dial("tcp", tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	authority := net.JoinHostPort("api.anthropic.com", u.Port())
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for rec.named(audit.StreamAnthropic, audit.EventTunnel) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := rec.named(audit.StreamAnthropic, audit.EventTunnel); n != 1 {
		t.Errorf("%d tunnel events on the anthropic stream, want 1", n)
	}
	if n := rec.named(audit.StreamTarget, audit.EventTunnel); n != 0 {
		t.Errorf("the pinned Anthropic tunnel was written to the target stream %d times", n)
	}
}
