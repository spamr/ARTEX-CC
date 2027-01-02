package traffic

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

// hostEcho answers with the Host header it got.
func hostEcho(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) }))
	t.Cleanup(srv.Close)
	return srv
}

func sendOn(t *testing.T, c net.Conn, br *bufio.Reader, req string) (int, string) {
	t.Helper()
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

// Over plain HTTP the target gets the Host header the client sent, and the
// exchange records it, while the exchange is filed under and checked against
// the host of the URL.
func TestPlainHTTPKeepsTheClientsHost(t *testing.T) {
	target := hostEcho(t)
	addr := strings.TrimPrefix(target.URL, "http://")
	for name, tc := range map[string]struct{ proto, host string }{
		"the URL's host":   {"HTTP/1.1", addr},
		"another name":     {"HTTP/1.1", "admin.internal.test"},
		"name with a port": {"HTTP/1.1", "admin.internal.test:8080"},
		"HTTP/1.0":         {"HTTP/1.0", "admin.internal.test"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, fa := startTaggedProxy(t)
			tr.SetScope(scopeOf("127.0.0.1"))
			c := dialProxy(t, tr, "")
			br := bufio.NewReader(c)
			code, got := sendOn(t, c, br, fmt.Sprintf("GET %s/x %s\r\nHost: %s\r\n\r\n", target.URL, tc.proto, tc.host))
			if code != http.StatusOK || got != tc.host {
				t.Errorf("target answered %d and got Host %q, want %q", code, got, tc.host)
			}

			ev := fa.wait(t, audit.EventHTTP, 1)[0]
			wantScopeAttrs(t, "record", ev.Attrs, true, destTarget, actionObserve, "127.0.0.1")
			rows := pageAll(t, tr, PageQuery{RespMin: -1, RespMax: -1})
			if len(rows) != 1 || rows[0].Host != "127.0.0.1" || rows[0].URL != target.URL+"/x" {
				t.Fatalf("recorded %+v, want one exchange of %s/x under 127.0.0.1", rows, target.URL)
			}
			req, _, err := tr.Get(rows[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(req, "\nHost: "+tc.host+"\n") {
				t.Errorf("recorded request does not have Host %q:\n%s", tc.host, req)
			}
		})
	}
}

// Requests that share a client connection keep their own Host, also after one
// with a body.
func TestPlainHTTPKeepsTheClientsHostPerRequest(t *testing.T) {
	target := hostEcho(t)
	tr := startProxy(t)
	c := dialProxy(t, tr, "")
	br := bufio.NewReader(c)
	for i, body := range []string{"\r\n", "Content-Length: 2\r\n\r\nhi", "Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", "\r\n"} {
		host := fmt.Sprintf("vhost%d.test", i)
		if code, got := sendOn(t, c, br, fmt.Sprintf("POST %s/ HTTP/1.1\r\nHost: %s\r\n%s", target.URL, host, body)); code != http.StatusOK || got != host {
			t.Errorf("request %d: target answered %d and got Host %q, want %q", i, code, got, host)
		}
	}
}

// The Host header names no destination: it neither opens a URL outside the
// scope nor closes one inside it.
func TestPlainHTTPHostDoesNotPassTheScope(t *testing.T) {
	target, hits := countingTarget(t, false)
	local := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	tr, _ := startTaggedProxy(t)
	tr.SetScope(scopeOf("127.0.0.1"))
	tr.SetEgressPolicy(EgressBlock, nil)
	c := dialProxy(t, tr, "")
	br := bufio.NewReader(c)
	if code, _ := sendOn(t, c, br, "GET "+local+"/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); code != http.StatusForbidden || hits.Load() != 0 {
		t.Errorf("out-of-scope URL with an in-scope Host = %d, %d requests sent, want 403 and none", code, hits.Load())
	}
	c = dialProxy(t, tr, "")
	br = bufio.NewReader(c)
	if code, _ := sendOn(t, c, br, "GET "+target.URL+"/ HTTP/1.1\r\nHost: outside.test\r\n\r\n"); code != http.StatusOK || hits.Load() != 1 {
		t.Errorf("in-scope URL with an out-of-scope Host = %d, %d requests sent, want 200 and one", code, hits.Load())
	}
}

// bodyEcho answers with the Host header it got and a digest of the body.
func bodyEcho(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		_, _ = fmt.Fprintf(w, "%s %x", r.Host, sha256.Sum256(b))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Many connections, several requests in flight on each, bodies of every
// framing and any split into packets: each request keeps its own Host, and no
// body changes.
func TestPlainHTTPHostManyConnections(t *testing.T) {
	const conns, perConn = 12, 60
	target, tr := bodyEcho(t), startProxy(t)
	var wg sync.WaitGroup
	for n := range conns {
		rnd := rand.New(rand.NewPCG(uint64(n), 867))
		c := dialProxy(t, tr, "")
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		var out bytes.Buffer
		want := make([]string, perConn)
		for i := range perConn {
			// Bodies look like requests, which must not be read as such.
			body := []byte(strings.Repeat("\r\nPOST http://x.test/ HTTP/1.1\r\nHost: wrong.test\r\n\r\n", rnd.IntN(3)))
			if rnd.IntN(8) == 0 {
				body = bytes.Repeat([]byte("0\r\n\r\n"), rnd.IntN(20<<10))
			}
			host := fmt.Sprintf("c%d-r%d.test", n, i)
			method, head := "POST", ""
			switch rnd.IntN(3) {
			case 0:
				method, body = "GET", nil
				head = "\r\n"
			case 1:
				head = fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
			case 2:
				head = "Transfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"
				for rest := body; len(rest) > 0; {
					k := 1 + rnd.IntN(min(len(rest), 9000))
					head += fmt.Sprintf("%x;ext=1\r\n%s\r\n", k, rest[:k])
					rest = rest[k:]
				}
				head += "0\r\nX-Sum: 1\r\nHost: trailer.test\r\n\r\n"
			}
			want[i] = fmt.Sprintf("%s %x", host, sha256.Sum256(body))
			// The same target each time, so only the order tells them apart.
			fmt.Fprintf(&out, "%s %s/ HTTP/1.1\r\nHost: %s\r\n%s", method, target, host, head)
		}
		wg.Go(func() {
			for b := out.Bytes(); len(b) > 0; {
				k := min(len(b), 1+rnd.IntN(12000))
				if _, err := c.Write(b[:k]); err != nil {
					t.Error(err)
					return
				}
				b = b[k:]
			}
		})
		wg.Go(func() {
			br := bufio.NewReader(c)
			for i := range perConn {
				res, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Errorf("connection %d, response %d: %v", n, i, err)
					return
				}
				got, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if string(got) != want[i] {
					t.Errorf("connection %d, request %d: target got %.90q, want %.90q", n, i, got, want[i])
				}
			}
		})
	}
	wg.Wait()
}

// The head can come in any form the server reads.
func TestPlainHTTPHostUnusualHeads(t *testing.T) {
	target, tr := hostEcho(t).URL, startProxy(t)
	for name, tc := range map[string]struct {
		req  string
		code int
		host string
	}{
		"LF only":              {"GET " + target + "/ HTTP/1.1\nX: 1\nhost:\tadmin.test \n\n", 200, "admin.test"},
		"line ends after POST": {"POST " + target + "/ HTTP/1.1\r\nHost: admin.test\r\nContent-Length: 2\r\n\r\nhi\r\n\r\n", 200, "admin.test"},
		"upper-case scheme":    {"GET HTTP" + target[4:] + "/ HTTP/1.1\r\nHost: admin.test\r\n\r\n", 200, "admin.test"},
		"large header":         {"GET " + target + "/ HTTP/1.1\r\nX: " + strings.Repeat("x", 100<<10) + "\r\nHost: admin.test\r\n\r\n", 200, "admin.test"},
		"no Host in HTTP/1.0":  {"GET " + target + "/ HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 200, target[7:]},
		"no Host":              {"GET " + target + "/ HTTP/1.1\r\n\r\n", 400, ""},
		"two Hosts":            {"GET " + target + "/ HTTP/1.1\r\nHost: admin.test\r\nHost: admin.test\r\n\r\n", 400, ""},
		"folded Host":          {"GET " + target + "/ HTTP/1.1\r\nHost: admin.test\r\n b.test\r\n\r\n", 400, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := dialProxy(t, tr, "")
			br := bufio.NewReader(c)
			code, got := sendOn(t, c, br, tc.req)
			if code != tc.code || code == 200 && got != tc.host {
				t.Errorf("answered %d and the target got Host %q, want %d and %q", code, got, tc.code, tc.host)
			}
			if code == 200 {
				if code, got := sendOn(t, c, br, "GET "+target+"/ HTTP/1.1\r\nHost: next.test\r\n\r\n"); code != 200 || got != "next.test" {
					t.Errorf("next request answered %d and the target got Host %q, want next.test", code, got)
				}
			}
		})
	}

	t.Run("byte by byte", func(t *testing.T) {
		c := dialProxy(t, tr, "")
		for _, b := range []byte("GET " + target + "/ HTTP/1.1\r\nHost: slow.test\r\n") {
			if _, err := c.Write([]byte{b}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Microsecond)
		}
		if code, got := sendOn(t, c, bufio.NewReader(c), "\r\n"); code != 200 || got != "slow.test" {
			t.Errorf("answered %d and the target got Host %q, want slow.test", code, got)
		}
	})
	t.Run("Expect", func(t *testing.T) {
		c := dialProxy(t, tr, "")
		br := bufio.NewReader(c)
		if code, _ := sendOn(t, c, br, "PUT "+target+"/ HTTP/1.1\r\nHost: expect.test\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n"); code != http.StatusContinue {
			t.Fatalf("answered %d, want 100", code)
		}
		if code, got := sendOn(t, c, br, "hi"); code != 200 || got != "expect.test" {
			t.Errorf("answered %d and the target got Host %q, want expect.test", code, got)
		}
	})
}

// A request the proxy answers itself does not lend its Host to the next one,
// whose target may be the same.
func TestPlainHTTPHostAfterRequestsNotForwarded(t *testing.T) {
	target := hostEcho(t).URL
	tr, _ := startTaggedProxy(t)
	tr.SetRequireTag(true)
	u, err := url.Parse(tr.InternalProxyAddr(TagReplay))
	if err != nil {
		t.Fatal(err)
	}
	pass, _ := u.User.Password()
	auth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)) + "\r\n"
	c := dialProxy(t, tr, "")
	br := bufio.NewReader(c)
	for i, tc := range []struct {
		req  string
		code int
		host string
	}{
		{"GET " + target + "/ HTTP/1.1\r\nHost: first.test\r\n\r\n", 407, ""},
		{"GET " + target + "/ HTTP/1.1\r\nHost: second.test\r\n" + auth + "\r\n", 200, "second.test"},
		{"OPTIONS * HTTP/1.1\r\nHost: third.test\r\n\r\n", 200, ""},
		{"GET / HTTP/1.1\r\nHost: fourth.test\r\n" + auth + "\r\n", 400, ""},
		{"GET " + target + "/ HTTP/1.1\r\nHost: fifth.test\r\n" + auth + "\r\n", 200, "fifth.test"},
	} {
		if code, got := sendOn(t, c, br, tc.req); code != tc.code || tc.host != "" && got != tc.host {
			t.Errorf("request %d: answered %d and the target got Host %q, want %d and %q", i, code, got, tc.code, tc.host)
		}
	}
}

// A connection is read along only until its tunnel opens or it closes, also in
// the middle of a request.
func TestHostWatchEnds(t *testing.T) {
	target, tr := hostEcho(t).URL, startProxy(t)
	watches := map[*hostWatch]bool{} // of this proxy
	watching := func() (n int) {
		tr.proxy.Addons[0].(*sink).clients.Range(func(_, r any) bool { watches[r.(*clientReader).hosts] = true; return true })
		b := make([]byte, 4<<20)
		stacks := string(b[:runtime.Stack(b, true)])
		for w := range watches {
			n += strings.Count(stacks, fmt.Sprintf("(*hostWatch).read(%p", w))
		}
		return n
	}

	var conns []net.Conn
	for _, part := range []string{"", "GET ht", "GET " + target + "/ HTTP/1.1\r\nHost: a", "POST " + target + "/ HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nhi",
		"POST " + target + "/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhi"} {
		conns = append(conns, dialProxy(t, tr, part))
	}
	// The first one sent nothing, so nothing is read along yet.
	waitFor(t, "the connections are read along", func() bool { return watching() == len(conns)-1 })
	for _, c := range conns {
		_ = c.Close()
	}
	waitFor(t, "none of them is any more", func() bool { return watching() == 0 })

	host := strings.TrimPrefix(target, "http://")
	c := dialProxy(t, tr, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	br := bufio.NewReader(c)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	waitFor(t, "the tunnel is not read along", func() bool { return watching() == 0 })
	if code, got := sendOn(t, c, br, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); code != 200 || got != host {
		t.Errorf("request in the tunnel answered %d and the target got Host %q", code, got)
	}
}

// Requests nobody takes, such as those without the proxy's credentials, do not
// pile up, and do not push out the ones the server has yet to read.
func TestHostWatchKeepsNoOldRequests(t *testing.T) {
	w := newHostWatch()
	defer w.end()
	const req = "GET http://a/ HTTP/1.0\r\nHost: %d\r\n\r\n"
	for i := range 50_000 {
		w.feed(fmt.Appendf(nil, req, i))
	}
	if n := len(w.sent); n > 1000 {
		t.Errorf("%d requests kept", n)
	}
	w.feed(bytes.Repeat(fmt.Appendf(nil, req, 7), 2*watchBuffer/len(req)))
	r := httptest.NewRequest(http.MethodGet, "http://a/", nil)
	r.Header.Set("Proxy-Authorization", "x")
	w.feed([]byte("GET http://a/ HTTP/1.0\r\nHost: last\r\nProxy-Authorization: x\r\n\r\n"))
	if host, ok := w.take(r); host != "last" || !ok {
		t.Errorf("take = %q, %v", host, ok)
	}
}

// A request whose Host is not known goes out as before, and the log says so
// once.
func TestUnknownHostIsLogged(t *testing.T) {
	logs := liveLogs(t)
	target, tr := hostEcho(t).URL, startProxy(t)
	c := dialProxy(t, tr, "")
	br := bufio.NewReader(c)
	get := "GET " + target + "/ HTTP/1.1\r\nHost: admin.test\r\n\r\n"
	if code, got := sendOn(t, c, br, get); code != 200 || got != "admin.test" {
		t.Fatalf("answered %d and the target got Host %q, want admin.test", code, got)
	}
	tr.proxy.Addons[0].(*sink).clients.Range(func(_, r any) bool {
		r.(*clientReader).hosts.feed([]byte("not a request\n"))
		return true
	})
	for range 3 {
		if code, got := sendOn(t, c, br, get); code != 200 || got != target[7:] {
			t.Errorf("answered %d and the target got Host %q, want %s", code, got, target[7:])
		}
	}
	if n := strings.Count(logs.String(), "could not be read"); n != 1 {
		t.Errorf("logged %d times, want once:\n%s", n, logs)
	}
}

// Requests to Anthropic are not checked against the scope, so a Host must not
// lead them to another site behind the same address.
func TestPlainHTTPHostNotSentToAnthropic(t *testing.T) {
	target, tr := hostEcho(t).URL, startProxy(t)
	addr := strings.TrimPrefix(target, "http://")
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{addr}, Dir: filepath.Join(t.TempDir(), "traffic-anthropic"), Key: []byte("k")}); err != nil {
		t.Fatal(err)
	}
	c := dialProxy(t, tr, "")
	if code, got := sendOn(t, c, bufio.NewReader(c), "GET "+target+"/ HTTP/1.1\r\nHost: outside.test\r\n\r\n"); code != 200 || got != addr {
		t.Errorf("answered %d and the target got Host %q, want %q", code, got, addr)
	}
}

// Replay sends an edited request to the host of its URL with the Host it is
// given, and returns the exchange that holds both.
func TestReplaySendsTheGivenHost(t *testing.T) {
	target, tr := hostEcho(t).URL, startProxy(t)
	for _, path := range []string{"", "/a%2Fb//c?x=http://y/&z", "?q"} {
		res, err := tr.Replay(t.Context(), ReplayRequest{Method: "GET", URL: target + path, Headers: []ReplayHeader{{Name: "host", Value: "admin.test:81"}}})
		if err != nil || res.Status != 200 || !strings.HasSuffix(res.Raw, "\nadmin.test:81") {
			t.Fatalf("replay of %q = %+v, %v", path, res, err)
		}
		rows := pageAll(t, tr, PageQuery{RespMin: -1, RespMax: -1})
		want := target + "/" + strings.TrimPrefix(path, "/")
		if rows[0].URL != want || rows[0].Host != "127.0.0.1" {
			t.Errorf("replay of %q recorded as %s under %s, want %s", path, rows[0].URL, rows[0].Host, want)
		}
		if req, _, err := tr.Get(res.ExchangeID); err != nil || res.ExchangeID != rows[0].ID || !strings.Contains(req, "\nHost: admin.test:81\n") {
			t.Errorf("replay of %q returned exchange %q, %v, want %s:\n%s", path, res.ExchangeID, err, rows[0].ID, req)
		}
	}
	// go-mitmproxy streams a body of this size instead of holding it.
	res, err := tr.Replay(t.Context(), ReplayRequest{Method: "POST", URL: target, Body: make([]byte, 6<<20), Headers: []ReplayHeader{{Name: "Host", Value: "admin.test"}}})
	if err != nil || res.Status != 200 || !strings.HasSuffix(res.Raw, "\nadmin.test") {
		t.Errorf("replay of a large body = %+v, %v", res, err)
	}
	for _, host := range []string{"", "a b", "bücher.test"} {
		if _, err := tr.Replay(t.Context(), ReplayRequest{Method: "GET", URL: target, Headers: []ReplayHeader{{Name: "Host", Value: host}}}); err == nil || !strings.Contains(err.Error(), "not a valid Host header") {
			t.Errorf("Host %q: %v, want it refused", host, err)
		}
	}
}

// A name outside ASCII reaches the proxy in the form DNS has, also when the
// replay sends another Host.
func TestReplayWithHostEncodesTheName(t *testing.T) {
	tr, fa := startTaggedProxy(t)
	tr.SetScope(scopeOf("in-scope.test"))
	tr.SetEgressPolicy(EgressBlock, nil)
	res, err := tr.Replay(t.Context(), ReplayRequest{Method: "GET", URL: "http://bücher.test/", Headers: []ReplayHeader{{"Host", "vhost.test"}}})
	if err != nil || res.Status != http.StatusForbidden {
		t.Fatalf("status %d, %v; want the egress policy to answer", res.Status, err)
	}
	if got := fmt.Sprint(fa.wait(t, audit.EventAlert, 1)[0].Attrs); !strings.Contains(got, "xn--bcher-kva.test") {
		t.Errorf("proxy was not asked for xn--bcher-kva.test: %s", got)
	}
}
