package traffic

import (
	"bufio"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

var testTagKey = []byte("0123456789abcdef0123456789abcdef")

func startTaggedProxy(t *testing.T) (*Traffic, *fakeAuditor) {
	t.Helper()
	tr := startProxy(t)
	tr.SetTagKey(testTagKey)
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	return tr, fa
}

func clientVia(t *testing.T, proxy string) *http.Client {
	t.Helper()
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test target and proxy CA
	}}
}

func taggedClient(t *testing.T, tr *Traffic, label string) *http.Client {
	t.Helper()
	addr, err := tr.TaggedProxyAddr(label)
	if err != nil {
		t.Fatal(err)
	}
	return clientVia(t, addr)
}

func get(t *testing.T, c *http.Client, u string) int {
	t.Helper()
	res, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

func pageAll(t *testing.T, tr *Traffic, q PageQuery) []ExchangeMeta {
	t.Helper()
	q.RespMin, q.RespMax = -1, -1
	rows, _, err := tr.Page(t.Context(), q, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func wantClaimed(t *testing.T, attrs map[string]any, label string) {
	t.Helper()
	if attrs["artex.identity"] != label || attrs["artex.attribution.identity_source"] != "proxy_tag" ||
		attrs["artex.attribution.identity_trust"] != "claimed" {
		t.Errorf("identity attrs = %v, want claimed %q", attrs, label)
	}
	if attrs["client.address"] != "127.0.0.1" || attrs["artex.attribution.client_address_trust"] != "server" {
		t.Errorf("client attrs = %v", attrs)
	}
}

// Two HTTPS requests over one CONNECT tunnel both carry the tag the CONNECT
// sent, on their rows and their audit events.
func TestTagAttributesHTTPSThroughConnect(t *testing.T) {
	var seen sync.Map
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			seen.Store(v, true)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr, fa := startTaggedProxy(t)
	c := taggedClient(t, tr, "chat/7f3a")
	get(t, c, target.URL+"/one")
	get(t, c, target.URL+"/two")

	for _, ev := range fa.wait(t, audit.EventHTTP, 2) {
		wantClaimed(t, ev.Attrs, "chat/7f3a")
	}
	rows := pageAll(t, tr, PageQuery{Identity: "chat/"})
	if len(rows) != 2 {
		t.Fatalf("%d rows tagged chat/, want 2", len(rows))
	}
	for _, m := range rows {
		if m.Identity != "chat/7f3a" || m.TagValid == nil || !*m.TagValid || m.ClientAddr != "127.0.0.1" {
			t.Errorf("row attribution = %+v", m.Attribution)
		}
	}
	seen.Range(func(k, _ any) bool {
		t.Errorf("target received Proxy-Authorization %v", k)
		return true
	})
}

// Plain HTTP carries the tag on every request; the header never reaches the
// target.
func TestTagAttributesPlainHTTP(t *testing.T) {
	var leaked sync.Map
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			leaked.Store(v, true)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr, fa := startTaggedProxy(t)
	get(t, taggedClient(t, tr, "ops/alice"), target.URL+"/a")
	get(t, proxyClient(t, tr), target.URL+"/b")

	evs := fa.wait(t, audit.EventHTTP, 2)
	byPath := map[string]map[string]any{}
	for _, ev := range evs {
		byPath[ev.Attrs["url.template"].(string)] = ev.Attrs
	}
	wantClaimed(t, byPath["/a"], "ops/alice")
	if _, ok := byPath["/b"]["artex.identity"]; ok || byPath["/b"]["artex.attribution.identity_trust"] != "none" {
		t.Errorf("untagged event attrs = %v", byPath["/b"])
	}
	rows := pageAll(t, tr, PageQuery{Tag: TagFilterValid})
	if len(rows) != 1 || rows[0].Identity != "ops/alice" {
		t.Fatalf("valid-tag rows = %+v", rows)
	}
	if req, _, err := tr.Get(rows[0].ID); err != nil || strings.Contains(strings.ToLower(req), "proxy-authorization") {
		t.Errorf("recorded request keeps the tag: %q, %v", req, err)
	}
	if rows := pageAll(t, tr, PageQuery{Tag: TagFilterUntagged}); len(rows) != 1 || rows[0].TagValid != nil || rows[0].ClientAddr != "127.0.0.1" {
		t.Errorf("untagged rows = %+v", rows)
	}
	leaked.Range(func(k, _ any) bool {
		t.Errorf("target received Proxy-Authorization %v", k)
		return true
	})
}

// echoTunnel sends something other than TLS or HTTP through a tunnel to the echo
// server at target.
func echoTunnel(t *testing.T, proxyURL, target string) {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	auth := ""
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)) + "\r\n"
	}
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n%s\r\n", target, auth)
	br := bufio.NewReader(c)
	if res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", res, err)
	}
	_, _ = io.WriteString(c, "SSH-2.0-x\r\n")
	if line, err := br.ReadString('\n'); err != nil {
		t.Fatalf("got %q, %v", line, err)
	}
}

// A tunnel copied unrecorded reports its CONNECT's tag on the tunnel event.
func TestTagAttributesTunnel(t *testing.T) {
	target := serveConns(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	tr, fa := startTaggedProxy(t)
	addr, err := tr.TaggedProxyAddr("chat/tunnel")
	if err != nil {
		t.Fatal(err)
	}
	echoTunnel(t, addr, target)

	wantClaimed(t, fa.wait(t, audit.EventTunnel, 1)[0].Attrs, "chat/tunnel")
}

// A tag whose MAC does not verify is recorded as invalid, with no identity
// on its audit event.
func TestTagInvalidMAC(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr, fa := startTaggedProxy(t)
	other, err := MintProxyTag([]byte("another key, another install...."), "chat/forged")
	if err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "http", User: url.UserPassword("chat/forged", other), Host: tr.Addr()}
	get(t, clientVia(t, u.String()), target.URL+"/x")

	ev := fa.wait(t, audit.EventHTTP, 1)[0]
	if _, ok := ev.Attrs["artex.identity"]; ok || ev.Attrs["artex.attribution.identity_source"] != "proxy_tag_invalid" ||
		ev.Attrs["artex.attribution.identity_trust"] != "none" {
		t.Errorf("invalid tag event attrs = %v", ev.Attrs)
	}
	rows := pageAll(t, tr, PageQuery{Tag: TagFilterInvalid})
	if len(rows) != 1 || rows[0].Identity != "chat/forged" || rows[0].TagValid == nil || *rows[0].TagValid {
		t.Errorf("invalid-tag rows = %+v", rows)
	}
}

func rawConnect(t *testing.T, addr, auth string) int {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := "CONNECT unreachable.invalid:443 HTTP/1.1\r\nHost: unreachable.invalid:443\r\n"
	if auth != "" {
		req += "Proxy-Authorization: " + auth + "\r\n"
	}
	if _, err := c.Write([]byte(req + "\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// With tags required, a CONNECT or plain-HTTP request without a valid tag
// gets 407, loopback included, and a tagged one goes through.
func TestRequireTagAnswers407(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr, _ := startTaggedProxy(t)
	tr.SetRequireTag(true)
	mac, _ := MintProxyTag(testTagKey, "chat/ok")

	if got := rawConnect(t, tr.Addr(), ""); got != http.StatusProxyAuthRequired {
		t.Errorf("untagged CONNECT: %d, want 407", got)
	}
	if got := rawConnect(t, tr.Addr(), basicAuth("chat/ok", "AAAAAAAAAAAAAAAAAAAAAA")); got != http.StatusProxyAuthRequired {
		t.Errorf("CONNECT with a bad MAC: %d, want 407", got)
	}
	if got := rawConnect(t, tr.Addr(), basicAuth("chat/ok", mac)); got == http.StatusProxyAuthRequired {
		t.Error("tagged CONNECT got 407")
	}
	if got := get(t, proxyClient(t, tr), target.URL); got != http.StatusProxyAuthRequired {
		t.Errorf("untagged plain HTTP: %d, want 407", got)
	}
	if got := get(t, taggedClient(t, tr, "chat/ok"), target.URL); got != http.StatusOK {
		t.Errorf("tagged plain HTTP: %d, want 200", got)
	}
	if got := get(t, clientVia(t, tr.InternalProxyAddr(TagReplay)), target.URL); got != http.StatusOK {
		t.Errorf("ARTEX's own client: %d, want 200", got)
	}
}

// A client beyond loopback sends the ARTEX_PROXY_AUTH password after the MAC.
func TestTagWithProxyAuth(t *testing.T) {
	t.Parallel()
	tr := &Traffic{addr: "10.0.0.5:8788"}
	tr.SetProxyAuth("artex", "s3cret")
	tr.SetTagKey(testTagKey)
	addr, err := tr.TaggedProxyAddr("chat/remote")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	mac, _ := MintProxyTag(testTagKey, "chat/remote")
	if pass, _ := u.User.Password(); u.User.Username() != "chat/remote" || pass != mac+".s3cret" {
		t.Errorf("TaggedProxyAddr = %q, want the label with MAC.password", addr)
	}

	req := func(remote, auth string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "http://target.example/", nil)
		r.RemoteAddr = remote
		r.Header.Set("Proxy-Authorization", auth)
		return r
	}
	for _, tc := range []struct {
		name, remote, auth string
		require, want      bool
	}{
		{"credentials", "192.0.2.7:1", basicAuth("artex", "s3cret"), false, true},
		{"tag and password", "192.0.2.7:1", basicAuth("chat/remote", mac+".s3cret"), false, true},
		{"tag without password", "192.0.2.7:1", basicAuth("chat/remote", mac), false, false},
		{"tag and wrong password", "192.0.2.7:1", basicAuth("chat/remote", mac+".nope"), false, false},
		{"bad MAC and password", "192.0.2.7:1", basicAuth("chat/remote", "x.s3cret"), false, true},
		{"credentials, tag required", "192.0.2.7:1", basicAuth("artex", "s3cret"), true, false},
		{"bad MAC, tag required", "192.0.2.7:1", basicAuth("chat/remote", "x.s3cret"), true, false},
		{"tag and password, tag required", "192.0.2.7:1", basicAuth("chat/remote", mac+".s3cret"), true, true},
		{"loopback tag, tag required", "127.0.0.1:1", basicAuth("chat/remote", mac), true, true},
	} {
		tr.SetRequireTag(tc.require)
		if ok, _ := tr.authorizeClient(nil, req(tc.remote, tc.auth)); ok != tc.want {
			t.Errorf("%s: admitted = %v, want %v", tc.name, ok, tc.want)
		}
	}
}

func TestMintProxyTag(t *testing.T) {
	t.Parallel()
	a, err := MintProxyTag(testTagKey, "chat/x")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := MintProxyTag(testTagKey, "chat/x"); a != b || len(a) != 22 {
		t.Errorf("MAC %q, again %q: want one stable 22-character MAC", a, b)
	}
	if b, _ := MintProxyTag(testTagKey, "chat/y"); a == b {
		t.Error("two labels share a MAC")
	}
	for _, bad := range []string{"", "Chat/x", "has space", strings.Repeat("a", 65), "a:b"} {
		if _, err := MintProxyTag(testTagKey, bad); err == nil {
			t.Errorf("label %q minted", bad)
		}
	}
	if _, err := MintProxyTag(nil, "chat/x"); err == nil {
		t.Error("minted without a key")
	}
	if _, err := (&Traffic{addr: "127.0.0.1:1"}).TaggedProxyAddr("chat/x"); err == nil {
		t.Error("TaggedProxyAddr without a key")
	}
}

// An index from before attribution gains the columns on open.
func TestAttributionColumnsMigrate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE exchanges (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT,
url TEXT, status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT);
INSERT INTO exchanges VALUES('old',1,'h','GET','/','http://h/',200,'',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	a, err := tr.ExchangeAttribution("old")
	if err != nil || a != (Attribution{}) {
		t.Errorf("old row attribution = %+v, %v", a, err)
	}
	if rows := pageAll(t, tr, PageQuery{Tag: TagFilterUntagged}); len(rows) != 1 {
		t.Errorf("untagged rows = %+v", rows)
	}
}
