package traffic

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
)

func openFixtureLog(t *testing.T) (*audit.Log, string) {
	t.Helper()
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:       dir,
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log, filepath.Join(dir, "target.jsonl")
}

// portReplacements maps a test server's host:port and server.port to a fixed
// port, so fixtures do not depend on the port the test happened to get.
func portReplacements(hostport, fixed string) []string {
	_, port, _ := net.SplitHostPort(hostport)
	return []string{
		hostport, "127.0.0.1:" + fixed,
		`"server.port":` + port + `,`, `"server.port":` + fixed + `,`,
		`"server.port":` + port + `}`, `"server.port":` + fixed + `}`,
	}
}

func TestHTTPEventsMatchSchema(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("missing"))
			return
		}
		_, _ = w.Write([]byte("hello"))
	}))
	t.Cleanup(target.Close)
	u, _ := url.Parse(target.URL)
	tr := startProxy(t)
	log, path := openFixtureLog(t)
	tr.SetAudit(log)
	client := proxyClient(t, tr)

	req, _ := http.NewRequest(http.MethodGet, target.URL+"/index.html", nil)
	req.Header.Set("User-Agent", "audit-fixture/1")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	schematest.ReadLines(t, path, 1)

	req, _ = http.NewRequest(http.MethodPost, target.URL+"/api/users/12345?token=s3cret", strings.NewReader(`{"name":"x"}`))
	req.Header.Set("User-Agent", "audit-fixture/1")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	schematest.ReadLines(t, path, 2)

	tr.SetTagKey(testTagKey)
	req, _ = http.NewRequest(http.MethodGet, target.URL+"/tagged", nil)
	req.Header.Set("User-Agent", "audit-fixture/1")
	res, err = taggedClient(t, tr, "chat/fixture").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	lines := schematest.ReadLines(t, path, 3)
	schematest.Check(t, audit.EventHTTP, lines, portReplacements(u.Host, "8080")...)
}

func TestTunnelEventsMatchSchema(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	u, _ := url.Parse(target.URL)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()

	tr := startProxy(t)
	log, path := openFixtureLog(t)
	tr.SetAudit(log)
	tr.pass.Store("127.0.0.1", time.Now().Add(time.Minute))
	client := proxyClient(t, tr)

	res, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	schematest.ReadLines(t, path, 1)

	if res, err := client.Get("https://" + closed + "/"); err == nil {
		res.Body.Close()
		t.Fatal("request to a closed port succeeded")
	}

	lines := schematest.ReadLines(t, path, 2)

	if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	res, err = proxyClient(t, tr).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	lines = append(lines, schematest.ReadLines(t, filepath.Join(filepath.Dir(path), "anthropic.jsonl"), 1)...)

	raw := serveConns(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	if err := tr.SetAnthropic(AnthropicConfig{}); err != nil {
		t.Fatal(err)
	}
	tr.pass.Clear()
	c, br := openConnect(t, tr, raw)
	_, _ = io.WriteString(c, "SSH-2.0-x\r\n")
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	c.Close()
	lines = append(lines, schematest.ReadLines(t, path, 3)[2])

	replace := append(portReplacements(u.Host, "8443"), portReplacements(closed, "9443")...)
	replace = append(replace, portReplacements(raw, "22")...)
	schematest.Check(t, audit.EventTunnel, lines, replace...)
}

func TestTCPEventsMatchSchema(t *testing.T) {
	target := echoServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()

	tr := openTestTraffic(t)
	tr.SetTagKey(testTagKey)
	log, path := openFixtureLog(t)
	tr.SetAudit(log)
	tr.SetScope(scopeOf("127.0.0.1"))
	proxy := startSOCKS5(t, tr, SOCKS5Config{MaxBytesPerDir: 4})

	mac, _ := MintProxyTag(testTagKey, "chat/fixture")
	c, _ := socksConnect(t, proxy, target, "chat/fixture", mac)
	echo(t, c, "ping")
	c.Close()
	schematest.ReadLines(t, path, 1)

	c, _ = socksConnect(t, proxy, target, "", "")
	echo(t, c, "truncated")
	c.Close()
	schematest.ReadLines(t, path, 2)

	if _, rep := socksConnect(t, proxy, closed, "", ""); rep == socks5RepSuccess {
		t.Fatal("CONNECT to a closed port succeeded")
	}

	lines := schematest.ReadLines(t, path, 3)
	replace := append(portReplacements(target, "7000"), portReplacements(closed, "7001")...)
	schematest.Check(t, audit.EventTCP, lines, replace...)
}
