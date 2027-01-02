package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// refusedAddr returns an address that refuses connections until t ends. An
// outgoing connection keeps its port, or a parallel test could listen on it.
func refusedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}

func openTestTraffic(t *testing.T) *Traffic {
	t.Helper()
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func seedExchange(t *testing.T, tr *Traffic, id, host, method, tmpl, rawURL string, status int, ct string, reqLen, respLen int, reqHead string, reqBody []byte, respHead string, respBody []byte) {
	t.Helper()
	seedExchangeAt(t, tr, id, host, method, tmpl, rawURL, status, ct, reqLen, respLen, reqHead, reqBody, respHead, respBody, time.Now().Unix())
}

func seedExchangeAt(t *testing.T, tr *Traffic, id, host, method, tmpl, rawURL string, status int, ct string, reqLen, respLen int, reqHead string, reqBody []byte, respHead string, respBody []byte, ts int64) {
	t.Helper()
	db := tr.DB()
	_, err := db.Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, ts, host, method, tmpl, rawURL, status, ct, reqLen, respLen, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(
		`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
		VALUES(?,?,?,?,?)`,
		id, reqHead, reqBody, respHead, respBody)
	if err != nil {
		t.Fatal(err)
	}
}

func TestTrafficStoreRoundtrip(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)

	seedExchange(t, tr,
		"test-0001", "example.com", "GET", "/api/{id}", "https://example.com/api/123",
		200, "application/json", 100, 500,
		"GET /api/123 HTTP/1.1\nHost: example.com\n", []byte(`{"q":"test"}`),
		"HTTP 200\nContent-Type: application/json\n", []byte(`{"result":"ok"}`))

	t.Run("Search", func(t *testing.T) {
		results, err := tr.Search("example.com", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 1 {
			t.Fatalf("got %d results, want 1", len(results))
		}
		if results[0].Host != "example.com" {
			t.Fatalf("got host %q, want %q", results[0].Host, "example.com")
		}
		if results[0].Method != "GET" {
			t.Fatalf("got method %q, want %q", results[0].Method, "GET")
		}
		if results[0].Status != 200 {
			t.Fatalf("got status %d, want 200", results[0].Status)
		}
	})

	t.Run("Count", func(t *testing.T) {
		n, err := tr.Count()
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("got count %d, want 1", n)
		}
	})

	t.Run("Get", func(t *testing.T) {
		req, resp, err := tr.Get("test-0001")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(req, "GET /api/123") {
			t.Fatalf("request missing expected content: %s", req)
		}
		if !strings.Contains(resp, "result") {
			t.Fatalf("response missing expected content: %s", resp)
		}
	})

	t.Run("Hosts", func(t *testing.T) {
		hosts, err := tr.Hosts()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range hosts {
			if h.Host == "example.com" {
				found = true
				if h.Count != 1 {
					t.Fatalf("got count %d for example.com, want 1", h.Count)
				}
			}
		}
		if !found {
			t.Fatal("example.com not found in hosts")
		}
	})
}

func TestTrafficSearchEmpty(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)

	results, err := tr.Search("nonexistent.invalid", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("got %d results, want 0", len(results))
	}
}

func TestTrafficGetNotFound(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)

	_, _, err := tr.Get("does-not-exist")
	if err == nil {
		t.Fatal("expected error for nonexistent exchange")
	}
}

func TestTrafficMeta(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	seedExchangeAt(t, tr,
		"meta-0001", "example.com", "POST", "/login", "https://example.com/login",
		302, "text/html", 10, 20,
		"POST /login HTTP/1.1\n", nil, "HTTP/1.1 302 Found\n", nil, 1700001200)

	m, err := tr.Meta("meta-0001")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "meta-0001" || m.TS != 1700001200 || m.Host != "example.com" || m.Method != "POST" ||
		m.URL != "https://example.com/login" || m.Status != 302 || m.ContentType != "text/html" || m.RespLen != 20 {
		t.Fatalf("Meta = %+v", m)
	}
	if _, err := tr.Meta("does-not-exist"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("Meta of unknown id: err = %v, want sql.ErrNoRows", err)
	}
}

func TestTrafficMultipleHosts(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)

	seedExchange(t, tr,
		"a-0001", "alpha.test", "GET", "/", "https://alpha.test/",
		200, "text/html", 0, 100,
		"GET / HTTP/1.1\nHost: alpha.test\n", nil,
		"HTTP 200\n", []byte("<html></html>"))

	seedExchange(t, tr,
		"b-0001", "beta.test", "POST", "/login", "https://beta.test/login",
		302, "text/html", 50, 0,
		"POST /login HTTP/1.1\nHost: beta.test\n", []byte("user=admin"),
		"HTTP 302\n", nil)

	seedExchange(t, tr,
		"b-0002", "beta.test", "GET", "/dashboard", "https://beta.test/dashboard",
		200, "text/html", 0, 200,
		"GET /dashboard HTTP/1.1\nHost: beta.test\n", nil,
		"HTTP 200\n", []byte("<html>dashboard</html>"))

	t.Run("CountTotal", func(t *testing.T) {
		n, err := tr.Count()
		if err != nil {
			t.Fatal(err)
		}
		if n != 3 {
			t.Fatalf("got count %d, want 3", n)
		}
	})

	t.Run("SearchByHost", func(t *testing.T) {
		results, err := tr.Search("beta.test", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 2 {
			t.Fatalf("got %d results for beta.test, want 2", len(results))
		}
	})

	t.Run("HostCounts", func(t *testing.T) {
		hosts, err := tr.Hosts()
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, h := range hosts {
			counts[h.Host] = h.Count
		}
		if counts["alpha.test"] != 1 {
			t.Fatalf("alpha.test count = %d, want 1", counts["alpha.test"])
		}
		if counts["beta.test"] != 2 {
			t.Fatalf("beta.test count = %d, want 2", counts["beta.test"])
		}
	})
}

func TestPatternsTopPaths(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	now := time.Now().Unix()
	for i := 0; i < 5; i++ {
		id := "tp-" + strings.Repeat("0", 3) + string(rune('1'+i))
		seedExchangeAt(t, tr, id, "example.com", "GET", "/api/users", "https://example.com/api/users", 200, "application/json", 0, 100, "", nil, "HTTP 200\n", nil, now-int64(i))
	}
	for i := 0; i < 2; i++ {
		id := "tp2-" + string(rune('1'+i))
		seedExchangeAt(t, tr, id, "example.com", "POST", "/api/login", "https://example.com/api/login", 200, "application/json", 50, 0, "", nil, "HTTP 200\n", nil, now-int64(i))
	}
	p, err := tr.Patterns("")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.TopPaths) == 0 {
		t.Fatal("expected at least one top path")
	}
	if p.TopPaths[0].Path != "/api/users" {
		t.Errorf("top path = %q, want /api/users", p.TopPaths[0].Path)
	}
	if p.TopPaths[0].Count != 5 {
		t.Errorf("top path count = %d, want 5", p.TopPaths[0].Count)
	}
}

func TestPatternsErrorHosts(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	now := time.Now().Unix()
	seedExchangeAt(t, tr, "e-01", "err.test", "GET", "/missing", "https://err.test/missing", 404, "text/html", 0, 100, "", nil, "HTTP 404\n", nil, now)
	seedExchangeAt(t, tr, "e-02", "err.test", "GET", "/broken", "https://err.test/broken", 500, "text/html", 0, 100, "", nil, "HTTP 500\n", nil, now)
	seedExchangeAt(t, tr, "e-03", "err.test", "GET", "/ok", "https://err.test/ok", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, now)
	seedExchangeAt(t, tr, "e-04", "clean.test", "GET", "/", "https://clean.test/", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, now)
	p, err := tr.Patterns("")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ErrorHosts) != 1 {
		t.Fatalf("got %d error hosts, want 1", len(p.ErrorHosts))
	}
	eh := p.ErrorHosts[0]
	if eh.Host != "err.test" {
		t.Errorf("error host = %q, want err.test", eh.Host)
	}
	if eh.Codes4x != 1 {
		t.Errorf("4xx count = %d, want 1", eh.Codes4x)
	}
	if eh.Codes5x != 1 {
		t.Errorf("5xx count = %d, want 1", eh.Codes5x)
	}
}

func TestPatternsNewEndpoints(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	seedExchangeAt(t, tr, "old-01", "app.test", "GET", "/old-path", "https://app.test/old-path", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, 1000)
	seedExchangeAt(t, tr, "old-02", "app.test", "GET", "/old-path", "https://app.test/old-path", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, 1100)
	seedExchangeAt(t, tr, "new-01", "app.test", "GET", "/new-endpoint", "https://app.test/new-endpoint", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, 2000)
	seedExchangeAt(t, tr, "new-02", "app.test", "GET", "/new-endpoint", "https://app.test/new-endpoint", 200, "text/html", 0, 100, "", nil, "HTTP 200\n", nil, 2010)
	for _, host := range []string{"", "app.test"} {
		p, err := tr.Patterns(host)
		if err != nil {
			t.Fatalf("host %q: %v", host, err)
		}
		found := false
		for _, ne := range p.NewEndpoints {
			if ne.Path == "/new-endpoint" {
				found = true
				if ne.Count != 2 {
					t.Errorf("host %q: new endpoint count = %d, want 2", host, ne.Count)
				}
			}
		}
		if !found {
			t.Errorf("host %q: /new-endpoint not found in new endpoints", host)
		}
	}
}

func TestPatternsEmpty(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	p, err := tr.Patterns("")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.TopPaths) != 0 {
		t.Errorf("expected no top paths, got %d", len(p.TopPaths))
	}
	if len(p.ErrorHosts) != 0 {
		t.Errorf("expected no error hosts, got %d", len(p.ErrorHosts))
	}
	if len(p.NewEndpoints) != 0 {
		t.Errorf("expected no new endpoints, got %d", len(p.NewEndpoints))
	}
}

func TestPageHostPortAndDefaultPort(t *testing.T) {
	tr := openTestTraffic(t)
	seedExchange(t, tr, "tls", "shop.example.com", "GET", "/login", "https://shop.example.com/login", 200, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "plain", "shop.example.com", "GET", "/plain", "http://shop.example.com/plain", 200, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "alt", "shop.example.com", "GET", "/alt", "http://shop.example.com:8443/alt", 200, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "v6", "2001:db8::1", "GET", "/admin", "https://[2001:db8::1]/admin", 200, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "ws", "chat.example.com", "GET", "/socket", "wss://chat.example.com/socket", 101, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "redir", "go.example.com", "GET", "/r", "http://go.example.com/r?next=http://go.example.com:8443/x", 302, "", 0, 0, "", nil, "", nil)
	seedExchange(t, tr, "caps", "Mixed.Example.com", "GET", "/", "https://Mixed.Example.com/", 200, "", 0, 0, "", nil, "", nil)

	for _, tc := range []struct {
		host string
		want []string
	}{
		{"shop.example.com:443", []string{"tls"}},
		{"https://shop.example.com:443/login", []string{"tls"}},
		{"https://shop.example.com/login", []string{"alt", "plain", "tls"}},
		{"shop.example.com:80", []string{"plain"}},
		{"shop.example.com:8443", []string{"alt"}},
		{"[2001:db8::1]:443", []string{"v6"}},
		{"chat.example.com:443", []string{"ws"}},
		{"go.example.com:8443", nil},
		{"go.example.com:80", []string{"redir"}},
		{"mixed.example.com:443", []string{"caps"}},
		{"https://MIXED.example.com/", []string{"caps"}},
		{"shop.example.com", []string{"alt", "plain", "tls"}},
	} {
		rows, _, err := tr.Page(t.Context(), PageQuery{Host: tc.host, RespMin: -1, RespMax: -1}, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.ID)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("Page(host=%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestHostDirSkipsStorePaths(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"_index", "_blobs", "_ca", "_delete_staging", "_INDEX", "database-id", "Database-ID", ".", ".."} {
		if _, ok := hostDir(root, name); ok {
			t.Fatalf("hostDir(%q) was accepted", name)
		}
	}
	dir, ok := hostDir(root, "api.example.com")
	if !ok || dir != filepath.Join(root, "api.example.com") {
		t.Fatalf("hostDir(api.example.com)=%q ok=%v", dir, ok)
	}
}

func TestDeleteHostsExactSkipsStoreDirs(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	host := "api.example.com"
	exDir := filepath.Join(dir, host, "GET", "1")
	if err := os.MkdirAll(exDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"1", 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/1"); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(dir, "_delete_staging", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(keep), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := tr.DeleteHostsExact([]string{host, "_index", "_blobs", "_ca", "_delete_staging", ".", ".."})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted=%d, want 1", n)
	}
	for _, path := range []string{
		filepath.Join(dir, "_index", "index.sqlite"),
		filepath.Join(dir, "_blobs"),
		filepath.Join(dir, "_ca"),
		keep,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("store path %s gone: %v", path, err)
		}
	}
	if _, err := os.Stat(exDir); !os.IsNotExist(err) {
		t.Fatalf("host tree still exists: %v", err)
	}
}

func TestGCBlobsRemovesOrphansAndLeavesSymlinkTargets(t *testing.T) {
	tr := openTestTraffic(t)
	sb := tr.spill(bytes.Repeat([]byte("a"), maxInlineBody+1), "text/plain")
	if sb.hash == "" {
		t.Fatal("body was not spilled")
	}
	outside := filepath.Join(t.TempDir(), "keep.bin")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(tr.dir, "_blobs", "sha256", "zz")); err != nil {
		t.Fatal(err)
	}
	if err := tr.gcBlobs(); err != nil {
		t.Fatal(err)
	}
	bucket := filepath.Join(tr.dir, "_blobs", "sha256", sb.hash[:2])
	if _, err := os.Stat(bucket); !os.IsNotExist(err) {
		t.Fatalf("orphan bucket survived: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("file behind symlink was touched: %v", err)
	}
}

func cites(ids ...string) CitedFunc {
	return func(context.Context) ([]string, error) { return ids, nil }
}

// A citation being recorded while its exchange is deleted must be refused.
func TestDeleteHostExceptHoldsOffCite(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	seedExchange(t, tr, "x", "api.example.com", "GET", "/", "https://api.example.com/", 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
	stream, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "api.example.com", Port: 22}, 0)
	if err != nil {
		t.Fatal(err)
	}
	cited := make(chan error, 2)
	if _, err := tr.DeleteHostExcept(t.Context(), "example.com", func(context.Context) ([]string, error) {
		for _, id := range []string{"x", stream} {
			go func() { cited <- tr.Cite(id, func() error { return nil }) }()
		}
		time.Sleep(100 * time.Millisecond)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-cited; !errors.Is(err, ErrNotRecorded) {
			t.Errorf("Cite = %v; want ErrNotRecorded for what was just deleted", err)
		}
	}
}

func TestDeleteHostExceptKeepsCitedTCPStreams(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	content := bytes.Repeat([]byte("x"), 100)
	ids := map[string]string{}
	for name, host := range map[string]string{"cited": "db.example.com", "drop": "db.example.com", "other host": "other.test"} {
		id, err := tr.RecordRawTCPStream(RawTCPCapture{Host: host, Port: 6379, S2CData: content}, 16)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	d, err := tr.DeleteHostExcept(t.Context(), "example.com", cites(ids["cited"], ids["other host"]))
	if want := (HostDeletion{TCPStreams: 1, KeptTCPStreams: 1}); err != nil || d != want {
		t.Fatalf("DeleteHostExcept = %+v, %v; want %+v", d, err, want)
	}
	assertRecorded(t, tr, true, ids["cited"], ids["other host"])
	assertRecorded(t, tr, false, ids["drop"])
	s, err := tr.GetRawTCPStream(ids["cited"])
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := tr.RawTCPRange(s, RawTCPServerToClient, 0, 0); err != nil || !bytes.Equal(got, content) {
		t.Errorf("cited content changed: %q, %v", got, err)
	}
}

func TestDeleteHostExceptKeepsListedExchanges(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	for _, e := range []struct{ id, host string }{
		{"keep-1", "api.example.com"},
		{"drop-1", "api.example.com"},
		{"drop-2", "cdn.example.com"},
		{"other-1", "other.test"},
	} {
		seedExchange(t, tr, e.id, e.host, "GET", "/", "https://"+e.host+"/", 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
	}

	d, err := tr.DeleteHostExcept(t.Context(), "example.com", cites("keep-1", "other-1"))
	if err != nil {
		t.Fatal(err)
	}
	if d.Exchanges != 2 || d.Kept != 1 {
		t.Fatalf("deleted, kept = %d, %d; want 2, 1", d.Exchanges, d.Kept)
	}
	for id, want := range map[string]bool{"keep-1": true, "drop-1": false, "drop-2": false, "other-1": true} {
		if got, err := tr.Exists(id); err != nil || got != want {
			t.Errorf("Exists(%s) = %v, %v; want %v", id, got, err, want)
		}
	}
}

func TestDeleteHostExceptTakesWildcardsLiterally(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		host string
		want HostDeletion
	}{
		{"web_1", HostDeletion{Exchanges: 1, Kept: 1, TCPStreams: 1, KeptTCPStreams: 1}},
		{"WEB_1", HostDeletion{Exchanges: 1, Kept: 1, TCPStreams: 1, KeptTCPStreams: 1}},
		{"%", HostDeletion{}},
		{"_", HostDeletion{Exchanges: 1, Kept: 1, TCPStreams: 1, KeptTCPStreams: 1}},
		{`\`, HostDeletion{}},
		{"\x00", HostDeletion{}},
		{"test\x00web", HostDeletion{}},
	} {
		tr := openTestTraffic(t)
		var keep []string
		for _, host := range []string{"web_1.test", "web-1.test", "webx1.test"} {
			for _, id := range []string{"cited-" + host, "drop-" + host} {
				seedExchange(t, tr, id, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
				stream, err := tr.RecordRawTCPStream(RawTCPCapture{Host: host, Port: 22}, 0)
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(id, "cited-") {
					keep = append(keep, id, stream)
				}
			}
		}
		if d, err := tr.DeleteHostExcept(t.Context(), tt.host, cites(keep...)); err != nil || d != tt.want {
			t.Errorf("DeleteHostExcept(%q) = %+v, %v; want %+v", tt.host, d, err, tt.want)
		}
	}
}

func TestFiltersTakeWildcardsLiterally(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	for _, host := range []string{"web_1.test", "web-1.test"} {
		for i := range constantMinInputs {
			seedExchange(t, tr, fmt.Sprint(host, i), host, "GET", "/"+host, fmt.Sprintf("http://%s/?q=%d", host, i), 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
		}
		execTest(t, tr, `UPDATE exchanges SET identity=host`)
		if _, err := tr.RecordRawTCPStream(RawTCPCapture{Host: host, Port: 22, Attribution: Attribution{Identity: host}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, f := range map[string]PageQuery{
		"host":     {Host: "web_1"},
		"path":     {Path: "web_1"},
		"identity": {Identity: "web_1"},
		"query":    {Query: "web_1"},
	} {
		f.RespMin, f.RespMax = -1, -1
		if _, total, err := tr.Page(t.Context(), f, 0, 10); err != nil || total != constantMinInputs {
			t.Errorf("%s: %d exchanges, %v; want %d", name, total, err, constantMinInputs)
		}
	}
	for name, f := range map[string]RawTCPFilter{"host": {Host: "web_1"}, "identity": {Identity: "web_1"}} {
		if n, err := tr.CountRawTCPStreams(f); err != nil || n != 1 {
			t.Errorf("%s: %d streams, %v; want 1", name, n, err)
		}
	}
	// SQLite reads a pattern only up to a NUL, so this one would match everything.
	for _, nul := range []string{"\x00", "\x00" + strings.Repeat("a", 2*likeTerm)} {
		for name, f := range map[string]PageQuery{"host": {Host: nul}, "path": {Path: nul}, "identity": {Identity: nul}, "query": {Query: nul}, "body": {Body: nul + "\x00\x00"}} {
			f.RespMin, f.RespMax = -1, -1
			if _, total, err := tr.Page(t.Context(), f, 0, 10); err != nil || total != 0 {
				t.Errorf("%s of %d characters with a NUL: %d exchanges, %v; want none", name, len(nul), total, err)
			}
		}
		for name, f := range map[string]RawTCPFilter{"host": {Host: nul}, "identity": {Identity: nul}} {
			if n, err := tr.CountRawTCPStreams(f); err != nil || n != 0 {
				t.Errorf("%s of %d characters with a NUL: %d streams, %v; want none", name, len(nul), n, err)
			}
		}
		if p, err := tr.Patterns(nul); err != nil || len(p.TopPaths) != 0 || len(p.ConstantRoutes) != 0 {
			t.Errorf("patterns of %d characters with a NUL: %+v, %v; want none", len(nul), p, err)
		}
	}
	p, err := tr.Patterns("web_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.TopPaths) != 1 || len(p.ConstantRoutes) != 1 {
		t.Errorf("patterns: top paths %+v, constant routes %+v; want one of each", p.TopPaths, p.ConstantRoutes)
	}
}

func TestPageByTime(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := range 4 {
		path, body := fmt.Sprintf("/%d", i), []byte([]string{"alpha", "beta"}[i%2])
		// Two in each second, 300 ms and 800 ms into it.
		if err := tr.insertExchange(noon.Add(time.Duration(i)*500*time.Millisecond+300*time.Millisecond), "app.test", "GET", path, "http://app.test"+path, 200, "text/html", 0, len(body),
			"GET "+path, storedBody{}, "HTTP 200", storedBody{inline: body, index: string(body)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		since, until string
		f            PageQuery
		want         string
	}{
		{"", "", PageQuery{}, "/3 /2 /1 /0"},
		{"2026-01-01T12:00:00Z", "", PageQuery{}, "/3 /2 /1 /0"},
		{"2026-01-01T12:00:01Z", "", PageQuery{}, "/3 /2"},
		{"2026-01-01T12:00:02Z", "", PageQuery{}, ""},
		{"", "2026-01-01T12:00:00Z", PageQuery{}, ""},
		{"", "2026-01-01T12:00:01Z", PageQuery{}, "/1 /0"},
		{"2026-01-01T12:00:00Z", "2026-01-01T12:00:01Z", PageQuery{}, "/1 /0"},
		{"2026-01-01T14:00:01+02:00", " 2026-01-01T07:00:02-05:00 ", PageQuery{}, "/3 /2"},
		// What was recorded within a second cannot be told apart.
		{"2026-01-01T12:00:00.999Z", "", PageQuery{}, "/3 /2 /1 /0"},
		{"", "2026-01-01T12:00:00.001Z", PageQuery{}, "/1 /0"},
		{"2026-01-01T12:00:01.2Z", "2026-01-01T12:00:01.3Z", PageQuery{}, "/3 /2"},
		{"2026-01-01T12:00:01Z", "", PageQuery{Body: "alpha"}, "/2"},
		{"", "2026-01-01T12:00:01Z", PageQuery{Query: "beta", Host: "app.test"}, "/1"},
		{"2026-01-01T12:00:00Z", "", PageQuery{Order: "asc"}, "/1 /0 /3 /2"},
	} {
		f := tt.f
		f.RespMin, f.RespMax = -1, -1
		var err error
		if f.Since, f.Until, err = ParseTimes(tt.since, tt.until); err != nil {
			t.Fatal(err)
		}
		var got []string
		total := 1
		for page := 0; page < total; page++ { // one to a page, so that ties must keep their order
			var rows []ExchangeMeta
			if rows, total, err = tr.Page(t.Context(), f, page, 1); err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				got = append(got, r.URLTemplate)
			}
		}
		if s := strings.Join(got, " "); s != tt.want || total != len(strings.Fields(tt.want)) {
			t.Errorf("since %q until %q %+v = %q of %d, want %q", tt.since, tt.until, tt.f, s, total, tt.want)
		}
	}
}

func TestParseTimes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ since, until, want string }{
		{"", " ", ""},
		{"2026-01-01T12:00:00Z", "2026-01-01T12:00:00.5Z", ""},
		{"yesterday", "", `since must be an RFC 3339 time such as 2026-01-31T15:04:05Z, got "yesterday"`},
		{"", "2026-01-01", `until must be an RFC 3339 time such as 2026-01-31T15:04:05Z, got "2026-01-01"`},
		{"2026-01-01T12:00:00 02:00", "", "since must be an RFC 3339 time"}, // a plus sign that a URL query made a space
		{"2026-01-01T12:00:00Z", "2026-01-01T12:00:00Z", "since must be before until"},
		{"2026-01-01T12:00:00Z", "2026-01-01T13:00:00+02:00", "since must be before until"},
		{"0001-01-01T00:00:00Z", "", "since is the zero time"},
		{"0001-01-01T00:00:00+00:00", "", "since is the zero time"},
		{"0001-01-01T00:00:00.000Z", "", "since is the zero time"},
		{"0000-12-31T19:00:00-05:00", "", "since is the zero time"},
		{"", "0001-01-01T00:00:00Z", "until is the zero time"},
		{"", "0001-01-01T05:00:00+05:00", "until is the zero time"},
		{"1970-01-01T00:00:00Z", "", ""},
	} {
		_, _, err := ParseTimes(tt.since, tt.until)
		if (err != nil) != (tt.want != "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("ParseTimes(%q, %q) = %v, want %q", tt.since, tt.until, err, tt.want)
		}
	}
}

func TestDeleteHostExceptRemovesLegacyTreeBesideKeptDBExchange(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	seedExchange(t, tr, "bound", "api.example.com", "GET", "/", "https://api.example.com/", 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
	rel := filepath.Join("api.example.com", "GET", "0001")
	if err := os.MkdirAll(filepath.Join(tr.dir, rel), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tr.dir, rel, "response.http"), []byte("HTTP 200\n\nold"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('old','1','api.example.com','GET','/','https://api.example.com/',200,'text/html',0,3,?)`, rel); err != nil {
		t.Fatal(err)
	}

	d, err := tr.DeleteHostExcept(t.Context(), "example.com", cites("bound"))
	if err != nil {
		t.Fatal(err)
	}
	if d.Exchanges != 1 || d.Kept != 1 {
		t.Fatalf("deleted, kept = %d, %d; want 1, 1", d.Exchanges, d.Kept)
	}
	if _, err := os.Stat(filepath.Join(tr.dir, "api.example.com")); !os.IsNotExist(err) {
		t.Fatalf("legacy tree survived: %v", err)
	}
	if ok, err := tr.Exists("bound"); err != nil || !ok {
		t.Fatalf("bound exchange gone: %v, %v", ok, err)
	}
}

func TestDeleteHostExceptKeepsLegacyTreeOfKeptExchange(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	rel := filepath.Join("api.example.com", "GET", "0001")
	if err := os.MkdirAll(filepath.Join(tr.dir, rel), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tr.dir, rel, "response.http"), []byte("HTTP 200\n\nproof"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('bound','1','api.example.com','GET','/','https://api.example.com/',200,'text/html',0,5,?)`, rel); err != nil {
		t.Fatal(err)
	}
	seedExchange(t, tr, "drop", "api.example.com", "GET", "/x", "https://api.example.com/x", 200, "text/html", 0, 2, "GET /x", nil, "HTTP 200", []byte("ok"))

	if _, err := tr.DeleteHostExcept(t.Context(), "example.com", cites("bound")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(tr.dir, rel, "response.http")); err != nil {
		t.Fatalf("kept legacy body removed: %v", err)
	}
}

func TestDeleteHostExceptManyKeptIDs(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	seedExchange(t, tr, "keep-1", "api.example.com", "GET", "/", "https://api.example.com/", 200, "text/html", 0, 2, "GET /", nil, "HTTP 200", []byte("ok"))
	seedExchange(t, tr, "drop-1", "api.example.com", "GET", "/x", "https://api.example.com/x", 200, "text/html", 0, 2, "GET /x", nil, "HTTP 200", []byte("ok"))
	keep := make([]string, 0, 40000)
	for i := range 39999 {
		keep = append(keep, fmt.Sprintf("gone-%d", i))
	}
	keep = append(keep, "keep-1")

	d, err := tr.DeleteHostExcept(t.Context(), "example.com", cites(keep...))
	if err != nil {
		t.Fatal(err)
	}
	if d.Exchanges != 1 || d.Kept != 1 {
		t.Fatalf("deleted, kept = %d, %d; want 1, 1", d.Exchanges, d.Kept)
	}
}
