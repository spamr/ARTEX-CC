package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type replayScopeStore struct {
	mockStore
	inScope map[string]bool
}

func (s *replayScopeStore) IsInScope(_ context.Context, _ int64, target string) (bool, string, string, error) {
	u, err := url.Parse(target)
	if err != nil || !s.inScope[u.Host] {
		return false, "target does not match any scope rule", "", nil
	}
	return true, "", u.Host, nil
}

func replayTarget(t *testing.T, name string, tls bool) (*httptest.Server, *[]string) {
	t.Helper()
	hits := &[]string{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits = append(*hits, r.Host+r.URL.Path)
		_, _ = io.WriteString(w, name)
	})
	s := httptest.NewUnstartedServer(h)
	if tls {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s, hits
}

func hostOfURL(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestTrafficReplaySchemeAndHost(t *testing.T) {
	plain, plainHits := replayTarget(t, "plain", false)
	secure, secureHits := replayTarget(t, "secure", true)
	other, otherHits := replayTarget(t, "other", false)
	outside, outsideHits := replayTarget(t, "outside", false)

	tr := startReplayProxy(t)
	insert := func(id string, recordedURL any, host, hostHeader string) {
		t.Helper()
		insertExchange(t, tr, id, recordedURL, "GET /a HTTP/1.1\n"+hostHeader+": "+host+"\n")
	}
	plainHost, secureHost, otherHost := hostOfURL(t, plain.URL), hostOfURL(t, secure.URL), hostOfURL(t, other.URL)
	insert("plain", plain.URL+"/a", plainHost, "Host")
	insert("secure", secure.URL+"/a", secureHost, "Host")
	insert("lower", plain.URL+"/a", plainHost, "host")
	insert("vhost", plain.URL+"/a", "admin.test", "Host")
	insert("vhost-odd", plain.URL+"/a", "admin.test/x", "Host")
	insert("vhost-outside", plain.URL+"/a", hostOfURL(t, outside.URL), "Host")
	insert("vhost-login", "http://user:p%40@"+plainHost+"/a", "admin.test", "Host")
	insert("outside", outside.URL+"/a", plainHost, "Host")
	insert("no-url", nil, plainHost, "Host")
	insert("no-scheme", "/a", secureHost, "Host")
	insertExchange(t, tr, "url-in-query", plain.URL+"/a?next="+outside.URL, "GET /a?next="+outside.URL+" HTTP/1.1\nHost: "+plainHost+"\n")

	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{"admin.test": true, "127.0.0.1": true, "127.0.0.1:443": true, plainHost: true, secureHost: true, otherHost: true}}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")

	type m = map[string]any
	for _, c := range []struct {
		name string
		in   m
		want string
		ok   bool
		hits *[]string
		hit  string
	}{
		{"plain http", m{"id": "plain"}, "plain", true, plainHits, plainHost + "/a"},
		{"https", m{"id": "secure"}, "secure", true, secureHits, secureHost + "/a"},
		{"URL in the query", m{"id": "url-in-query"}, "plain", true, plainHits, plainHost + "/a"},
		{"no scheme recorded, https target", m{"id": "no-scheme"}, "secure", true, secureHits, secureHost + "/a"},
		{"no URL recorded, http target", m{"id": "no-url"}, "https was assumed", false, nil, ""},
		{"no URL recorded, http modify_url", m{"id": "no-url", "modify_url": plain.URL + "/b"}, "plain", true, plainHits, plainHost + "/b"},
		{"another host in scope", m{"id": "plain", "modify_url": other.URL + "/b"}, "other", true, otherHits, otherHost + "/b"},
		{"another host, lower-case recorded header", m{"id": "lower", "modify_url": other.URL + "/b"}, "other", true, otherHits, otherHost + "/b"},
		{"another host, its own Host", m{"id": "plain", "modify_url": other.URL + "/b", "modify_headers": m{"Host": otherHost}}, "other", true, otherHits, otherHost + "/b"},
		{"another host out of scope", m{"id": "plain", "modify_url": outside.URL + "/b"}, "out of scope", false, nil, ""},
		{"Host set to another one", m{"id": "plain", "modify_headers": m{"Host": otherHost}}, "plain", true, plainHits, otherHost + "/a"},
		{"Host set to another one over https", m{"id": "secure", "modify_headers": m{"Host": otherHost}}, "differs from the URL host", false, nil, ""},
		{"Host set to another one with modify_url", m{"id": "plain", "modify_url": other.URL + "/b", "modify_headers": m{"host": plainHost}}, "other", true, otherHits, plainHost + "/b"},
		{"recorded with another Host", m{"id": "vhost"}, "plain", true, plainHits, "admin.test/a"},
		{"recorded with an out-of-scope host as Host", m{"id": "vhost-outside"}, "is out of scope", false, nil, ""},
		{"Host set out of scope", m{"id": "plain", "modify_headers": m{" host ": hostOfURL(t, outside.URL)}}, "is out of scope", false, nil, ""},
		{"Host set out of scope with modify_url", m{"id": "plain", "modify_url": other.URL + "/b", "modify_headers": m{"HOST": hostOfURL(t, outside.URL)}}, "is out of scope", false, nil, ""},
		{"Host set to one in scope with a path", m{"id": "plain", "modify_headers": m{"Host": "admin.test/x"}}, "not a valid Host", false, nil, ""},
		{"Host set to one in scope with a login", m{"id": "plain", "modify_headers": m{"Host": "x@admin.test"}}, "not a valid Host", false, nil, ""},
		{"recorded with an odd Host", m{"id": "vhost-odd"}, "not a valid Host", false, nil, ""},
		{"recorded with another Host, login in the URL", m{"id": "vhost-login"}, "plain", true, plainHits, "admin.test/a"},
		{"recorded with another Host, Host removed", m{"id": "vhost", "modify_headers": m{"Host": ""}}, "plain", true, plainHits, plainHost + "/a"},
		{"recorded with another Host, another path", m{"id": "vhost", "modify_url": plain.URL + "/b"}, "plain", true, plainHits, "admin.test/b"},
		{"recorded with another Host, another server", m{"id": "vhost", "modify_url": other.URL + "/b"}, "other", true, otherHits, otherHost + "/b"},
		{"recorded out of scope with an in-scope host as Host", m{"id": "outside"}, "out of scope", false, nil, ""},
		{"unknown id", m{"id": "nope"}, "not found in captured traffic", false, nil, ""},
	} {
		all := []*[]string{plainHits, secureHits, otherHits, outsideHits}
		for _, h := range all {
			*h = nil
		}
		in, _ := json.Marshal(c.in)
		r, err := tool.Run(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: error %v, %q; want %q", c.name, r.IsError, r.Content, c.want)
		}
		for _, h := range all {
			switch {
			case h == c.hits && (len(*h) != 1 || (*h)[0] != c.hit):
				t.Errorf("%s: target got %q, want one request to %s", c.name, *h, c.hit)
			case h != c.hits && len(*h) > 0:
				t.Errorf("%s: another host was contacted: %q", c.name, *h)
			}
		}
	}

	// Map order picked the one that was sent, so once is not enough.
	for _, headers := range []m{
		{"Host": plainHost, "Host ": hostOfURL(t, outside.URL)},
		{"Host": "", "\thost": hostOfURL(t, outside.URL)},
		{"Cookie": "sid=A", "cookie": "sid=B"},
	} {
		in, _ := json.Marshal(m{"id": "plain", "modify_headers": headers})
		for range 50 {
			*plainHits = nil
			if r, err := tool.Run(context.Background(), in); err != nil || !r.IsError || !strings.Contains(r.Content, "more than once") || len(*plainHits) > 0 {
				t.Fatalf("%s: %q, %v, target got %q", in, r.Content, err, *plainHits)
			}
		}
	}

	// The default port written out names the same host, which https insists on.
	insert("default-port", "https://127.0.0.1/a", "127.0.0.1", "Host")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"id":"default-port","modify_url":"https://127.0.0.1:443/b"}`))
	if err != nil || strings.Contains(r.Content, "blocked") || strings.Contains(r.Content, "differs") {
		t.Errorf("default port written out: %q, %v; want the request tried", r.Content, err)
	}

	_ = tr.Close()
	r, err = tool.Run(context.Background(), json.RawMessage(`{"id":"plain"}`))
	if err != nil || !r.IsError || !strings.Contains(r.Content, "closed") || strings.Contains(r.Content, "not found") {
		t.Errorf("closed index: %q, %v; want the database error", r.Content, err)
	}
}

// The start of a body must not go to the target as if it were the recorded one.
func TestTrafficReplayOfUnstoredBody(t *testing.T) {
	target, hits := replayTarget(t, "target", false)
	tr := startReplayProxy(t)
	insertExchange(t, tr, "cut", target.URL+"/a", "POST /a HTTP/1.1\nHost: "+hostOfURL(t, target.URL)+"\n")
	if _, err := tr.DB().Exec(`UPDATE exchanges SET req_len=3000000 WHERE id='cut'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET req_body=? WHERE id='cut'`, []byte("abc\n…[truncated] rest not stored, sha256:00 (len=3000000)")); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, nil, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"id":"cut"}`))
	if err != nil || !r.IsError || !strings.Contains(r.Content, "modify_body") || len(*hits) != 0 {
		t.Errorf("replay = %q, %v, target got %q", r.Content, err, *hits)
	}
	r, err = tool.Run(context.Background(), json.RawMessage(`{"id":"cut","modify_body":"whole"}`))
	if err != nil || r.IsError || len(*hits) != 1 {
		t.Errorf("replay with modify_body = %q, %v, target got %q", r.Content, err, *hits)
	}
}

// A replay without modify_body sends the body byte for byte as it was recorded,
// wherever it is kept, or nothing.
func TestTrafficReplaySendsTheWholeBody(t *testing.T) {
	var got [][]byte
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, b)
	}))
	defer target.Close()
	tr := startReplayProxy(t)
	dir := filepath.Dir(filepath.Dir(tr.CACertPath()))
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, nil, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tr.DB().Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	record := func(name, contentType, body string) string {
		t.Helper()
		if err := tr.RecordExternal(traffic.ExternalExchange{Method: "POST", URL: target.URL + "/" + name, RequestHeaders: map[string]string{"host": hostOfURL(t, target.URL), "content-type": contentType}, RequestBody: body}); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE exchange_bodies SET req_head=replace(req_head,'host: ','Host: ')`)
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, target.URL+"/"+name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	legacy := func(name, body string, size int) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, "h", name), 0o700); err != nil {
			t.Fatal(err)
		}
		raw := "POST /" + name + " HTTP/1.1\nHost: " + hostOfURL(t, target.URL) + "\n\n" + body
		if err := os.WriteFile(filepath.Join(dir, "h", name, "request.http"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO exchanges(id,ts,host,method,url,req_len,path) VALUES(?,1,'h','POST',?,?,?)`, name, target.URL+"/"+name, size, "h/"+name)
		return name
	}
	replay := func(name, id, modify, want, refused string) {
		t.Helper()
		got = nil
		in, _ := json.Marshal(map[string]any{"id": id})
		if modify != "" {
			in, _ = json.Marshal(map[string]any{"id": id, "modify_body": modify})
		}
		r, err := tool.Run(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if refused != "" {
			if !r.IsError || !strings.Contains(r.Content, refused) || !strings.Contains(r.Content, "modify_body") || len(got) != 0 {
				t.Errorf("%s: error %v, %.300q, %d requests sent; want an error with %q and none", name, r.IsError, r.Content, len(got), refused)
			}
			return
		}
		if r.IsError || len(got) != 1 || string(got[0]) != want {
			n := -1
			if len(got) > 0 {
				n = len(got[0])
			}
			t.Errorf("%s: error %v, %.300q, %d requests, the first with %d bytes; want the %d recorded ones", name, r.IsError, r.Content, len(got), n, len(want))
		}
	}

	const inline, limit = 256 << 10, 8 << 20
	text := func(n int) string { return strings.Repeat("é: a\r\n\r\n\n\n", n/10+1)[:n] }
	marks := "\n…[truncated] @blob sha256:" + strings.Repeat("0", 64) + " (len=300000)\n…[truncated] rest not stored, sha256:" + strings.Repeat("0", 64) + " (len=300000)"
	for _, c := range []struct{ name, contentType, body string }{
		{"empty", "text/plain", ""},
		{"small", "text/plain", "\n\na=1\r\n\r\n"},
		{"small-with-marks", "text/plain", "abc" + marks},
		{"inline", "text/plain", text(inline-len(marks)) + marks},
		{"stored", "text/plain", text(inline + 1)},
		{"stored-with-marks", "text/plain", text(inline) + marks},
		{"stored-binary", "application/octet-stream", strings.Repeat("\x00\xff\n\n", 100_000)},
		{"largest", "text/plain", text(limit)},
	} {
		replay(c.name, record(c.name, c.contentType, c.body), "", c.body, "")
	}
	replay("too large", record("too-large", "text/plain", text(limit+1)), "", "", "body is 8388609 bytes, over the 8388608-byte limit")

	imported := func(name, length, postData string) string {
		t.Helper()
		har := fmt.Sprintf(`{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-01-01T00:00:00Z","request":{"method":"POST","url":%q,"httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":%q}%s]%s},"response":{"status":200,"content":{}}}]}}`,
			target.URL+"/"+name, hostOfURL(t, target.URL), length, postData)
		if r, err := tr.ImportHAR([]byte(har), traffic.HARImportOptions{}); err != nil || r.Imported != 1 {
			t.Fatalf("%s: %+v, %v", name, r, err)
		}
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, target.URL+"/"+name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	length := func(v string) string { return `,{"name":"content-length","value":"` + v + `"}` }
	hello := `,"postData":{"mimeType":"text/plain","text":"hello"}`
	replay("HAR", imported("har", length("5"), hello), "", "hello", "")
	replay("HAR with an unreadable length", imported("har-odd", length("x"), hello), "", "hello", "")
	replay("HAR without a length", imported("har-none", "", ""), "", "", "")
	replay("HAR with length 0", imported("har-zero", length("0"), ""), "", "", "")
	left := imported("har-left-out", length("400000"), "")
	replay("HAR without its body", left, "", "", "the record has a body of 0 bytes, but its Content-Length is 400000")
	replay("HAR without its body, another given", left, "other", "other", "")
	replay("HAR with a part of its body", imported("har-part", length("9"), hello), "", "", "a body of 5 bytes, but its Content-Length is 9")
	lost := imported("lost", "", "")
	exec(`UPDATE exchange_bodies SET req_head=req_head||'[original request unavailable]'||char(10) WHERE id=?`, lost)
	replay("original request unavailable", lost, "", "", "the headers and body of the original request were not recorded")
	replay("marker in the body", record("marker", "text/plain", "a\n[original request unavailable]\n"), "", "a\n[original request unavailable]\n", "")

	small := text(300)
	replay("legacy", legacy("legacy", small, len(small)), "", small, "")
	replay("legacy, a preview", legacy("legacy-preview", small+marks, 300_000), "", "", "all 300000 bytes")
	replay("legacy, a preview longer than the body", legacy("legacy-longer", small+marks, 310), "", "", "all 310 bytes")
	replay("legacy, empty", legacy("legacy-gone", "", 0), "", "", "")
	if err := os.Remove(filepath.Join(dir, "h", "legacy-gone", "request.http")); err != nil {
		t.Fatal(err)
	}
	replay("legacy, no file", "legacy-gone", "", "", "no such file")

	// The req_len of a WebSocket counts its client's messages.
	for _, n := range []int{3, 300_000, limit + 1} {
		name := fmt.Sprintf("websocket-%d", n)
		id := record(name, "text/plain", "")
		exec(`UPDATE exchanges SET status=101, req_len=? WHERE id=?`, n, id)
		replay(name, id, "", "", "")
	}
	replay("legacy, body gone from the file", legacy("legacy-cut", "", 300), "", "", "all 300 bytes")

	id := record("no-preview", "text/plain", text(299_999))
	exec(`UPDATE exchange_bodies SET req_body=NULL WHERE id=?`, id)
	replay("stored, without a preview", id, "", text(299_999), "")

	// As an earlier version left a body that did not fit on the disk.
	id = record("start-only", "text/plain", text(300_000))
	exec(`UPDATE exchange_bodies SET req_blob=NULL WHERE id=?`, id)
	replay("only the start", id, "", "", "all 300000 bytes")

	for i, c := range []struct {
		name, refused string
		damage        func(path string) error
	}{
		{"file cut short", "all 300001 bytes", func(p string) error { return os.Truncate(p, 1000) }},
		{"file of zeros", "all 300002 bytes", func(p string) error { return os.WriteFile(p, make([]byte, 300_002), 0o600) }},
		{"no file", "does not exist", os.Remove},
	} {
		id := record(strings.ReplaceAll(c.name, " ", "-"), "text/plain", text(300_001+i))
		var hash string
		if err := tr.DB().QueryRow(`SELECT req_blob FROM exchange_bodies WHERE id=?`, id).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		f, _, err := tr.Blob(hash)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := c.damage(f.Name()); err != nil {
			t.Fatal(err)
		}
		replay(c.name, id, "", "", c.refused)
		replay(c.name+", modify_body", id, "mine", "mine", "")
	}
}

func TestTrafficReplayCredentialsStayWithTheirOrigin(t *testing.T) {
	var got http.Header
	h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() })
	target, other := httptest.NewServer(h), httptest.NewServer(h)
	defer target.Close()
	defer other.Close()
	secure := httptest.NewTLSServer(h)
	defer secure.Close()
	targetHost, otherHost, secureHost := hostOfURL(t, target.URL), hostOfURL(t, other.URL), hostOfURL(t, secure.URL)

	tr := startReplayProxy(t)
	creds := "Cookie: sid=A\nAuthorization: Bearer A\nProxy-Authorization: Basic A\nX-Api-Key: A\n"
	insertExchange(t, tr, "a", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+targetHost+"\n"+creds)
	insertExchange(t, tr, "no-scheme", nil, "GET /a HTTP/1.1\nHost: "+targetHost+"\n"+creds)
	insertExchange(t, tr, "plain-to-secure", "http://"+secureHost+"/a", "GET /a HTTP/1.1\nHost: "+secureHost+"\n"+creds)
	insertExchange(t, tr, "vhost", target.URL+"/a", "GET /a HTTP/1.1\nHost: admin.test\n"+creds)
	insertExchange(t, tr, "bare", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+targetHost+"\n")

	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{"admin.test": true, "ADMIN.test:80": true, targetHost: true, strings.Replace(targetHost, "127.0.0.1", "localhost", 1): true, otherHost: true, secureHost: true}}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")

	type m = map[string]any
	for _, c := range []struct {
		name                  string
		in                    m
		cookie, auth, dropped string
	}{
		{"as recorded", m{"id": "a"}, "sid=A", "Bearer A", ""},
		{"same origin", m{"id": "a", "modify_url": target.URL + "/b"}, "sid=A", "Bearer A", ""},
		{"same host, no scheme recorded", m{"id": "no-scheme", "modify_url": target.URL + "/b"}, "sid=A", "Bearer A", ""},
		{"another port", m{"id": "a", "modify_url": other.URL + "/b"}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another port, no scheme recorded", m{"id": "no-scheme", "modify_url": other.URL + "/b"}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another host name", m{"id": "a", "modify_url": strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/b"}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another scheme", m{"id": "plain-to-secure", "modify_url": secure.URL + "/b"}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another port, cookie set on purpose", m{"id": "a", "modify_url": other.URL + "/b", "modify_headers": m{"cookie": "sid=B"}}, "sid=B", "", "Authorization Proxy-Authorization"},
		{"another port, nothing recorded", m{"id": "bare", "modify_url": other.URL + "/b"}, "", "", ""},
		{"set in another case", m{"id": "a", "modify_headers": m{"cookie": "sid=B", "AUTHORIZATION": "Bearer B"}}, "sid=B", "Bearer B", ""},
		{"virtual host as recorded", m{"id": "vhost"}, "sid=A", "Bearer A", ""},
		{"virtual host, same origin", m{"id": "vhost", "modify_url": target.URL + "/b"}, "sid=A", "Bearer A", ""},
		{"virtual host, its own Host again", m{"id": "vhost", "modify_headers": m{"host": "ADMIN.test:80"}}, "sid=A", "Bearer A", ""},
		{"virtual host, Host removed", m{"id": "vhost", "modify_headers": m{"Host": ""}}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another virtual host", m{"id": "a", "modify_headers": m{"Host": "admin.test"}}, "", "", "Cookie Authorization Proxy-Authorization"},
		{"another virtual host, cookie set on purpose", m{"id": "a", "modify_headers": m{"Host": "admin.test", "Cookie": "sid=B"}}, "sid=B", "", "Authorization Proxy-Authorization"},
		{"removed in another case", m{"id": "a", "modify_headers": m{"cookie": "", "authorization": ""}}, "", "", ""},
	} {
		got = nil
		in, _ := json.Marshal(c.in)
		r, err := tool.Run(context.Background(), in)
		if err != nil || r.IsError {
			t.Errorf("%s: %q, %v", c.name, r.Content, err)
			continue
		}
		if cookie, auth := strings.Join(got["Cookie"], "|"), strings.Join(got["Authorization"], "|"); cookie != c.cookie || auth != c.auth {
			t.Errorf("%s: target got cookie %q and authorization %q, want %q and %q", c.name, cookie, auth, c.cookie, c.auth)
		}
		if c.name != "another port, nothing recorded" && got.Get("X-Api-Key") != "A" {
			t.Errorf("%s: X-Api-Key = %q, want it sent as recorded", c.name, got.Get("X-Api-Key"))
		}
		var out struct {
			Dropped []string `json:"dropped_headers"`
		}
		if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
			t.Fatal(err)
		}
		if dropped := strings.Join(out.Dropped, " "); dropped != c.dropped {
			t.Errorf("%s: dropped_headers = %q, want %q", c.name, dropped, c.dropped)
		}
	}
}

// The id a replay returns is one the other traffic tools take, and a replay
// without a recording says so.
func TestTrafficReplayReturnsItsExchange(t *testing.T) {
	requests := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 2 {
			_, _ = w.Write(make([]byte, 5<<20))
			return
		}
		_, _ = io.WriteString(w, "replayed answer")
	}))
	defer target.Close()
	host := hostOfURL(t, target.URL)
	tr := startReplayProxy(t)
	insertExchange(t, tr, "a", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+host+"\n")
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{host: true}}, 1, 1, nil)
	call := func(tool, in string) string {
		t.Helper()
		tl, _ := reg.Lookup(tool)
		r, err := tl.Run(context.Background(), json.RawMessage(in))
		if err != nil || r.IsError {
			t.Fatalf("%s: %q, %v", tool, r.Content, err)
		}
		return r.Content
	}
	replay := func() (out struct {
		ExchangeID  *string `json:"exchange_id"`
		NotRecorded *string `json:"not_recorded"`
		DataNote    string  `json:"data_note"`
	}) {
		t.Helper()
		if err := json.Unmarshal([]byte(call("traffic_replay", `{"id":"a"}`)), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	out := replay()
	if out.ExchangeID == nil || *out.ExchangeID == "a" || out.NotRecorded != nil {
		t.Fatalf("exchange_id %v, not_recorded %v; want the id of the new exchange", out.ExchangeID, out.NotRecorded)
	}
	if got := call("traffic_get", `{"id":"`+*out.ExchangeID+`"}`); !strings.Contains(got, "replayed answer") {
		t.Errorf("traffic_get %s = %s, want the replayed exchange", *out.ExchangeID, got)
	}
	if out = replay(); out.ExchangeID != nil || out.NotRecorded == nil || *out.NotRecorded != replayNotRecorded {
		t.Errorf("unrecorded replay: exchange_id %v, not_recorded %v", out.ExchangeID, out.NotRecorded)
	}
	if out.DataNote != dataNote("raw") {
		t.Errorf("data_note = %q", out.DataNote)
	}

	// An answer that cannot be shown was recorded all the same.
	tl, _ := reg.Lookup("traffic_replay")
	ctx := WithPageMask(context.Background(), func(context.Context) (*redact.Engine, error) { return nil, errors.New("database down") })
	r, err := tl.Run(ctx, json.RawMessage(`{"id":"a"}`))
	if _, rest, ok := strings.Cut(r.Content, "recorded as exchange "); err != nil || !r.IsError || !ok {
		t.Errorf("unmasked answer: %q, %v; want an error naming the exchange", r.Content, err)
	} else if id, _, _ := strings.Cut(rest, ","); !strings.Contains(call("traffic_get", `{"id":"`+id+`"}`), "replayed answer") {
		t.Errorf("unmasked answer: exchange %q is not the replay", id)
	}
}

// What a busy store has not recorded yet, an event stream or the rest of its
// events, is said to be late.
func TestTrafficReplayRecordingIsLate(t *testing.T) {
	more := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: x\n\n")
		w.(http.Flusher).Flush()
		<-more
		_, _ = io.WriteString(w, "data: y\n\n")
	}))
	defer target.Close()
	host := hostOfURL(t, target.URL)
	tr := startReplayProxy(t)
	insertExchange(t, tr, "a", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+host+"\n")
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{host: true}}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	busy, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	exec := func(q string) {
		if _, err := busy.ExecContext(context.Background(), q); err != nil {
			t.Error(err)
		}
	}
	const limit = 2 * time.Second
	replay := func() (content string, out struct {
		ExchangeID    string `json:"exchange_id"`
		EventsPending bool   `json:"events_pending"`
		NotRecorded   string `json:"not_recorded"`
		DurationMS    int64  `json:"duration_ms"`
	}) {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		r, err := tool.Run(ctx, json.RawMessage(`{"id":"a"}`))
		if err != nil || r.IsError {
			t.Errorf("replay: %q, %v", r.Content, err)
		} else if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
			t.Error(err)
		}
		return r.Content, out
	}

	recorded := make(chan struct{})
	go func() {
		defer close(recorded)
		defer close(more)
		for n := 0; n < 2 && !t.Failed(); time.Sleep(5 * time.Millisecond) {
			if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil {
				t.Error(err)
			}
		}
		exec(`BEGIN IMMEDIATE`)
	}()
	if content, out := replay(); out.ExchangeID == "" || !out.EventsPending || out.NotRecorded != "" {
		t.Errorf("late events: %s; want exchange_id and events_pending", content)
	}
	<-recorded
	if content, out := replay(); out.ExchangeID != "" || out.EventsPending || out.NotRecorded != replayRecordPending || out.DurationMS > limit.Milliseconds()*3/4 {
		t.Errorf("late stream: %s; want it called late, and duration_ms without the wait", content)
	}
	exec(`ROLLBACK`)
}

func startReplayProxy(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { _ = tr.Shutdown(context.Background()); _ = tr.Close() })
	waitForProxy(t, tr.Addr())
	return tr
}

func insertExchange(t *testing.T, tr *traffic.Traffic, id string, recordedURL any, reqHead string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES(?,1,'127.0.0.1','GET','/a',?,200,'',0,0,'')`, id, recordedURL); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES(?,?,'HTTP 200')`, id, reqHead); err != nil {
		t.Fatal(err)
	}
}

func waitForProxy(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if res, err := http.Get("http://" + addr + "/"); err == nil {
			_ = res.Body.Close()
			return
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func TestDeleteHeaderTrimsNames(t *testing.T) {
	if out, twice := trimHeaderNames(map[string]string{"Host ": "a", "\tHOST": "b", "Hosts": "c"}); twice == "" || out != nil {
		t.Errorf("duplicate names: left %q, twice %q", out, twice)
	}
	out, twice := trimHeaderNames(map[string]string{" Host ": "a", "Hosts": "c"})
	if twice != "" || len(out) != 2 || out["Host"] != "a" || out["Hosts"] != "c" {
		t.Errorf("trimmed names: left %q, twice %q", out, twice)
	}
}
