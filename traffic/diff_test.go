package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
)

// diffCase is one exchange to record: req and resp are header lines.
type diffCase struct {
	method, url, req, body string
	host                   string // "" for that of url
	status                 int
	resp, answer           string
}

func recordDiff(t *testing.T, tr *Traffic, c diffCase) string {
	t.Helper()
	header := func(lines string) http.Header {
		h := http.Header{}
		for l := range strings.Lines(lines) {
			k, v, _ := strings.Cut(strings.Trim(l, "\n"), ": ")
			h.Add(k, v)
		}
		delete(h, "")
		return h
	}
	if c.method == "" {
		c.method = "GET"
	}
	if c.url == "" {
		c.url = "https://app.test/api/invoices/7?full=1"
	}
	if c.status == 0 {
		c.status = 200
	}
	c.status = max(c.status, 0)
	u, err := url.Parse(c.url)
	if err != nil {
		t.Fatal(err)
	}
	if c.host == "" {
		c.host = u.Host
	}
	id, _ := tr.writeViews(requestView{method: c.method, url: u, proto: "HTTP/1.1", header: header(c.req), rawHost: c.host, body: []byte(c.body)},
		responseView{status: c.status, header: header(c.resp), body: []byte(c.answer)}, nil)
	if id == "" {
		t.Fatal("not recorded")
	}
	return id
}

func diffOf(t *testing.T, tr *Traffic, a, b diffCase) *Diff {
	t.Helper()
	d, err := tr.Diff(context.Background(), recordDiff(t, tr, a), recordDiff(t, tr, b))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func zipped(s string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(s))
	_ = z.Close()
	return b.String()
}

func TestDiffRequests(t *testing.T) {
	tr := openTestTraffic(t)
	for _, c := range []struct {
		name                  string
		a, b                  diffCase
		requests, credentials string
		differs, login, same  []string
	}{
		{"another session", diffCase{req: "Cookie: sid=alice; theme=dark\nAccept: */*"}, diffCase{req: "Accept: */*\nCookie: theme=dark;sid=bob"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie sid"}, []string{"cookie theme"}},
		{"another token, the same cookie", diffCase{req: "Authorization: Bearer a\nCookie: sid=alice"}, diffCase{req: "Authorization: Bearer b\nCookie: sid=alice"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"header Authorization"}, []string{"cookie sid"}},
		{"no login", diffCase{req: "Cookie: sid=alice\nX-Csrf-Token: 1"}, diffCase{},
			RequestsSameButLogin, CredentialsOnlyBaseline, nil, []string{"header X-Csrf-Token (only in baseline)", "cookie sid (only in baseline)"}, nil},
		{"no login first", diffCase{}, diffCase{req: "X-Api-Key: k"},
			RequestsSameButLogin, CredentialsOnlyCompared, nil, []string{"header X-Api-Key (only in comparison)"}, nil},
		{"the same login", diffCase{req: "X-Session-Id: 1"}, diffCase{req: "X-Session-Id: 1"},
			RequestsSame, CredentialsSame, nil, nil, []string{"header X-Session-Id"}},
		{"no login at all", diffCase{req: "Accept-Encoding: gzip\nConnection: close"}, diffCase{req: "Accept-Encoding: br"},
			RequestsSame, CredentialsNone, nil, nil, nil},
		{"two cookies of one name", diffCase{req: "Cookie: sid=1; sid=2"}, diffCase{req: "Cookie: sid=1"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie sid"}, nil},
		{"everything else", diffCase{req: "User-Agent: a\nIdempotency-Key: 1\nX-User-Id: 1", body: "x"},
			diffCase{method: "POST", url: "http://app.test:81/api/invoices/8?full=2&page=1", req: "User-Agent: b\nIdempotency-Key: 2\nX-User-Id: 2", body: "y"},
			RequestsDifferent, CredentialsNone, []string{"method", "scheme", "host", "path", "query parameter full", "query parameter page (only in comparison)", "header Idempotency-Key", "header User-Agent", "header X-User-Id", "body"}, nil, nil},
		{"order of the query", diffCase{url: "https://app.test/?a=1&b=2"}, diffCase{url: "https://app.test/?b=2&a=1"},
			RequestsDifferent, CredentialsNone, []string{"order of the query parameters"}, nil, nil},
		{"a repeated parameter", diffCase{url: "https://app.test/?a=1&a=2"}, diffCase{url: "https://app.test/?a=2&a=1"},
			RequestsDifferent, CredentialsNone, []string{"query parameter a"}, nil, nil},
		{"a login taken out, another cookie changed", diffCase{req: "Cookie: sid=alice; _ga=1"}, diffCase{req: "Cookie: _ga=2; sid="},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie _ga", "cookie sid (only in baseline)"}, nil},
		{"emptied login", diffCase{req: "Cookie: sid=alice"}, diffCase{req: "Cookie: sid=\nAuthorization: "},
			RequestsSameButLogin, CredentialsOnlyBaseline, nil, []string{"cookie sid (only in baseline)"}, nil},
		{"values without a name", diffCase{url: "https://app.test/?ALICE", req: "Cookie: ALICE"}, diffCase{url: "https://app.test/?BOB", req: "Cookie: =BOB"},
			RequestsDifferent, CredentialsDifferent, []string{"query parameter (without a name)"}, []string{"cookie (without a name)"}, nil},
		{"the same login in the address", diffCase{url: "https://app.test/?Access_Token=A&x=1", req: "Cookie: _ga=1"}, diffCase{url: "https://app.test/?Access_Token=A&x=1", req: "Cookie: _ga=2"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie _ga"}, []string{"query parameter Access_Token"}},
		{"another login in the address", diffCase{url: "https://app.test/?token=A"}, diffCase{url: "https://app.test/?token=B"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"query parameter token"}, nil},
		{"login taken out of the address", diffCase{url: "https://app.test/?x=1&Private-Token=A", req: "Cookie: _ga=1"}, diffCase{url: "https://app.test/?x=1", req: "Cookie: _ga=1"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"query parameter Private-Token (only in baseline)"}, []string{"cookie _ga"}},
		{"login elsewhere in the query", diffCase{url: "https://app.test/?token=A&x=1&y=1"}, diffCase{url: "https://app.test/?x=1&y=1&token=B"}, RequestsSameButLogin, CredentialsDifferent, nil, []string{"query parameter token"}, nil},
		{"a token that is no login", diffCase{url: "https://app.test/?page_token=1&author=1"}, diffCase{url: "https://app.test/?page_token=2&author=2"},
			RequestsDifferent, CredentialsNone, []string{"query parameter author", "query parameter page_token"}, nil, nil},
		{"base64 without a name", diffCase{url: "https://app.test/?QUxJQ0VTRUNSRVQ=", req: "Cookie: QUxJQ0VTRUNSRQ=="}, diffCase{url: "https://app.test/?QkxJQ0VTRUNSRVQ=", req: "Cookie: QkxJQ0VTRUNSRQ=="},
			RequestsDifferent, CredentialsDifferent, []string{"query parameter (without a name)"}, []string{"cookie (without a name)"}, nil},
		{"no path", diffCase{url: "https://app.test"}, diffCase{url: "https://app.test/"}, RequestsSame, CredentialsNone, nil, nil, nil},
		{"login before the host", diffCase{url: "https://a:b@app.test/"}, diffCase{url: "https://c:d@app.test/"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"login in the address"}, nil},
		{"the same host", diffCase{url: "https://APP.test:443/"}, diffCase{url: "https://app.test/"}, RequestsSame, CredentialsNone, nil, nil, nil},
		{"the same host over HTTP", diffCase{url: "http://app.test:80/#a"}, diffCase{url: "http://app.test/#b"}, RequestsSame, CredentialsNone, nil, nil, nil},
		{"another Host header", diffCase{host: "a.test"}, diffCase{host: "b.test"}, RequestsDifferent, CredentialsNone, []string{"header Host"}, nil, nil},
		{"a header in one", diffCase{req: "X-A: 1"}, diffCase{}, RequestsDifferent, CredentialsNone, []string{"header X-A (only in baseline)"}, nil, nil},
		{"headers of the connection", diffCase{req: "Connection: a\nContent-Length: 0\nExpect: a\nKeep-Alive: a\nProxy-Connection: a\nSec-Websocket-Key: a\nTe: a\nTrailer: a\nTransfer-Encoding: a"}, diffCase{},
			RequestsSame, CredentialsNone, nil, nil, nil},
		{"every kind of login header", diffCase{req: "X-Xsrf: 1\nX-Jwt: 1\nX-Csrf: 1\nX-Cache-Key: 1"}, diffCase{req: "X-Xsrf: 2\nX-Jwt: 2\nX-Csrf: 2\nX-Cache-Key: 1"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"header X-Csrf", "header X-Jwt", "header X-Xsrf"}, nil},
		{"tokens that are no login", diffCase{req: "Cookie: sid=alice; page_token=1; resourceKey=1\nX-Continuation-Token: 1\nX-Resource-Key: 1\nX-Author-Id: 1"},
			diffCase{req: "Cookie: sid=bob; page_token=2\nX-Continuation-Token: 2\nX-Resource-Key: 1\nX-Author-Id: 2"},
			RequestsDifferent, CredentialsDifferent, []string{"header X-Author-Id", "header X-Continuation-Token", "cookie page_token", "cookie resourceKey (only in baseline)"}, []string{"cookie sid"}, []string{"header X-Resource-Key"}},
		{"tokens that are no login, alike", diffCase{req: "Cookie: page_token=1\nX-Resource-Key: 1"}, diffCase{req: "Cookie: page_token=1\nX-Resource-Key: 1"}, RequestsSame, CredentialsSame, nil, nil, []string{"header X-Resource-Key", "cookie page_token"}},
		{"an unknown token in both", diffCase{req: "Circle-Token: T\nIdempotency-Key: 1\nCookie: sid=alice; acme_key=K"}, diffCase{req: "Circle-Token: T\nIdempotency-Key: 1\nCookie: sid=bobby; acme_key=K"},
			RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie sid"}, []string{"header Circle-Token", "cookie acme_key"}},
		{"a token cookie that is a login", diffCase{req: "Cookie: Access_Token=1"}, diffCase{req: "Cookie: Access_Token=2"}, RequestsSameButLogin, CredentialsDifferent, nil, []string{"cookie Access_Token"}, nil},
		{"body of a request left out", diffCase{req: "Content-Length: 5"}, diffCase{body: "hello"}, RequestsUnknown, CredentialsNone, nil, nil, nil},
		{"escaped path", diffCase{url: "https://app.test/a%2Fb"}, diffCase{url: "https://app.test/a/b"},
			RequestsDifferent, CredentialsNone, []string{"path"}, nil, nil},
	} {
		d := diffOf(t, tr, c.a, c.b)
		if d.Requests != c.requests || d.Credentials != c.credentials || !slices.Equal(d.RequestDiffers, c.differs) || !slices.Equal(d.CredentialsDiffer, c.login) || !slices.Equal(d.CredentialsSame, c.same) || (d.Unknown != nil) != (c.requests == RequestsUnknown) {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

func TestDiffResponses(t *testing.T) {
	tr := openTestTraffic(t)
	const invoice = `{"id":7,"owner":"alice"}`
	js := "Content-Type: application/json"
	gz := js + "\nContent-Encoding: gzip"
	for _, c := range []struct {
		name    string
		a, b    diffCase
		bodies  string
		unknown string
	}{
		{"identical", diffCase{answer: invoice}, diffCase{answer: invoice}, BodiesIdentical, ""},
		{"one is compressed", diffCase{answer: invoice}, diffCase{resp: gz, answer: zipped(invoice)}, BodiesIdentical, ""},
		{"order and spaces", diffCase{resp: js, answer: invoice}, diffCase{answer: "\ufeff{ \"owner\":\"alice\",\n\"id\":7}"}, BodiesSameJSON, ""},
		{"another value", diffCase{answer: invoice}, diffCase{answer: `{"id":7,"owner":"bob"}`}, BodiesDifferent, ""},
		{"digits beyond a float", diffCase{answer: `{"id":9007199254740993}`}, diffCase{answer: `{"id":9007199254740992}`}, BodiesDifferent, ""},
		{"text that is not UTF-8", diffCase{answer: "\"\xff\""}, diffCase{answer: "\"\xfe\""}, BodiesDifferent, ""},
		{"more after the JSON", diffCase{answer: `{"a":1} x`}, diffCase{answer: `{"a":1} y`}, BodiesDifferent, "fields were not compared"},
		{"JSON after a prefix", diffCase{resp: js, answer: ")]}'\n{}"}, diffCase{resp: js, answer: ")]}'\n[]"}, BodiesDifferent, "fields were not compared"},
		{"a repeated key", diffCase{answer: `{"role":"admin","role":"user"}`}, diffCase{answer: `{"role":"user"}`}, BodiesDifferent, "fields were not compared"},
		{"a repeated key inside", diffCase{answer: `[{"a":{"b":":","b":":"}}]`}, diffCase{answer: `[{"a":{"b":":"}}]`}, BodiesDifferent, "fields were not compared"},
		{"half a character", diffCase{answer: `["\ud800"]`}, diffCase{answer: `["\udfff"]`}, BodiesDifferent, "fields were not compared"},
		{"second halves only", diffCase{answer: `["\udc00\udc00"]`}, diffCase{answer: `["\udc01\udc00"]`}, BodiesDifferent, "fields were not compared"},
		{"half a character before another", diffCase{answer: `["\ud800\u0041"]`}, diffCase{answer: `["\ud801\u0041"]`}, BodiesDifferent, "fields were not compared"},
		{"escaped characters", diffCase{answer: `["\ud83d\ude00\\\":","\\ud800"]`}, diffCase{answer: `["😀\\\u0022:", "\\ud800"]`}, BodiesSameJSON, ""},
		{"text", diffCase{answer: "<p>alice"}, diffCase{answer: "<p>bob"}, BodiesDifferent, ""},
		{"no body", diffCase{status: 302}, diffCase{status: 302}, BodiesEmpty, ""},
		{"a body and none", diffCase{answer: invoice}, diffCase{}, BodiesDifferent, ""},
		{"an error without a body", diffCase{answer: invoice}, diffCase{status: 500, resp: "Content-Length: 0"}, BodiesDifferent, ""},
		{"body left out", diffCase{resp: "Content-Length: 9"}, diffCase{resp: "Content-Length: 8"}, BodiesNotCompared, "does not have the body"},
		{"body left out of one", diffCase{resp: "Content-Length: 9"}, diffCase{answer: invoice}, BodiesNotCompared, "does not have the body"},
		{"no body, with a type", diffCase{resp: js + "\nContent-Length: 0"}, diffCase{status: 204, resp: js}, BodiesEmpty, ""},
		{"shorter than its length", diffCase{resp: "Content-Length: 99", answer: "abc"}, diffCase{resp: "Content-Length: 98", answer: "abc"}, BodiesNotCompared, "3 of the 99 bytes"},
		{"not encoded, whatever the header says", diffCase{resp: gz + "\nContent-Length: 999", answer: "abc"}, diffCase{resp: "Content-Length: 3", answer: "abc"}, BodiesIdentical, ""},
		{"empty, as an HTTP/2 redirect", diffCase{status: 302, resp: js + "\nTransfer-Encoding: chunked"}, diffCase{status: 302, resp: js}, BodiesEmpty, ""},
		{"HEAD", diffCase{method: "HEAD", resp: "Content-Length: 9"}, diffCase{method: "HEAD", resp: "Content-Length: 8"}, BodiesEmpty, ""},
		{"part of a body", diffCase{status: 206, answer: "abcd"}, diffCase{status: 206, answer: "abcd"}, BodiesNotCompared, "range request"},
		{"no answer", diffCase{status: -1}, diffCase{status: -1}, BodiesNotCompared, "no answer is recorded"},
		{"304", diffCase{answer: invoice}, diffCase{status: 304}, BodiesNotCompared, "the answer was 304"},
		{"304 twice", diffCase{status: 304}, diffCase{status: 304}, BodiesNotCompared, "the answer was 304"},
		{"event streams", diffCase{resp: "Content-Type: text/event-stream"}, diffCase{resp: "Content-Type: text/event-stream"}, BodiesNotCompared, "traffic_messages"},
		{"WebSocket", diffCase{status: 101}, diffCase{status: 101}, BodiesNotCompared, "traffic_messages"},
		{"cut", diffCase{resp: gz, answer: zipped(invoice)}, diffCase{resp: gz, answer: zipped(invoice)[:30]}, BodiesNotCompared, "damaged or cut"},
		{"cut in both", diffCase{resp: gz, answer: zipped(invoice)[:30]}, diffCase{resp: gz, answer: zipped(invoice)[:30]}, BodiesNotCompared, "damaged or cut"},
		{"stored decoded", diffCase{resp: gz, answer: invoice}, diffCase{resp: gz, answer: zipped(invoice)}, BodiesIdentical, ""},
		{"unknown encoding", diffCase{resp: "Content-Encoding: x\nContent-Encoding: gzip", answer: "\xff1"}, diffCase{resp: "Content-Encoding: gzip, x", answer: "\xff2"}, BodiesNotCompared, "not one that can be decoded"},
		{"two encodings", diffCase{resp: "Content-Encoding: gzip\nContent-Encoding: x", answer: zipped(invoice)}, diffCase{answer: invoice}, BodiesNotCompared, "not one that can be decoded"},
		{"the same bytes, one of them compressed", diffCase{resp: gz, answer: zipped(invoice)}, diffCase{answer: zipped(invoice)}, BodiesDifferent, ""},
		{"decoded to more than the limit", diffCase{resp: gz, answer: zipped(strings.Repeat(" ", maxDiffBody+1))}, diffCase{answer: "x"}, BodiesNotCompared, "5 MiB when decoded"},
		{"larger than the limit", diffCase{answer: strings.Repeat("a", maxDiffBody+1)}, diffCase{answer: strings.Repeat("a", maxDiffBody) + "b"}, BodiesNotCompared, "larger than 5 MiB"},
		{"larger than the limit and the same", diffCase{answer: strings.Repeat("a", maxDiffBody+1)}, diffCase{answer: strings.Repeat("a", maxDiffBody+1)}, BodiesIdentical, ""},
		{"JSON over its limit", diffCase{answer: "[" + strings.Repeat(" ", maxDiffJSON) + "1]"}, diffCase{answer: "[2]"}, BodiesDifferent, "fields were not compared"},
		{"JSON over its limit, second", diffCase{answer: "[2]"}, diffCase{answer: "[" + strings.Repeat(" ", maxDiffJSON) + "1]"}, BodiesDifferent, "fields were not compared"},
		{"text over the JSON limit", diffCase{answer: strings.Repeat("a", maxDiffJSON+1)}, diffCase{answer: "[2]"}, BodiesDifferent, ""},
	} {
		d := diffOf(t, tr, c.a, c.b)
		if d.Bodies != c.bodies || (c.unknown == "") != (len(d.Unknown) == 0) || !strings.Contains(strings.Join(d.Unknown, " "), c.unknown) {
			t.Errorf("%s: bodies %s, unknown %q", c.name, d.Bodies, d.Unknown)
		}
		if known := d.Bodies != BodiesNotCompared; known && d.Requests != RequestsSame {
			t.Errorf("%s: requests %s", c.name, d.Requests)
		}
	}
	d := diffOf(t, tr, diffCase{resp: gz + "\nAge: 7\nLocation: /x", answer: zipped(invoice)}, diffCase{resp: "Age: 0\nCache-Control: no-hit", answer: "abc"})
	if d.Baseline.BodyBytes != len(invoice) || d.Comparison.BodyBytes != 3 || !d.Baseline.Cached || d.Comparison.Cached || d.Baseline.Location != "/x" {
		t.Errorf("sides: %+v %+v", d.Baseline, d.Comparison)
	}
	for in, want := range map[string]string{
		"https://u:pw@app.test/x?id=7&TOKEN&&a=b=c#access_token=S": "https://app.test/x?id=…&…&&a=…",
		"/x#y?z=1": "/x", "": "", "/a;jsessionid=S/b;v=1?QUxJQ0VTRUNSRVQ=": "/a;jsessionid=…/b;v=…?…", "/a;b?x=": "/a;b?x=…",
	} {
		if got := withoutValues(in); got != want {
			t.Errorf("withoutValues(%q) = %q, want %q", in, got, want)
		}
	}
	d = diffOf(t, tr, diffCase{url: "https://app.test/?a=S", resp: "Location: /cb?code=S#t=S"}, diffCase{})
	if d.Baseline.URL != "https://app.test/?a=…" || d.Baseline.Location != "/cb?code=…" {
		t.Errorf("addresses: %+v", d.Baseline)
	}
	for resp, cached := range map[string]bool{"X-Cache: Hit from edge": true, "X-Cache: MISS": false, "X-Cache-Hits: 0, 3": true, "X-Cache-Hits: 0, 0": false, "Cf-Cache-Status: REVALIDATED": true,
		"X-Cache-Status: STALE": true, "X-Cache-Status: UPDATING": true, "Cache-Control: stale-if-error=1": false, "Cf-Cache-Status: DYNAMIC": false,
		"CDN-Cache-Control: stale-if-error=1": false, "X-Cache-Key: /hit": false, "Cache-Tag: hit": false, "X-Cache: /architecture": false, "X-Cache: TCP_MEM_HIT": true, "X-Cache: RefreshHit from cloudfront": true,
		"X-Varnish: 1 2": true, "X-Varnish: 1": false, "Server-Timing: cdn-cache; desc=HIT": true, "Server-Timing: hit": false} {
		if d := diffOf(t, tr, diffCase{resp: resp}, diffCase{}); d.Baseline.Cached != cached {
			t.Errorf("%s: cached %v", resp, d.Baseline.Cached)
		}
	}
	if got := urlDiffers("https://a.test/%zz?token=S", "https://a.test/"); !slices.Equal(got, []string{"url"}) {
		t.Errorf("address that does not parse: %q", got)
	}
}

func TestDiffJSONFields(t *testing.T) {
	tr := openTestTraffic(t)
	d := diffOf(t, tr,
		diffCase{answer: `{"n":null,"id":1,"ok":true,"tags":["a","b"],"items":[{"id":1,"owner":{"mail":"a"}},{"id":2,"owner":{"mail":"b"}},{"id":3}],"gone":1,"a b":1,"":1}`},
		diffCase{answer: `{"n":{},"id":1,"ok":"true","tags":["a","c","d"],"items":[{"id":1,"owner":{"mail":"x"}},{"id":2,"owner":{"mail":"y"}},{"id":3}],"new":1,"a b":2,"":2}`})
	want := []DiffField{
		{"['']", "value", 1}, {"['a b']", "value", 1}, {"gone", "only_in_baseline", 1},
		{"items[].owner.mail", "value", 2}, {"n", "type", 1}, {"new", "only_in_comparison", 1},
		{"ok", "type", 1}, {"tags", "length", 1}, {"tags[]", "value", 1},
	}
	if !slices.Equal(d.Fields, want) || d.ValuesSame != 5 || d.ValuesDiffer != 10 || d.FieldsCut {
		t.Errorf("fields %+v, same %d, differ %d", d.Fields, d.ValuesSame, d.ValuesDiffer)
	}
	for name, c := range map[string][2]string{"type": {`[1]`, `{"a":1}`}, "value": {`1`, `2`}, "length": {`[]`, `[1]`}} {
		if d := diffOf(t, tr, diffCase{answer: c[0]}, diffCase{answer: c[1]}); !slices.Equal(d.Fields, []DiffField{{"", name, 1}}) {
			t.Errorf("whole body: %+v", d.Fields)
		}
	}

	if d := diffOf(t, tr, diffCase{answer: `[1,1]`}, diffCase{answer: `[2,"1"]`}); !slices.Equal(d.Fields, []DiffField{{"[]", "value", 1}, {"[]", "type", 1}}) {
		t.Errorf("two changes of one path: %+v", d.Fields)
	}

	var a, b strings.Builder
	for i := range maxDiffFields + 5 {
		fmt.Fprintf(&a, `"f%03d":1,`, i)
		fmt.Fprintf(&b, `"f%03d":2,`, i)
	}
	d = diffOf(t, tr, diffCase{answer: "{" + a.String() + `"z":1}`}, diffCase{answer: "{" + b.String() + `"z":1}`})
	if len(d.Fields) != maxDiffFields || !d.FieldsCut || d.ValuesDiffer != maxDiffFields+5 || d.ValuesSame != 1 {
		t.Errorf("many: %d fields, cut %v, %d differ, %d same", len(d.Fields), d.FieldsCut, d.ValuesDiffer, d.ValuesSame)
	}

	deep := strings.Repeat(`{"abcdefgh":`, 9000)
	d = diffOf(t, tr, diffCase{answer: deep + "1" + strings.Repeat("}", 9000)}, diffCase{answer: deep + "2" + strings.Repeat("}", 9000)})
	if len(d.Fields) != 1 || len(d.Fields[0].Path) != maxDiffPath {
		t.Errorf("deep: %d fields", len(d.Fields))
	}
}

// What the store does not hold whole is never called the same.
func TestDiffIncompleteRecords(t *testing.T) {
	tr := openTestTraffic(t)
	ctx := context.Background()
	big := strings.Repeat("a", maxInlineBody+1)
	a := recordDiff(t, tr, diffCase{req: "Cookie: s=1", body: big, answer: big})
	b := recordDiff(t, tr, diffCase{req: "Cookie: s=2", body: big, answer: big})
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET req_blob=NULL,resp_blob=NULL`); err != nil {
		t.Fatal(err)
	}
	d, err := tr.Diff(ctx, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if d.Requests != RequestsUnknown || d.Bodies != BodiesNotCompared || len(d.Unknown) != 4 || !strings.Contains(d.Unknown[0], "only the first") || d.Baseline.BodyBytes != -1 {
		t.Errorf("cut: %+v", d)
	}

	c := recordDiff(t, tr, diffCase{answer: big})
	if err := os.RemoveAll(filepath.Join(tr.dir, "_blobs")); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Diff(ctx, c, a); err == nil || !strings.Contains(err.Error(), c) {
		t.Errorf("missing file: %v, want an error that names %s", err, c)
	}
	if _, err := tr.Diff(ctx, a, "none"); err == nil {
		t.Error("no error for an unknown exchange")
	}
}

// The index counts the bytes of an event stream, which has no stored body.
func TestDiffOfEventStreams(t *testing.T) {
	tr := openTestTraffic(t)
	stream := diffCase{resp: "Content-Type: Text/Event-Stream; charset=utf-8\nContent-Length: 9"}
	a, b := recordDiff(t, tr, stream), recordDiff(t, tr, stream)
	if _, err := tr.db.Exec(`UPDATE exchanges SET resp_len=9`); err != nil {
		t.Fatal(err)
	}
	d, err := tr.Diff(context.Background(), a, b)
	if err != nil || d.Bodies != BodiesNotCompared || len(d.Unknown) != 2 || !strings.Contains(d.Unknown[0], "traffic_messages") || !strings.Contains(d.Unknown[1], "traffic_messages") {
		t.Errorf("%+v, %v", d, err)
	}
}

// The length of a WebSocket's request counts the messages of its client.
func TestDiffOfWebSockets(t *testing.T) {
	tr := openTestTraffic(t)
	record := func(sent int64) string {
		u, _ := url.Parse("https://ws.test/socket")
		id, err := tr.recordStreamStart(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}}, responseView{}, "websocket", nil)
		if err != nil {
			t.Fatal(err)
		}
		tr.finishStream(&streamState{kind: "websocket", id: id, reqBytes: sent, respBytes: 7})
		return id
	}
	quiet, short, long := record(0), record(6), record(maxDiffBody+1)
	for _, c := range []struct {
		a, b, requests string
		unknown        []string
	}{
		{quiet, quiet, RequestsSame, nil},
		{short, short, RequestsUnknown, []string{short, short}},
		{quiet, long, RequestsUnknown, []string{long}},
	} {
		var want []string
		for _, id := range c.unknown {
			want = append(want, "The request body of exchange "+id+" was not compared: it is a stream; read both with traffic_messages.")
		}
		for _, id := range []string{c.a, c.b} {
			want = append(want, "The response body of exchange "+id+" was not compared: it is a stream; read both with traffic_messages.")
		}
		d, err := tr.Diff(context.Background(), c.a, c.b)
		if err != nil || d.Requests != c.requests || !slices.Equal(d.Unknown, want) {
			t.Errorf("requests %s, want %s; unknown %q, want %q (%v)", d.Requests, c.requests, d.Unknown, want, err)
		}
	}
}

// The Host of the address counts when the record has none.
func TestDiffWithoutHostHeader(t *testing.T) {
	tr := openTestTraffic(t)
	a, b := recordDiff(t, tr, diffCase{url: "https://app.test:8443/"}), recordDiff(t, tr, diffCase{url: "https://app.test:8443/"})
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET req_head='GET / HTTP/2'||char(10) WHERE id=?`, a); err != nil {
		t.Fatal(err)
	}
	if d, err := tr.Diff(context.Background(), a, b); err != nil || d.Requests != RequestsSame {
		t.Errorf("%+v, %v", d, err)
	}
}

// Diff takes one of the places of the text searches.
func TestDiffWaitsForAPlace(t *testing.T) {
	tr := openTestTraffic(t)
	a, b := recordDiff(t, tr, diffCase{}), recordDiff(t, tr, diffCase{})
	for range cap(agentSearches) {
		done, err := startTextSearch(context.Background(), true)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := tr.Diff(ctx, a, b); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("without a place: %v", err)
	}
}

// The record of a rewritten request does not say whose login the target saw.
func TestDiffRewrittenRequest(t *testing.T) {
	tr := openTestTraffic(t)
	u, _ := url.Parse("https://app.test/x")
	lost, _ := tr.writeViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", rawHost: u.Host, unavailable: true}, responseView{status: 200, body: []byte("x")}, nil)
	changed, _ := tr.writeViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"s=1"}}, rawHost: u.Host}, responseView{status: 200, body: []byte("x")},
		[]rewrite.TraceLine{{Phase: rewrite.PhaseRequest, Outcome: rewrite.OutcomeApplied, RuleID: 4}})
	plain := recordDiff(t, tr, diffCase{url: "https://app.test/x", req: "Cookie: s=2", answer: "x"})
	// A rule for responses leaves the record as the target had it.
	response, _ := tr.writeViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"s=1"}, "X-Access-Token": {"[original request unavailable]"}}, rawHost: u.Host}, responseView{status: 200, body: []byte("x")},
		[]rewrite.TraceLine{{Phase: rewrite.PhaseResponse, Outcome: rewrite.OutcomeApplied, RuleID: 4}, {Phase: rewrite.PhaseRequest, Outcome: rewrite.OutcomeSkipped, RuleID: 5}})
	if d, err := tr.Diff(context.Background(), response, plain); err != nil || d.Requests != RequestsSameButLogin || d.Unknown != nil {
		t.Errorf("response rule: %+v, %v", d, err)
	}
	for id, credentials := range map[string]string{lost: CredentialsUnknown, changed: CredentialsUnknown} {
		for _, pair := range [][2]string{{id, plain}, {plain, id}} {
			d, err := tr.Diff(context.Background(), pair[0], pair[1])
			if err != nil {
				t.Fatal(err)
			}
			if d.Requests != RequestsUnknown || d.Credentials != credentials || len(d.Unknown) != 1 || !strings.Contains(d.Unknown[0], id) || d.Bodies != BodiesIdentical {
				t.Errorf("%+v", d)
			}
		}
	}
}

func TestLoginName(t *testing.T) {
	for name, want := range map[bool]string{
		true: "authorization proxy-authorization x-api-key x-auth-token x-access-token x-csrf-token x-xsrf-token csrftoken private-token x-amz-security-token x-token token sid x-sid " +
			"x-goog-api-key x-mbx-apikey x-shopify-access-token x-vault-token ocp-apim-subscription-key x-functions-key x-auth-email x-client-secret " +
			"x-session-id authorisation x-authenticated-user x-metabase-session requestverificationtoken request-verification-token __requestverificationtoken " +
			"__host-token __secure-next-auth.session-token connect.sid phpsessid access_token remember_user_token meteor_login_token sb-abc-auth-token " +
			"ltpatoken ltpatoken2 cftoken sso_token x-consul-token job-token cognitoidentityserviceprovider.4abc.alice.idtoken cognitoidentityserviceprovider.4abc.alice.accesstoken",
		false: "x-application-key x-continuation-token x-resource-key x-page-token x-next-token x-sync-token x-partition-key x-device-token x-client-token x-public-key x-acme-token x-account-sid " +
			"x-author x-author-id x-author-token x-authority idempotency-key x-cache-key page_token pagetoken resource_key x-key key accept lang x-user-id",
	} {
		for n := range strings.FieldsSeq(want) {
			if loginName(n) != name {
				t.Errorf("loginName(%q) = %v", n, !name)
			}
		}
	}
}

func TestDiffSharedLogins(t *testing.T) {
	tr := openTestTraffic(t)
	const token, other = "T0K9f3a7c1e5+b2d8460", "U0K9f3a7c1e5+b2d8460"
	query := func(p string) string { return "https://app.test/api/invoices/7?full=1" + p }
	for _, c := range []struct {
		name string
		a, b diffCase
		want []string
	}{
		{"a cookie twice", diffCase{req: "Cookie: sid=alice"}, diffCase{req: "Cookie: sid=alice; sid=bob"}, []string{"cookie sid"}},
		{"a cookie twice, in the baseline", diffCase{req: "Cookie: sid=bob; sid=alice"}, diffCase{req: "Cookie: sid=alice"}, []string{"cookie sid"}},
		{"a cookie twice in both", diffCase{req: "Cookie: sid=alice; sid=bobby"}, diffCase{req: "Cookie: sid=bobby; sid=alice"}, []string{"cookie sid"}},
		{"moved to a cookie", diffCase{req: "Authorization: Bearer " + token}, diffCase{req: "Cookie: token=" + token}, []string{"header Authorization (baseline) and cookie token (comparison)"}},
		{"moved to a cookie of any name", diffCase{req: "Cookie: acme=" + token}, diffCase{req: "Authorization: DPoP  " + token}, []string{"cookie acme (baseline) and header Authorization (comparison)"}},
		{"moved to an unknown token", diffCase{req: "Authorization: Bearer " + token}, diffCase{req: "Cookie: acme_token=" + token}, []string{"header Authorization (baseline) and cookie acme_token (comparison)"}},
		{"moved from an unknown token", diffCase{req: "Circle-Token: " + token}, diffCase{req: "Authorization: Bearer " + token}, []string{"header Circle-Token (baseline) and header Authorization (comparison)"}},
		{"quoted and escaped", diffCase{req: "X-Api-Key: " + token}, diffCase{req: `Cookie: acme="Bearer%20` + url.QueryEscape(token) + `"`}, []string{"header X-Api-Key (baseline) and cookie acme (comparison)"}},
		{"moved to the query", diffCase{req: "Authorization: " + token}, diffCase{url: query("&access_token=" + url.QueryEscape(token))}, []string{"header Authorization (baseline) and query parameter access_token (comparison)"}},
		{"without its scheme", diffCase{req: "Authorization: Bearer " + token}, diffCase{req: "Authorization: " + token}, []string{"header Authorization"}},
		{"a cookie with the name of a login first", diffCase{req: "Cookie: acme=" + token + "; sid=" + token + "; zone=" + token}, diffCase{req: "X-Token: " + token}, []string{"cookie sid (baseline) and header X-Token (comparison)"}},
		{"one of two logins", diffCase{req: "X-Api-Key: " + token + "\nCookie: sid=alice"}, diffCase{req: "X-Token: " + token + "\nCookie: sid=bobby"}, []string{"header X-Api-Key (baseline) and header X-Token (comparison)"}},

		{"two accounts", diffCase{req: "Authorization: Bearer " + token}, diffCase{req: "Authorization: Bearer " + other}, nil},
		{"no login", diffCase{req: "Authorization: Bearer " + token}, diffCase{}, nil},
		{"what credentials_same names", diffCase{req: "Cookie: sid=alice; tenant=acme-corp; AWSALB=" + token}, diffCase{req: "Cookie: sid=bobby; tenant=acme-corp; AWSALB=" + token}, nil},
		{"next page", diffCase{req: "X-Page-Token: " + token}, diffCase{req: "Cookie: page_token=" + token}, nil},
		{"load balancer", diffCase{req: "Cookie: sid=alice; AWSALB=" + token}, diffCase{req: "Cookie: sid=bobby; AWSALBCORS=" + token}, nil},
		{"tenant and locale", diffCase{req: "Cookie: sid=alice; tenant=acme-corp; lang=en-US; lang=de-DE"}, diffCase{req: "Cookie: sid=bobby; org=acme-corp; lang=en-US"}, nil},
		{"CSRF token", diffCase{req: "X-CSRF-Token: " + token}, diffCase{req: "Cookie: csrftoken=" + token}, nil},
		{"CSRF token of ASP.NET", diffCase{req: "RequestVerificationToken: " + token}, diffCase{req: "Cookie: __RequestVerificationToken=" + token}, nil},
		{"CSRF token of Rails", diffCase{url: query("&authenticity_token=" + url.QueryEscape(token))}, diffCase{req: "Cookie: acme=" + token}, nil},
		{"short values", diffCase{req: "X-Auth: 1\nX-Session: true"}, diffCase{req: "Cookie: auth=1; session=true"}, nil},
		{"words", diffCase{req: "X-Auth: False\nX-Session: undefined\nX-Token: anonymous"}, diffCase{req: "Cookie: auth=False; session=undefined; token=anonymous"}, nil},
	} {
		d := diffOf(t, tr, c.a, c.b)
		if !slices.Equal(d.CredentialsShared, c.want) {
			t.Errorf("%s: shared %q, want %q", c.name, d.CredentialsShared, c.want)
		}
	}
}
