package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

type jsResponse struct {
	url, method, ctype string
	status             int
	header             http.Header
	body               []byte
}

func recordJS(t *testing.T, tr *Traffic, r jsResponse) string {
	t.Helper()
	u, err := url.Parse(r.url)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, v := range r.header {
		h[k] = v
	}
	if r.ctype != "" {
		h.Set("Content-Type", r.ctype)
	}
	if r.method == "" {
		r.method = "GET"
	}
	if r.status == 0 {
		r.status = 200
	}
	id, job := tr.writeViews(requestView{method: r.method, url: u, header: http.Header{}}, responseView{status: r.status, header: h, body: r.body}, nil)
	if id == "" {
		t.Fatal("exchange not recorded")
	}
	if job != nil && tr.ftsq != nil {
		tr.ftsq.add(*job)
	}
	return id
}

func jsReport(t *testing.T, tr *Traffic, host string) *JSReport {
	t.Helper()
	// The time does not pass, so a slow machine reads as much as another.
	rep, err := tr.jsEndpoints(t.Context(), host, func() time.Time { return time.Time{} })
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func endpointNames(rep *JSReport) (out []string) {
	for _, e := range rep.Endpoints {
		out = append(out, e.Endpoint)
	}
	return out
}

func compressed(t *testing.T, enc string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	switch enc {
	case "gzip":
		w := gzip.NewWriter(&buf)
		w.Write(body)
		w.Close()
	case "br":
		w := brotli.NewWriter(&buf)
		w.Write(body)
		w.Close()
	case "zstd":
		return zstdCompressed(t, body, zstd.WithEncoderConcurrency(1))
	}
	return buf.Bytes()
}

const jsType = "application/javascript; charset=utf-8"

func TestJSEndpointsReadsEveryKindOfScript(t *testing.T) {
	tr := openTestTraffic(t)
	big := append(bytes.Repeat([]byte("var x=1;"), maxInlineBody/8+1), []byte(`f("/api/spilled")`)...)
	recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: []byte(`f("/api/inline")`)})
	recordJS(t, tr, jsResponse{url: "https://APP.example.com/b.js?v=3", ctype: "text/plain", body: []byte(`f("/api/plain")`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/c.mjs", ctype: "application/octet-stream", body: []byte(`f("/api/octet")`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/bundle", ctype: "text/ECMAScript", body: []byte(`f("/api/typed")`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/big.js", ctype: jsType, body: big})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/m.js;v=1", body: []byte(`f("/api/matrix")`)})
	for _, enc := range []string{"gzip", "br", "zstd"} {
		recordJS(t, tr, jsResponse{url: "https://app.example.com/" + enc + ".js", ctype: jsType, header: http.Header{"Content-Encoding": {enc}}, body: compressed(t, enc, append(big, []byte(`f("/api/`+enc+`")`)...))})
	}
	// None of these is a script.
	recordJS(t, tr, jsResponse{url: "https://app.example.com/data.json", ctype: "application/json", body: []byte(`{"a":"/api/json"}`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/x.jsp", ctype: "text/plain", body: []byte(`"/api/jsp"`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com/?next=/a.js", ctype: "text/plain", body: []byte(`"/api/query"`)})

	rep := jsReport(t, tr, "app.example.com")
	want := []string{"/api/br", "/api/gzip", "/api/inline", "/api/matrix", "/api/octet", "/api/plain", "/api/spilled", "/api/typed", "/api/zstd"}
	if got := endpointNames(rep); !slices.Equal(got, want) {
		t.Errorf("endpoints = %q\nwant        %q", got, want)
	}
	if rep.ScriptsRead != 9 || rep.IncompleteTotal != 0 || rep.ScriptsLeft != 0 || rep.Exchanges != 12 || len(rep.OtherHosts) != 0 {
		t.Errorf("report = %+v", rep)
	}
}

func TestJSEndpointsHostAndOrder(t *testing.T) {
	tr := openTestTraffic(t)
	recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: []byte(`f("https://z.example.com/1","https://app.example.com/2","/zz","https://a.example.com/3",` + "`https://${r}.example.com/4`,`https://b.example.com:${p}/5`,`https://app.example.com:${p}/6`" + `,"https://app.example.com/50%","https://c.example.com%zz/7");x.get("rel/50%")`)})
	recordJS(t, tr, jsResponse{url: "https://app.example.com:8443/b.js", ctype: jsType, body: []byte(`f("/other-port")`)})
	recordJS(t, tr, jsResponse{url: "https://cdn.example.com/c.js", ctype: jsType, body: []byte(`f("/cdn")`)})
	recordJS(t, tr, jsResponse{url: "https://notapp.example.com/p", ctype: "text/html", body: []byte(`x`)})

	recordJS(t, tr, jsResponse{url: "https://cached.example.com/d.js", status: 304})
	recordJS(t, tr, jsResponse{url: "https://json.example.com/d.json", ctype: "application/json", body: []byte(`1`)})
	recordJS(t, tr, jsResponse{url: "https://gone.example.com/d.js", ctype: jsType, status: 404, body: []byte(`1`)})

	for _, host := range []string{"app.example.com:443", "https://app.example.com:443/some/page?x=1", " APP.example.com:443 "} {
		rep := jsReport(t, tr, host)
		if got, want := endpointNames(rep), []string{"/zz", "https://app.example.com/2", "https://app.example.com/50%", "https://app.example.com:{}/6", "rel/50%", "https://a.example.com/3", "https://b.example.com:{}/5", "https://c.example.com%zz/7", "https://z.example.com/1", "https://{}.example.com/4"}; !slices.Equal(got, want) {
			t.Errorf("%q: endpoints = %q, want %q", host, got, want)
		}
		if want := []string{"app.example.com", "cached.example.com", "cdn.example.com"}; !slices.Equal(rep.OtherHosts, want) {
			t.Errorf("%q: other hosts = %q, want %q", host, rep.OtherHosts, want)
		}
	}
	if got := endpointNames(jsReport(t, tr, "app.example.com")); !slices.Contains(got, "/other-port") || slices.Contains(got, "/cdn") {
		t.Errorf("without a port: %q", got)
	}
	if rep := jsReport(t, tr, "nowhere.example.com"); rep.Exchanges != 0 || rep.ScriptsRead != 0 || len(rep.OtherHosts) != 3 {
		t.Errorf("unknown host: %+v", rep)
	}
	if _, err := tr.JSEndpoints(t.Context(), "app.example.com:99999"); err == nil {
		t.Error("a bad port was accepted")
	}
}

func TestJSEndpointsKeepsTheNewestExchangeAndMergesMethods(t *testing.T) {
	tr := openTestTraffic(t)
	old := recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: []byte(`x.post("/api/a");x.delete("/api/a");f("/api/old","https://bob:pw@h.example.com/")`)})
	age(t, tr, old)
	same := []byte(`x.get("/api/a");x.get("/api/a");f("https://h.example.com/")`)
	recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: same})
	newest := recordJS(t, tr, jsResponse{url: "https://app.example.com/copy.js", ctype: jsType, body: same})

	rep := jsReport(t, tr, "app.example.com")
	want := []JSEndpoint{
		{Endpoint: "/api/a", Methods: []string{"DELETE", "GET", "POST"}, ExchangeID: newest},
		{Endpoint: "/api/old", ExchangeID: old},
		{Endpoint: "https://h.example.com/", LoginRemoved: true, ExchangeID: old},
	}
	if fmt.Sprint(rep.Endpoints) != fmt.Sprint(want) {
		t.Errorf("endpoints = %+v\nwant        %+v", rep.Endpoints, want)
	}
	if rep.ScriptsRead != 2 {
		t.Errorf("read %d scripts, want 2: the same body is read once", rep.ScriptsRead)
	}
}

func TestJSEndpointsSaysWhatItDidNotRead(t *testing.T) {
	tr := openTestTraffic(t)
	gz := compressed(t, "gzip", append([]byte(`f("/api/start");`), bytes.Repeat([]byte("abcdefgh12345678;"), 20000)...))
	script := []byte(`f("/api/ok")`)
	add := func(name string, r jsResponse) string {
		r.url = "https://app.example.com/" + name
		return recordJS(t, tr, r)
	}
	ids := map[string]string{
		"304.js":   add("304.js", jsResponse{status: 304}),
		"head.js":  add("head.js", jsResponse{method: "HEAD", ctype: jsType}),
		"206.js":   add("206.js", jsResponse{status: 206, ctype: jsType, body: []byte(`f("/api/part")`)}),
		"cutgz.js": add("cutgz.js", jsResponse{ctype: jsType, header: http.Header{"Content-Encoding": {"gzip"}}, body: gz[:len(gz)-20]}),
		"badgz.js": add("badgz.js", jsResponse{ctype: jsType, header: http.Header{"Content-Encoding": {"gzip"}}, body: []byte("not gzip")}),
		"two.js":   add("two.js", jsResponse{ctype: jsType, header: http.Header{"Content-Encoding": {"gzip", "br"}}, body: compressed(t, "gzip", script)}),
		"odd.js":   add("odd.js", jsResponse{ctype: jsType, header: http.Header{"Content-Encoding": {"compress"}}, body: gz}),
		"utf16.js": add("utf16.js", jsResponse{ctype: jsType, body: []byte("f\x00(\x00\"\x00/\x00a\x00\"\x00)\x00")}),
		"lost.js":  add("lost.js", jsResponse{ctype: jsType, body: append(script, bytes.Repeat([]byte(" "), maxInlineBody)...)}),
		"short.js": add("short.js", jsResponse{ctype: jsType, body: []byte(`f("/api/short")`)}),
	}
	// Read in another exchange, so its 304 is no gap.
	add("seen.js", jsResponse{ctype: jsType, body: script})
	add("seen.js", jsResponse{status: 304})
	// Not scripts, whatever their address says.
	add("404.js", jsResponse{status: 404, ctype: "text/html", body: []byte("x")})
	add("302.js", jsResponse{status: 302})
	add("fallback.js", jsResponse{ctype: "text/html", body: []byte(`<script>f("/api/html")</script>`)})
	add("page", jsResponse{ctype: "text/html; charset=utf-8", body: []byte(`<script>f("/api/html")</script>`)})
	if _, err := tr.db.Exec(`UPDATE exchanges SET resp_len=999 WHERE id=?`, ids["short.js"]); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_blob=? WHERE id=?`, strings.Repeat("0", 64), ids["lost.js"]); err != nil {
		t.Fatal(err)
	}

	rep := jsReport(t, tr, "app.example.com")
	if got, want := endpointNames(rep), []string{"/api/ok", "/api/part", "/api/short", "/api/start"}; !slices.Equal(got, want) {
		t.Errorf("endpoints = %q, want %q", got, want)
	}
	reasons := map[string]string{
		"304.js": "no body was sent (method GET, status 304)", "head.js": "no body was sent (method HEAD, status 200)",
		"206.js": "range request", "cutgz.js": "damaged or cut", "badgz.js": "body is damaged", "two.js": "Content-Encoding",
		"odd.js": "Content-Encoding", "utf16.js": "not UTF-8", "lost.js": "could not be read", "short.js": "first 15 of 999 bytes",
	}
	got := map[string]bool{}
	for _, g := range rep.Incomplete {
		name := g.URL[strings.LastIndex(g.URL, "/")+1:]
		got[name] = true
		if want, ok := reasons[name]; !ok || !strings.Contains(g.Reason, want) || g.ExchangeID != ids[name] {
			t.Errorf("gap %+v, want reason %q and exchange %s", g, want, ids[name])
		}
	}
	if len(got) != len(reasons) || rep.IncompleteTotal != len(reasons) {
		t.Errorf("gaps = %v (total %d), want %d", got, rep.IncompleteTotal, len(reasons))
	}
	if rep.NotScripts != 3 || rep.HTMLPages != 2 {
		t.Errorf("not scripts = %d, HTML pages = %d; want 3 and 2", rep.NotScripts, rep.HTMLPages)
	}
}

func TestJSEndpointsLimits(t *testing.T) {
	tr := openTestTraffic(t)
	var sb strings.Builder
	for i := range maxJSEndpoints + 5 {
		fmt.Fprintf(&sb, `"/e/%d",`, i)
	}
	recordJS(t, tr, jsResponse{url: "https://flood.example.com/a.js", ctype: jsType, body: []byte(sb.String())})
	if rep := jsReport(t, tr, "flood.example.com"); len(rep.Endpoints) != maxJSEndpoints || !rep.EndpointsCut {
		t.Errorf("%d endpoints, cut %v", len(rep.Endpoints), rep.EndpointsCut)
	}

	// A small answer that decodes to more than one script may have.
	bomb := append([]byte(`f("/api/first");`), bytes.Repeat([]byte(" "), maxJSBody)...)
	for i := range 5 {
		body := append(slices.Clone(bomb), fmt.Sprintf(`f("/api/last%d")`, i)...)
		recordJS(t, tr, jsResponse{url: fmt.Sprintf("https://bomb.example.com/%d.js", i), ctype: jsType, header: http.Header{"Content-Encoding": {"gzip"}}, body: compressed(t, "gzip", body)})
	}
	rep := jsReport(t, tr, "bomb.example.com")
	if got := endpointNames(rep); !slices.Equal(got, []string{"/api/first"}) {
		t.Errorf("endpoints = %q", got)
	}
	if rep.ScriptsRead != 4 || rep.ScriptsLeft != 1 || rep.IncompleteTotal != 4 || !strings.Contains(rep.Incomplete[0].Reason, "only its first 16777216 bytes") {
		t.Errorf("report = %+v", rep)
	}

	// What is not kept costs as much, and the same body is decoded once.
	nul := compressed(t, "gzip", make([]byte, maxJSBody))
	for i := range 3 {
		recordJS(t, tr, jsResponse{url: fmt.Sprintf("https://nul.example.com/%d.js", i), ctype: jsType, header: http.Header{"Content-Encoding": {"gzip"}}, body: nul})
	}
	if rep := jsReport(t, tr, "nul.example.com"); rep.IncompleteTotal != 3 || rep.ScriptsLeft != 0 {
		t.Errorf("the same body: %+v", rep)
	}
	for i := range 5 {
		body := make([]byte, maxJSBody-i)
		recordJS(t, tr, jsResponse{url: fmt.Sprintf("https://nuls.example.com/%d.js", i), ctype: jsType, header: http.Header{"Content-Encoding": {"gzip"}}, body: compressed(t, "gzip", body)})
	}
	if rep := jsReport(t, tr, "nuls.example.com"); rep.IncompleteTotal != 5 || rep.ScriptsLeft != 0 {
		t.Errorf("five bodies that just pass the limit: %+v", rep)
	}
	recordJS(t, tr, jsResponse{url: "https://nuls.example.com/last.js", ctype: jsType, body: []byte(`f("/a/b")`)})
	age(t, tr, recordJS(t, tr, jsResponse{url: "https://nuls.example.com/old.js", ctype: jsType, body: []byte(`f("/a/c")`)}))
	if rep := jsReport(t, tr, "nuls.example.com"); rep.ScriptsLeft != 1 || rep.ScriptsRead != 1 {
		t.Errorf("a script after the limit: %+v", rep)
	}

	tx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxJSRows + 7 {
		if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url,status,content_type,resp_len,path) VALUES(?,?,'rows.example.com','GET','https://rows.example.com/a.js',304,'',0,'')`, fmt.Sprint("row", i), i); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rep := jsReport(t, tr, "rows.example.com"); rep.ScriptsLeft != 7 || rep.IncompleteTotal != maxJSRows {
		t.Errorf("rows: left %d, incomplete %d", rep.ScriptsLeft, rep.IncompleteTotal)
	}

	for i := range maxJSScripts + 3 {
		recordJS(t, tr, jsResponse{url: fmt.Sprintf("https://many.example.com/%d.js", i), ctype: jsType, body: fmt.Appendf(nil, `f("/m/%d")`, i)})
	}
	if rep := jsReport(t, tr, "many.example.com"); rep.ScriptsRead != maxJSScripts || rep.ScriptsLeft != 3 {
		t.Errorf("read %d, left %d", rep.ScriptsRead, rep.ScriptsLeft)
	}

	for i := range maxJSGaps + 4 {
		recordJS(t, tr, jsResponse{url: fmt.Sprintf("https://cached.example.com/%d.js", i), status: 304})
	}
	if rep := jsReport(t, tr, "cached.example.com"); len(rep.Incomplete) != maxJSGaps || rep.IncompleteTotal != maxJSGaps+4 {
		t.Errorf("%d gaps of %d", len(rep.Incomplete), rep.IncompleteTotal)
	}
}

func TestJSEndpointsEndsWithItsContext(t *testing.T) {
	tr := openTestTraffic(t)
	recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: []byte(`f("/a/b")`)})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tr.JSEndpoints(ctx, "app.example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestJSEndpointsTimeLimit(t *testing.T) {
	tr := openTestTraffic(t)
	slow := strings.Repeat(`"/a";`, 200000)
	record := func(host, name, body string) string {
		return recordJS(t, tr, jsResponse{url: "https://" + host + "/" + name + ".js", ctype: jsType, body: []byte(body)})
	}
	record("one.example.com", "old", `f("/api/old")`)
	record("one.example.com", "same", slow)
	slowID := record("one.example.com", "slow", slow)
	for i := range 9 {
		record("all.example.com", fmt.Sprint(i), fmt.Sprintf(`f("/api/%d");`, i)+slow)
	}
	var clock time.Time
	tick := func() time.Time { clock = clock.Add(maxJSTime / 50); return clock }

	// One slow script does not take the time of the others.
	rep, err := tr.jsEndpoints(t.Context(), "one.example.com", tick)
	if err != nil {
		t.Fatal(err)
	}
	if got := endpointNames(rep); !slices.Equal(got, []string{"/a", "/api/old"}) || rep.ScriptsRead != 2 || rep.ScriptsLeft != 0 {
		t.Errorf("got %q, read %d, left %d", got, rep.ScriptsRead, rep.ScriptsLeft)
	}
	// The same script again was not read to its end either.
	if rep.IncompleteTotal != 2 || rep.Incomplete[0].ExchangeID != slowID || !strings.Contains(rep.Incomplete[0].Reason, "took too long") || rep.Incomplete[1].Reason != rep.Incomplete[0].Reason {
		t.Errorf("incomplete: %+v", rep.Incomplete)
	}

	// The next page is another call, which may get further.
	if !strings.Contains(rep.Incomplete[0].Reason, "missing between two pages") {
		t.Errorf("reason = %q", rep.Incomplete[0].Reason)
	}

	start := clock
	if rep, err = tr.jsEndpoints(t.Context(), "all.example.com", tick); err != nil {
		t.Fatal(err)
	}
	if rep.ScriptsLeft == 0 || rep.ScriptsRead+rep.ScriptsLeft != 9 || rep.IncompleteTotal != rep.ScriptsRead {
		t.Errorf("read %d, left %d, incomplete %d", rep.ScriptsRead, rep.ScriptsLeft, rep.IncompleteTotal)
	}
	if d := clock.Sub(start); d > maxJSTime+maxJSTime/10 {
		t.Errorf("it read for %v", d)
	}
}

func TestJSEndpointsStopsWithTheRequest(t *testing.T) {
	tr := openTestTraffic(t)
	recordJS(t, tr, jsResponse{url: "https://app.example.com/a.js", ctype: jsType, body: []byte(strings.Repeat(`"/a";`, 200000))})
	ctx, cancel := context.WithCancel(t.Context())
	asked := 0
	_, err := tr.jsEndpoints(ctx, "app.example.com", func() time.Time {
		if asked++; asked == 5 {
			cancel()
		}
		return time.Time{}
	})
	if !errors.Is(err, context.Canceled) || asked != 5 {
		t.Errorf("error %v after %d looks at the clock", err, asked)
	}
}
