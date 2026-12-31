package traffic

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestCutField(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "text/html", strings.Repeat("a", maxListField)} {
		if got, cut := cutField(storedField(s)); got != s || cut {
			t.Errorf("a field of %d bytes came back as %d, cut %v", len(s), len(got), cut)
		}
	}
	for _, r := range []string{"a", "é", "漢", "🎉"} {
		for pad := range 4 {
			s := strings.Repeat("x", pad) + strings.Repeat(r, maxListField+1)
			want, _ := cutField(s)
			got, cut := cutField(storedField(s))
			if got != want || !cut || !strings.HasSuffix(got, cutMark) || len(got) > maxListField+len(cutMark) {
				t.Errorf("%q after %d bytes: kept %d bytes, cut %v", r, pad, len(got), cut)
			}
		}
	}
}

// No list grows with a field a target or client sent, whether this version
// recorded it or an earlier one did, and the exchange itself has it in full.
func TestLongFieldsAreCutInLists(t *testing.T) {
	long := strings.Repeat("q", 200<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; x="+long)
		_, _ = io.WriteString(w, "hi")
	}))
	t.Cleanup(srv.Close)
	tr := startProxy(t)
	res, err := proxyClient(t, tr).Get(srv.URL + "/" + long)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	var id string
	var stored int
	if err := tr.db.QueryRow(`SELECT id, length(content_type) FROM exchanges`).Scan(&id, &stored); err != nil || stored > maxListField+4 {
		t.Fatalf("content type of %d bytes stored, %v", stored, err)
	}
	seedExchange(t, tr, "1-0001", "old."+long+".test", "GET"+long, "/old"+long, "http://old.test/old"+long, 404, "text/plain; x="+long, 0, 0,
		"GET /old"+long+" HTTP/1.1\nHost: old.test\n", nil, "HTTP 404\nContent-Type: text/plain; x="+long+"\n", nil)

	check := func(what string, fields ...string) {
		t.Helper()
		for _, f := range fields {
			if len(f) > maxListField+len(cutMark) {
				t.Errorf("%s: a field of %d bytes", what, len(f))
			}
		}
	}
	all := []string{"host", "method", "url_template", "url", "content_type"}
	page, _, err := tr.Page(t.Context(), PageQuery{RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil || len(page) != 2 {
		t.Fatalf("Page: %d rows, %v", len(page), err)
	}
	for _, m := range page {
		check("Page", m.Host, m.Method, m.URLTemplate, m.URL, m.ContentType)
		want := []string{"url_template", "url", "content_type"}
		if m.ID != id {
			want = all
		}
		if !slices.Equal(m.Cut, want) || !strings.HasSuffix(m.URL, cutMark) {
			t.Errorf("%s: cut %v, want %v", m.ID, m.Cut, want)
		}
	}
	for _, id := range []string{id, "1-0001"} {
		m, err := tr.Meta(id)
		if err != nil {
			t.Fatal(err)
		}
		check("Meta", m.Host, m.Method, m.URLTemplate, m.ContentType)
		if !strings.HasSuffix(m.URL, long) || slices.Contains(m.Cut, "url") || !slices.Contains(m.Cut, "content_type") {
			t.Errorf("Meta: URL of %d bytes, cut %v; want it whole", len(m.URL), m.Cut)
		}
		req, resp, err := tr.Get(id)
		if err != nil || !strings.Contains(req, long) || !strings.Contains(resp, "x="+long) {
			t.Errorf("Get: request of %d and response of %d bytes, %v; want both whole", len(req), len(resp), err)
		}
	}
	hosts, err := tr.Hosts()
	if err != nil || len(hosts) != 2 {
		t.Fatalf("Hosts: %v, %v", len(hosts), err)
	}
	for _, h := range hosts {
		check("Hosts", h.Host)
	}
	stats, err := tr.Stats()
	if err != nil {
		t.Fatal(err)
	}
	for m := range stats.Methods {
		check("Stats", m)
	}
	for _, h := range stats.TopHosts {
		check("Stats", h.Host)
	}
	p, err := tr.Patterns("")
	if err != nil || len(p.TopPaths) != 2 || len(p.ErrorHosts) != 1 || p.ErrorHosts[0].Samples["404"] != 1 {
		t.Fatalf("Patterns: %d paths, %d error hosts, %v", len(p.TopPaths), len(p.ErrorHosts), err)
	}
	check("Patterns", p.TopPaths[0].Path, p.TopPaths[1].Path, p.ErrorHosts[0].Host)
	for _, e := range p.NewEndpoints {
		check("Patterns", e.Host, e.Path)
	}

	doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil || len(doc.Log.Entries) != 2 {
		t.Fatalf("ExportHAR: %v", err)
	}
	for _, e := range doc.Log.Entries {
		if !strings.HasSuffix(e.Request.URL, long) || !strings.HasSuffix(e.Response.Content.MimeType, "x="+long) {
			t.Errorf("ExportHAR: URL of %d and type of %d bytes, want both whole", len(e.Request.URL), len(e.Response.Content.MimeType))
		}
	}
	doc, meta, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{MaxTotalBytes: 1 << 20})
	if err != nil || len(doc.Log.Entries) != 1 || !meta.Truncated {
		t.Errorf("ExportHAR: %d entries within 1 MiB, %+v, %v", len(doc.Log.Entries), meta, err)
	}
}

// The index keeps only the start of a content type, whichever way it got there.
func TestLongContentTypeIsStoredCut(t *testing.T) {
	long := "; x=" + strings.Repeat("q", 300<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", r.URL.Query().Get("type")+long)
		_, _ = io.WriteString(w, "data: 1\n\n")
	}))
	t.Cleanup(srv.Close)
	tr := startProxy(t)
	for _, ct := range []string{"text/plain", "text/event-stream"} {
		res, err := proxyClient(t, tr).Get(srv.URL + "/?type=" + ct)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "http://ext.test/", ResponseHeaders: map[string]string{"content-type": "text/ext" + long}}); err != nil {
		t.Fatal(err)
	}
	har := `{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":0,"request":{"method":"GET","url":"http://har.test/","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[],"headersSize":-1,"bodySize":0},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"content":{"size":0,"mimeType":"text/har` + long + `"},"redirectURL":"","headersSize":-1,"bodySize":0},"cache":{},"timings":{"send":0,"wait":0,"receive":0}}]}}`
	if r, err := tr.ImportHAR([]byte(har), HARImportOptions{}); err != nil || r.Imported != 1 {
		t.Fatalf("ImportHAR: %+v, %v", r, err)
	}
	waitFor(t, "all are recorded", func() bool { n, _ := tr.Count(); return n == 4 && nothingOpen(tr) })
	rows, err := tr.db.Query(`SELECT content_type FROM exchanges`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var ct string
		if err := rows.Scan(&ct); err != nil {
			t.Fatal(err)
		}
		if _, cut := cutField(ct); !cut || len(ct) > maxListField+4 {
			t.Errorf("%.20s: %d bytes stored, seen as cut %v", ct, len(ct), cut)
		}
	}
}

// Rows an earlier version stored whole are cut by the database, before they
// take memory here.
func TestListsAreCutInSQL(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	long := strings.Repeat("q", 100<<10)
	seedExchange(t, tr, "1-0001", long, long, long, long, 200, long, 0, 0, "", nil, "", nil)
	for name, query := range map[string]string{"exchanges": `SELECT ` + metaColumns + ` FROM exchanges`, "hosts": hostsSQL} {
		rows, err := tr.db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		values, dest := make([]any, len(cols)), make([]any, len(cols))
		for i := range values {
			dest[i] = &values[i]
		}
		if !rows.Next() {
			t.Fatalf("%s: no row, %v", name, rows.Err())
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		for i, v := range values {
			if s, ok := v.(string); ok && len(s) > maxListField+1 {
				t.Errorf("%s: the database returns %d bytes for %s", name, len(s), cols[i])
			}
		}
	}
}

func TestAggregatesAreBounded(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	long := strings.Repeat("q", 300<<10)
	const methods = maxStatMethods + 20
	for i := range methods {
		seedExchange(t, tr, fmt.Sprintf("1-%04d", i), "a.test", fmt.Sprintf("M%d", i), "/", "http://a.test/", 200, "", 0, 0, "", nil, "", nil)
	}
	for i := range constantMinInputs {
		for name, path := range map[string]string{"short": "/r", "long": "/" + long} {
			url := fmt.Sprintf("http://a.test%s?%d", path, i)
			seedExchange(t, tr, fmt.Sprintf("%s-%d", name, i), "a.test", "GET", path, url, 200, "", 0, 2, "GET /\n", nil, "HTTP 200\n", []byte("hi"))
		}
	}
	stats, err := tr.Stats()
	if err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, n := range stats.Methods {
		sum += n
	}
	if len(stats.Methods) > maxStatMethods+1 || sum != stats.TotalExchanges || stats.Methods["GET"] != 2*constantMinInputs {
		t.Errorf("%d methods for %d of %d exchanges, GET %d", len(stats.Methods), sum, stats.TotalExchanges, stats.Methods["GET"])
	}
	p, err := tr.Patterns("")
	if err != nil || len(p.ConstantRoutes) != 1 || p.ConstantRoutes[0].Path != "/r" {
		t.Errorf("%d constant routes, %v; want only the short one", len(p.ConstantRoutes), err)
	}
	doc, meta, err := tr.ExportHAR(PageQuery{Path: "/" + long[:10], RespMin: -1, RespMax: -1}, HARExportOptions{MaxTotalBytes: 1 << 20})
	if err != nil || len(doc.Log.Entries) != 3 || !meta.Truncated {
		t.Errorf("ExportHAR: %d entries with URLs of 300 KiB within 1 MiB, %v", len(doc.Log.Entries), err)
	}
}
