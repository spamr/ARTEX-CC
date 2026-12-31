package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type obj = map[string]any

// fakeNVD answers like NVD's API for the few products the tests use. Products
// are "part:vendor:product:version", with a "!" in front when deprecated, a "-"
// when counted but never sent, and more words of the title behind a "|".
type fakeNVD struct {
	blind    int // searches for CVEs by keyword that find nothing
	products []string
	cves     []obj

	mu       sync.Mutex
	requests []*http.Request
	// fail, when set, may answer a request in place of the fake.
	fail func(w http.ResponseWriter, r *http.Request) bool
}

// NVD answers 404 to a CPE name with anything else in it: a space, even behind a
// backslash, a letter beyond ASCII, or an escaped * or ?.
var cpeNVDTakes = regexp.MustCompile(`^cpe:2\.3:[aoh](:(\*|([a-z0-9._-]|\\[!-)+-/:->@\[-` + "`" + `{-~])+)){2,10}$`)

func (f *fakeNVD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	if f.fail != nil && f.fail(w, r) {
		return
	}
	q := r.URL.Query()
	for _, by := range []string{"cpeMatchString", "cpeName", "virtualMatchString"} {
		if q.Has(by) && !cpeNVDTakes.MatchString(q.Get(by)) {
			w.Header().Set("message", "Invalid "+by+" parameter, see documentation.")
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}
	size, err := strconv.Atoi(q.Get("resultsPerPage"))
	if err != nil {
		size = 2000
	}
	start, _ := strconv.Atoi(q.Get("startIndex"))
	if r.URL.Path == "/cpes/2.0" {
		var out []obj
		lost := 0
		for _, p := range f.products {
			p, unsent := strings.CutPrefix(p, "-")
			p, deprecated := strings.CutPrefix(p, "!")
			p, more, _ := strings.Cut(p, "|")
			cpe := "cpe:2.3:" + p + ":*:*:*:*:*:*:*"
			title := more + " " + p + " " + strings.ReplaceAll(p, "_", " ") // NVD searches both
			title = strings.ReplaceAll(title, ":", " ")
			if by := q.Get("cpeMatchString"); by != "" && !strings.HasPrefix(cpe, by+":") {
				continue
			}
			// NVD finds 7.4.30 for 7.4.3 too.
			if slices.ContainsFunc(strings.Fields(strings.ToLower(q.Get("keywordSearch"))), func(w string) bool { return !strings.Contains(title, w) }) {
				continue
			}
			if unsent {
				lost++
				continue
			}
			out = append(out, obj{"cpe": obj{"cpeName": cpe, "deprecated": deprecated}})
		}
		json.NewEncoder(w).Encode(obj{"totalResults": len(out) + lost, "products": out[:min(size, len(out))]})
		return
	}
	var out []obj
	for _, c := range f.cves {
		raw, _ := json.Marshal(c)
		var rec record
		json.Unmarshal(raw, &rec)
		var hit bool
		switch {
		case q.Has("cveId"):
			hit = rec.ID == q.Get("cveId")
		case q.Has("cpeName"):
			// NVD compares versions; here each CVE lists those it affects.
			hit = slices.Contains(strings.Fields(fmt.Sprint(c["for"])), q.Get("cpeName"))
		case q.Has("virtualMatchString"):
			hit = strings.Contains(fmt.Sprint(c["for"]), q.Get("virtualMatchString")+":")
		case q.Has("keywordSearch"):
			hit = containsAll(words(string(raw)), words(q.Get("keywordSearch")))
		}
		if hit {
			out = append(out, obj{"cve": c})
		}
	}
	if f.blind > 0 && q.Has("keywordSearch") {
		f.blind--
		out = nil
	}
	page := out[min(start, len(out)):min(start+size, len(out))]
	json.NewEncoder(w).Encode(obj{"totalResults": len(out), "vulnerabilities": page})
}

// queries returns the queries of the requests so far, decoded, and forgets them.
func (f *fakeNVD) queries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		q, _ := url.QueryUnescape(r.URL.RawQuery)
		out = append(out, r.URL.Path+"?"+q)
	}
	f.requests = nil
	slices.Sort(out)
	return out
}

func start(t *testing.T, f *fakeNVD) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := New("")
	c.url, c.perWindow, c.retryDelay = srv.URL+"/", 1000, time.Millisecond
	c.window = 10 * time.Millisecond
	return c
}

const (
	php743 = "cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"
	f5118  = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
)

func vulnerable(criteria string, bounds ...string) obj {
	m := obj{"vulnerable": true, "criteria": criteria}
	for i := 0; i+1 < len(bounds); i += 2 {
		m[bounds[i]] = bounds[i+1]
	}
	return m
}

func config(nodes ...[]obj) obj {
	c := obj{}
	if len(nodes) > 1 {
		c["operator"] = "AND"
	}
	var ns []obj
	for _, n := range nodes {
		ns = append(ns, obj{"operator": "OR", "cpeMatch": n})
	}
	c["nodes"] = ns
	return c
}

func cve(id, published, forCPE string, score float64, more obj) obj {
	c := obj{
		"id": id, "published": published + "T10:00:00.000", "vulnStatus": "Analyzed", "for": forCPE,
		"descriptions": []obj{{"lang": "es", "value": "otra"}, {"lang": "en", "value": "About " + id}},
	}
	if score > 0 {
		c["metrics"] = obj{"cvssMetricV31": []obj{{"type": "Secondary", "cvssData": obj{"baseScore": 1.0, "baseSeverity": "LOW"}}, {"type": "Primary", "cvssData": obj{"baseScore": score, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}}}
	}
	if forCPE != "" {
		c["configurations"] = []obj{config([]obj{vulnerable(strings.Fields(forCPE)[0])})}
	}
	for k, v := range more {
		c[k] = v
	}
	return c
}

func by(vendor, product string, versions ...obj) obj {
	return obj{"affected": []obj{{"affectedData": []obj{{"vendor": vendor, "product": product, "defaultStatus": "unaffected", "versions": versions}}}}}
}

func ids(list []CVE) string {
	var out []string
	for _, c := range list {
		out = append(out, strings.TrimPrefix(c.ID, "CVE-2026-"))
	}
	return strings.Join(out, " ")
}

func lookup(t *testing.T, c *Client, q Query) *Result {
	t.Helper()
	if q.Limit == 0 {
		q.Limit = 20
	}
	r, err := c.Lookup(context.Background(), q)
	if err != nil {
		t.Fatalf("Lookup(%+v): %v", q, err)
	}
	return r
}

func phpNVD() *fakeNVD {
	return &fakeNVD{
		products: []string{"a:php:php:7.4.3", "a:php:php:7.4.30", "a:phpunit_project:phpunit:7.4.3"},
		cves: []obj{
			cve("CVE-2026-1001", "2026-01-01", php743, 5, nil),
			cve("CVE-2026-1002", "2026-02-01", php743, 9.8, by("PHP Group", "PHP")),
			cve("CVE-2026-1003", "2026-03-01", php743, 7, obj{"cisaExploitAdd": "2026-03-05", "cisaRequiredAction": "Patch."}),
			cve("CVE-2026-1004", "2026-04-01", php743, 0, nil),
			cve("CVE-2026-1005", "2026-05-01", php743, 9.8, nil),
			cve("CVE-2026-2001", "2026-06-01", "", 8, obj{"vulnStatus": "Awaiting Analysis", "affected": by("PHP Group", "PHP", obj{"version": "8.0.0", "lessThan": "8.4.1", "status": "affected"})["affected"]}),
			cve("CVE-2026-2003", "2026-06-03", "", 9.9, by("PHP Group", "PHP Docs", obj{"version": "1", "status": "affected"})),
			cve("CVE-2026-2002", "2026-06-02", "", 8, by("phpMyAdmin", "phpMyAdmin", obj{"version": "5", "status": "affected"})),
		},
	}
}

func TestLookupByName(t *testing.T) {
	f := phpNVD()
	c := start(t, f)
	r := lookup(t, c, Query{Product: "PHP", Version: "7.4.3"})
	if r.Status != StatusMatched || r.Matched == nil || *r.Matched != (Matched{"php:php", "7.4.3", php743}) {
		t.Fatalf("status %s, matched %+v", r.Status, r.Matched)
	}
	// The exploited one first, then by score, the newer first when equal, and
	// one without a score last but there.
	if got := ids(r.CVEs); got != "1003 1005 1002 1001 1004" {
		t.Errorf("order = %s", got)
	}
	if *r.Total != 5 || *r.Exploited != 1 || len(r.Warnings) != 0 {
		t.Errorf("total %d, exploited %d, warnings %q", *r.Total, *r.Exploited, r.Warnings)
	}
	if got := r.CVEs[0]; got.KnownExploited != "2026-03-05" || got.RequiredAction != "" || got.Score != 7 || got.Severity != "high" ||
		got.Description != "About CVE-2026-1003" || got.Published != "2026-03-01" || !reflect.DeepEqual(got.Affected, []string{"7.4.3"}) {
		t.Errorf("first = %+v", got)
	}
	if got := r.CVEs[4].Severity; got != unscored {
		t.Errorf("severity without a score = %q", got)
	}
	if p := r.NotAnalyzed; p == nil || p.Total != 2 || ids(p.CVEs) != "2001 2003" || p.CVEs[0].Status != "Awaiting Analysis" ||
		!reflect.DeepEqual(p.CVEs[0].Affected, []string{"PHP Group PHP: from 8.0.0 before 8.4.1"}) {
		t.Errorf("not analyzed = %+v", p)
	}
	want := []string{
		"/cpes/2.0?cpeMatchString=cpe:2.3:a:php:php:7.4.3&resultsPerPage=500",
		"/cpes/2.0?keywordSearch=php 7.4.3&resultsPerPage=10000",
		"/cves/2.0?cpeName=" + php743 + "&resultsPerPage=2000&isVulnerable&noRejected",
		"/cves/2.0?keywordSearch=php&resultsPerPage=2000&noRejected",
	}
	if got := f.queries(); !slices.Equal(got, want) {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The second page of the same lookup comes from memory.
	r = lookup(t, c, Query{CPE: "cpe:/a:php:php:7.4.3", Offset: 3, Limit: 1})
	if got := ids(r.CVEs); got != "1001" || *r.Total != 5 || r.NotAnalyzed.Total != 2 || len(r.NotAnalyzed.CVEs) != 0 {
		t.Errorf("page = %s, total %d, not analyzed %+v", got, *r.Total, r.NotAnalyzed)
	}
	if got := f.queries(); len(got) != 0 {
		t.Errorf("asked NVD again: %q", got)
	}
	lookup(t, c, Query{CPE: "cpe:/a:php:php:1.0"})
	if got := f.queries(); !slices.Contains(got, "/cves/2.0?resultsPerPage=1&virtualMatchString=cpe:2.3:a:php:php&noRejected") {
		t.Errorf("requests for a version without CVEs: %q", got)
	}
	if r = lookup(t, c, Query{CPE: php743, Offset: 99}); len(r.CVEs) != 0 || *r.Total != 5 {
		t.Errorf("past the end = %+v", r)
	}
}

// Every way a lookup can come back empty must say why, and give no total unless
// a version was compared.
func TestNothingFoundSaysWhy(t *testing.T) {
	f := &fakeNVD{
		products: []string{
			"a:php:php:7.4.3", "a:php:php:8.0.0", "a:apache:http_server:2.4.49", "a:apache:http_server:1.0|httpd", "a:icing:mod_http2:2.0.8", "a:icing:apache_httpd_plugin:2.0.8",
			"a:f5:nginx:1.18.0", "!a:igor_sysoev:nginx:1.18.0", "a:quiet:quietd:1.0",
			"a:one:twin:1.0", "a:two:twin:1.0", "a:new:renamed:1.0", "!a:older:renamed:1.0",
		},
		cves: []obj{
			cve("CVE-2026-1001", "2026-01-01", php743, 5, nil),
			cve("CVE-2026-1002", "2026-01-01", f5118, 5, nil),
			cve("CVE-2026-1003", "2026-01-01", "cpe:2.3:a:new:renamed:1.0:*:*:*:*:*:*:*", 5, nil),
		},
	}
	c := start(t, f)
	for name, tt := range map[string]struct {
		q          Query
		status     Status
		product    string
		candidates []string
		warn       []string
	}{
		"product known, version clean": {
			q: Query{CPE: "cpe:/a:php:php:8.0.0"}, status: StatusNone, product: "php:php",
			warn: []string{"NVD has 1 CVEs for php:php, but links none to this version"},
		},
		"product known, version not": {
			q: Query{CPE: "cpe:/a:php:php:9.9.9"}, status: StatusUnlisted, product: "php:php",
			warn: []string{"NVD has 1 CVEs for php:php, but links none to this version", "no version 9.9.9 of php:php"},
		},
		"product without any CVE": {
			q: Query{Product: "quietd", Version: "1.0"}, status: StatusNoCVEs, product: "quiet:quietd",
			warn: []string{`found no CVE that mentions "quietd"`},
		},
		"unknown product": {q: Query{Product: "nosuch", Version: "1.0"}, status: StatusUnknown},
		"unknown CPE": {
			q: Query{CPE: "cpe:/a:nobody:nosuch:1.0"}, status: StatusUnknown,
			warn: []string{"no CVE for any version of nobody:nosuch"},
		},
		"nmap's name for Apache": {
			q: Query{Product: "Apache httpd", Version: "2.4.49"}, status: StatusUnknown,
			candidates: []string{"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "cpe:2.3:a:icing:apache_httpd_plugin:2.4.49:*:*:*:*:*:*:*"},
		},
		"a product that only mentions the name is not used": {
			q: Query{Product: "http2", Version: "2.0.8"}, status: StatusUnknown,
			candidates: []string{"cpe:2.3:a:icing:mod_http2:2.0.8:*:*:*:*:*:*:*"},
		},
		"a candidate that several searches find": {
			q: Query{Product: "Apache httpd", Version: "2.0.8"}, status: StatusUnknown,
			candidates: []string{"cpe:2.3:a:icing:apache_httpd_plugin:2.0.8:*:*:*:*:*:*:*", "cpe:2.3:a:apache:http_server:2.0.8:*:*:*:*:*:*:*"},
		},
		"a distribution's build of an unknown product": {q: Query{Product: "nosuch", Version: "1.0-4ubuntu2"}, status: StatusUnknown},
		"two products of one name": {
			q: Query{Product: "twin", Version: "1.0"}, status: StatusAmbiguous,
			candidates: []string{"cpe:2.3:a:one:twin:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:two:twin:1.0:*:*:*:*:*:*:*"},
		},
		"nmap's vendor for nginx": {
			q: Query{CPE: "cpe:/a:igor_sysoev:nginx:1.18.0"}, status: StatusMatched, product: "f5:nginx",
			warn: []string{"NVD calls igor_sysoev:nginx f5:nginx"},
		},
		"another vendor NVD does not use": {
			q: Query{CPE: "cpe:/a:old:renamed:1.0"}, status: StatusMatched, product: "new:renamed",
			warn: []string{"no version 1.0 of old:renamed, but it has that version of new:renamed"},
		},
		"another vendor, and a version NVD does not list": {
			q: Query{CPE: "cpe:/a:old:renamed:3.0"}, status: StatusUnlisted, product: "new:renamed",
			warn: []string{"no CVE for any version of old:renamed", "Used new:renamed, which NVD calls \"renamed\" too", "NVD has 1 CVEs for new:renamed, but links none", "no version 3.0"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := lookup(t, c, tt.q)
			if r.Status != tt.status || !slices.Equal(r.Candidates, tt.candidates) {
				t.Errorf("status %s, candidates %q; want %s, %q", r.Status, r.Candidates, tt.status, tt.candidates)
			}
			if (r.Matched != nil) != (tt.product != "") || r.Matched != nil && r.Matched.Product != tt.product {
				t.Errorf("matched = %+v, want %q", r.Matched, tt.product)
			}
			if compared := r.Status == StatusMatched || r.Status == StatusNone; (r.Total != nil) != compared || (r.Exploited != nil) != compared || (r.NotAnalyzed != nil) != compared {
				t.Errorf("counts without a compared version, or none with one: %+v", r)
			}
			if len(r.Warnings) != len(tt.warn) {
				t.Fatalf("warnings = %q, want %q", r.Warnings, tt.warn)
			}
			for i, w := range tt.warn {
				if !strings.Contains(r.Warnings[i], w) {
					t.Errorf("warning %q lacks %q", r.Warnings[i], w)
				}
			}
		})
	}
}

// Scanners pair PHP with the version of its web server, which matches plenty of
// CVEs that have nothing to do with the target.
func TestVersionOfOtherSoftwareIsFlagged(t *testing.T) {
	const wrong = "cpe:2.3:a:php:php:2.4.41:*:*:*:*:*:*:*"
	c := start(t, &fakeNVD{products: []string{"a:php:php:7.4.3"}, cves: []obj{cve("CVE-2026-1001", "2026-01-01", wrong, 5, nil)}})
	r := lookup(t, c, Query{CPE: "cpe:/a:php:php:2.4.41"})
	if r.Status != StatusMatched || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "no version 2.4.41 of php:php") {
		t.Errorf("status %s, warnings %q", r.Status, r.Warnings)
	}
}

// testPage is the page size in tests that need more than one page.
const testPage = 4

func startPaged(t *testing.T, f *fakeNVD) *Client {
	c := start(t, f)
	c.pageSize = testPage
	return c
}

func TestLookupReadsEveryPage(t *testing.T) {
	f := &fakeNVD{products: []string{"a:php:php:7.4.3"}}
	for i := range testPage*maxCVEPages + 1 {
		c := cve(fmt.Sprintf("CVE-2026-%d", 10000+i), "2026-01-01", php743, 5, nil)
		if i == 2*testPage {
			c["cisaExploitAdd"] = "2026-02-02"
		}
		f.cves = append(f.cves, c)
	}
	all := f.cves
	f.cves = all[:2*testPage+1]
	r := lookup(t, startPaged(t, f), Query{CPE: php743, Limit: 1})
	if *r.Total != 2*testPage+1 || *r.Exploited != 1 || ids(r.CVEs) != strconv.Itoa(10000+2*testPage) || len(r.Warnings) != 0 {
		t.Errorf("total %d, exploited %d, first %s, warnings %q", *r.Total, *r.Exploited, ids(r.CVEs), r.Warnings)
	}
	f.cves = all
	r = lookup(t, startPaged(t, f), Query{CPE: php743, Limit: 1})
	if *r.Total != len(all) || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "Only 20 of the 21 CVEs were read") {
		t.Errorf("total %d, warnings %q", *r.Total, r.Warnings)
	}
}

func TestPendingReadsTheNewest(t *testing.T) {
	for _, tt := range []struct {
		total int
		since string
		found string
		pages []string
	}{
		{testPage, "", "10000 10003", []string{"0"}},
		{testPage + 1, "", "10000 10004", []string{"0", "4"}},
		{3 * testPage, "", "10000 10011", []string{"0", "4", "8"}},
		{3*testPage + 1, "2026-01-02", "10012", []string{"0", "5", "9"}},
	} {
		f := &fakeNVD{products: []string{"a:php:php:7.4.3"}}
		for i := range tt.total {
			c := cve(fmt.Sprintf("CVE-2026-%d", 10000+i), "2026-01-02", "cpe:2.3:a:other:php_thing:1:*:*:*:*:*:*:*", 0, nil)
			if i == 0 || i == tt.total-1 {
				c = cve(c["id"].(string), "2026-01-02", "", float64(9-min(i, 1)), by("php", "php"))
			}
			f.cves = append(f.cves, c)
		}
		r := lookup(t, startPaged(t, f), Query{CPE: php743})
		if got := ids(r.NotAnalyzed.CVEs); got != tt.found || r.NotAnalyzed.Since != tt.since {
			t.Errorf("%d results: found %s since %q, want %s since %q", tt.total, got, r.NotAnalyzed.Since, tt.found, tt.since)
		}
		var pages []string
		for _, q := range f.queries() {
			if v, _ := url.ParseQuery(q[strings.Index(q, "?")+1:]); v.Get("keywordSearch") == "php" && strings.HasPrefix(q, "/cves") {
				pages = append(pages, max(v.Get("startIndex"), "0"))
			}
		}
		if !slices.Equal(pages, tt.pages) {
			t.Errorf("%d results: read pages at %q, want %q", tt.total, pages, tt.pages)
		}
	}
}

func TestFailures(t *testing.T) {
	status := func(code int, message string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("message", message)
			w.WriteHeader(code)
			return true
		}
	}
	body := func(s string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			fmt.Fprint(w, s)
			return true
		}
	}
	for name, tt := range map[string]struct {
		fail  func(http.ResponseWriter, *http.Request) bool
		want  string
		tries int
	}{
		"bad key":        {status(404, "Invalid apiKey."), "NVD refused the API key (ARTEX_NVD_API_KEY)", 1},
		"bad request":    {status(404, "Invalid cpeName parameter"), "Invalid cpeName parameter", 1},
		"rate limit 403": {status(403, ""), "NVD allows 1000 requests per 30 seconds", 2},
		"rate limit 429": {status(429, ""), "ARTEX_NVD_API_KEY, a free key", 2},
		"unavailable":    {status(503, ""), "NVD did not answer: 503", 2},
		"redirect":       {status(302, ""), "NVD refused the request: 302", 1},
		"not JSON":       {body("<html>"), "NVD did not answer in full", 2},
		"cut off":        {body(`{"totalResults":0,"vulner`), "NVD did not answer in full", 2},
		"short":          {body(`{"totalResults":9,"vulnerabilities":[]}`), "incomplete", 1},
		"negative":       {body(`{"totalResults":-3}`), "incomplete", 1},
		"too many":       {body(`{"totalResults":0,"vulnerabilities":[{"cve":{"id":"CVE-2026-1"}}]}`), "incomplete", 1},
		"no count":       {body(`{}`), "no result count", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := phpNVD()
			f.fail = tt.fail
			c := start(t, f)
			r, err := c.Lookup(context.Background(), Query{CPE: php743})
			if r != nil || err == nil || !strings.Contains(err.Error(), tt.want) || errors.Is(err, ErrInput) {
				t.Errorf("result %+v, error %v, want %q", r, err, tt.want)
			}
			if got := len(f.queries()); got != tt.tries {
				t.Errorf("%d requests, want %d", got, tt.tries)
			}
			// A failure is not remembered.
			f.mu.Lock()
			f.fail = nil
			f.mu.Unlock()
			if r := lookup(t, c, Query{CPE: php743}); *r.Total != 5 {
				t.Errorf("total after recovery = %d", *r.Total)
			}
		})
	}
}

// What only adds to the answer may fail without losing it, but not unsaid.
func TestPartFailureIsSaid(t *testing.T) {
	f := phpNVD()
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		if q := r.URL.Query(); r.URL.Path == "/cves/2.0" && q.Has("keywordSearch") || q.Has("cpeMatchString") {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		return false
	}
	r := lookup(t, start(t, f), Query{Product: "PHP", Version: "7.4.3"})
	if *r.Total != 5 || r.NotAnalyzed != nil || len(r.Warnings) != 2 ||
		!strings.Contains(r.Warnings[0], "Could not check that the product has this version") ||
		!strings.Contains(r.Warnings[1], "recent ones may be missing") {
		t.Errorf("total %d, not analyzed %+v, warnings %q", *r.Total, r.NotAnalyzed, r.Warnings)
	}

	f = phpNVD()
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("cpeName") {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		return false
	}
	if r, err := start(t, f).Lookup(context.Background(), Query{Product: "PHP", Version: "7.4.3"}); err == nil {
		t.Errorf("got %+v without the version's CVEs", r)
	}

	// Which product is meant decides what an empty answer says, so that may not.
	f = phpNVD()
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("virtualMatchString") {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		return false
	}
	if r, err := start(t, f).Lookup(context.Background(), Query{CPE: "cpe:/a:php:php:1.0"}); err == nil {
		t.Errorf("got %+v without knowing whether NVD has the product", r)
	}
}

func TestRetryRecovers(t *testing.T) {
	f := phpNVD()
	seen := map[string]bool{}
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		first := !seen[r.URL.RawQuery]
		seen[r.URL.RawQuery] = true
		if first {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return first
	}
	if r := lookup(t, start(t, f), Query{CPE: php743}); *r.Total != 5 || len(r.Warnings) != 0 {
		t.Errorf("total %d, warnings %q", *r.Total, r.Warnings)
	}
}

// NVD also refuses when others behind the same address used up its limit.
func TestRefusedRequestWaitsAndTriesAgain(t *testing.T) {
	f := phpNVD()
	refused := 0
	f.fail = func(w http.ResponseWriter, _ *http.Request) bool {
		if refused > 0 {
			return false
		}
		refused++
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	c := start(t, f)
	c.window = 200 * time.Millisecond
	began := time.Now()
	if r := lookup(t, c, Query{CPE: php743}); *r.Total != 5 || len(r.Warnings) != 0 {
		t.Errorf("total %d, warnings %q", *r.Total, r.Warnings)
	}
	if took := time.Since(began); took < c.window {
		t.Errorf("tried again after %s, within the window of %s", took, c.window)
	}

	// With no time left to wait it says why at once.
	refused = 0
	c = start(t, f)
	c.window = time.Hour
	if _, err := c.Lookup(context.Background(), Query{CPE: php743}); err == nil || !strings.Contains(err.Error(), "refused this one (429") {
		t.Errorf("error = %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	c := New("")
	if c.perWindow != 5 || New("key").perWindow != 50 || c.window < 30*time.Second {
		t.Fatalf("limits: %d and %d per %s", c.perWindow, New("key").perWindow, c.window)
	}
	f := phpNVD()
	c = start(t, f)
	c.perWindow, c.window = 2, 150*time.Millisecond
	began := time.Now()
	lookup(t, c, Query{CPE: php743}) // 3 requests
	if took := time.Since(began); took < c.window {
		t.Errorf("3 requests took %s, with 2 allowed per %s", took, c.window)
	}

	// A wait that cannot end in time fails at once, and says how to avoid it.
	c = start(t, f)
	c.perWindow, c.window = 0, time.Hour
	c.sent = []time.Time{time.Now()}
	began = time.Now()
	_, err := c.Lookup(context.Background(), Query{CPE: php743})
	if err == nil || !strings.Contains(err.Error(), "too many lookups are waiting") || time.Since(began) > 5*time.Second {
		t.Errorf("after %s: %v", time.Since(began), err)
	}
}

func TestCanceledLookupStops(t *testing.T) {
	c := start(t, phpNVD())
	c.perWindow, c.window = 0, time.Minute
	c.sent = []time.Time{time.Now()}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	began := time.Now()
	if _, err := c.Lookup(ctx, Query{CPE: php743}); !errors.Is(err, context.Canceled) || time.Since(began) > 5*time.Second {
		t.Errorf("after %s: %v", time.Since(began), err)
	}
}

func TestRequestHeaders(t *testing.T) {
	f := phpNVD()
	srv := httptest.NewServer(f)
	defer srv.Close()
	// The recording proxy, which would store the lookups as target traffic.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	c := New(" secret-key ")
	// Not a loopback name, since those never go through a proxy.
	c.url = "http://nvd.test/"
	c.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "nvd.test:80" {
			return nil, fmt.Errorf("connected to %s instead of NVD", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	lookup(t, c, Query{CPE: php743})
	for _, r := range f.requests {
		if r.Header.Get("apiKey") != "secret-key" || strings.Contains(r.URL.String(), "secret-key") {
			t.Errorf("%s: apiKey header %q", r.URL, r.Header.Get("apiKey"))
		}
		if got := r.Header.Get("User-Agent"); got != "artex-cc" {
			t.Errorf("User-Agent = %q", got)
		}
	}
	if c.http.Transport.(*http.Transport).Proxy != nil {
		t.Error("the client uses the environment's proxy")
	}
	if New("").url != "https://services.nvd.nist.gov/rest/json/" {
		t.Error("the client does not ask NVD")
	}
}

// Following a redirect would take the API key to another host.
func TestRedirectIsNotFollowed(t *testing.T) {
	other := phpNVD()
	elsewhere := httptest.NewServer(other)
	defer elsewhere.Close()
	f := phpNVD()
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, elsewhere.URL+r.URL.String(), http.StatusFound)
		return true
	}
	if r, err := start(t, f).Lookup(context.Background(), Query{CPE: php743}); err == nil {
		t.Errorf("got %+v through a redirect", r)
	}
	if got := other.queries(); len(got) != 0 {
		t.Errorf("the other host was asked %q", got)
	}
}

func TestCacheExpiresAndStaysSmall(t *testing.T) {
	c := New("")
	n := 0
	get := func(key string) int {
		v, _ := remember(context.Background(), c, key, func() (int, error) { n++; return n, nil })
		return v
	}
	for range 2 {
		if got := get("a"); got != 1 {
			t.Errorf("got %d, want the remembered 1", got)
		}
	}
	c.cache["a"] = cached{time.Now().Add(-cacheFor), 1, 0}
	if get("a") != 2 {
		t.Error("an old answer was used")
	}
	for i := range cacheEntries + 10 {
		get(strconv.Itoa(i))
	}
	if _, old := c.cache["a"]; len(c.cache) != cacheEntries || old {
		t.Errorf("%d entries, oldest kept %v", len(c.cache), old)
	}
}

func TestInvalidInput(t *testing.T) {
	f := phpNVD()
	c := start(t, f)
	for _, q := range []Query{
		{}, {Version: "1"}, {Product: "php"}, {Product: " - ", Version: "1"}, {CPE: "cpe:/a:php:php"},
		{CPE: "cpe:/a:php:php:-"}, {CPE: "cpe:/a:php:php:*"}, {CPE: "php"}, {CPE: "cpe:/x:php:php:1"}, {CPE: "cpe:/a:php::1"}, {CPE: "cpe:/a:php:%20:1"},
		{CPE: "cpe:2.3:a:php:php:7.4.*:p1"}, {CPE: php743, Product: "OpenSSH"}, {Product: "TCP/IP"}, {CPE: "cpe:/a:php:php:latest:p1"},
		{Product: "php", Version: "9.6.0 or later"}, {Product: "samba", Version: "3.X - 4.X"}, {Product: "php", Version: "7.x"},
		{Product: "php", Version: "< 7.4"}, {Product: "php", Version: "latest"}, {Product: strings.Repeat("a", 201), Version: "1"},
	} {
		if r, err := c.Lookup(context.Background(), q); !errors.Is(err, ErrInput) {
			t.Errorf("Lookup(%+v) = %+v, %v; want ErrInput", q, r, err)
		}
	}
	for _, id := range []string{"", "2021-41773", "CVE-2021-1&x=y", "CVE-21-41773"} {
		if _, err := c.Get(context.Background(), id); !errors.Is(err, ErrInput) {
			t.Errorf("Get(%q): %v, want ErrInput", id, err)
		}
	}
	if got := f.queries(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
}

func TestCPENames(t *testing.T) {
	for in, want := range map[string]string{
		"cpe:/a:apache:http_server:2.4.49":                      "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
		"CPE:/a:OpenBSD:OpenSSH:8.2p1":                          "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*",
		"cpe:/o:cisco:ios:15.1%284%29m4":                        `cpe:2.3:o:cisco:ios:15.1\(4\)m4:*:*:*:*:*:*:*`,
		`cpe:2.3:o:cisco:ios:15.1\(4\)m4:*:*:*:*:*:*:*`:         `cpe:2.3:o:cisco:ios:15.1\(4\)m4:*:*:*:*:*:*:*`,
		`cpe:2.3:a:x:a\:b:1.0:rc1:*:*:*:*:*:*`:                  `cpe:2.3:a:x:a\:b:1.0:rc1:*:*:*:*:*:*`,
		"cpe:2.3:a:openssl:openssl:1.1.1k":                      "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*",
		"cpe:2.3:a:php:php:7.4.3:-:*:*:*:*:*:*":                 php743,
		"cpe:/a:isc:bind:9.11.4-p2":                             "cpe:2.3:a:isc:bind:9.11.4:p2:*:*:*:*:*:*",
		"cpe:/a:sudo_project:sudo:v1.8.31":                      "cpe:2.3:a:sudo_project:sudo:1.8.31:*:*:*:*:*:*:*",
		"cpe:2.3:a:nodejs:node.js:18.0.0:*:*:*:lts:*:*:*":       "cpe:2.3:a:nodejs:node.js:18.0.0:*:*:*:*:*:*:*",
		"cpe:/a:mariadb:mariadb:10.3.25-0ubuntu0.20.04.1:extra": "cpe:2.3:a:mariadb:mariadb:10.3.25:extra:*:*:*:*:*:*",
	} {
		n, err := parseCPE(in)
		if update := n.update; err == nil {
			_, _, err = n.setVersion(n.version)
			n.update = max(n.update, update)
		}
		if err != nil || n.cpe() != want {
			t.Errorf("%s = %s, %v; want %s", in, n.cpe(), err, want)
		}
	}
}

func TestVersionsAsReported(t *testing.T) {
	for in, want := range map[string]string{
		"8.2p1 Ubuntu 4ubuntu0.5":                   "8.2 p1 packaged",
		"8.2p1-4ubuntu0.5":                          "8.2 p1 packaged",
		"1:8.2p1-4":                                 "8.2 p1 packaged",
		"9.2p1 Debian 2+deb12u2":                    "9.2 p1 packaged",
		"9.2p1-2+deb12u2":                           "9.2 p1 packaged",
		"7.4.3-4ubuntu2.18":                         "7.4.3 packaged",
		"8.0.21-0ubuntu0.20.04.4":                   "8.0.21 packaged",
		"2.4.6-97.el7.centos":                       "2.4.6 packaged",
		"5.5.5-10.3.25-MariaDB-0ubuntu0.":           "10.3.25 packaged",
		"10.3.25-MariaDB":                           "10.3.25",
		"5.5.5-10.3.23":                             "10.3.23",
		"5.5.5":                                     "5.5.5",
		"1.18.0 (Ubuntu)":                           "1.18.0 packaged",
		"6.9.10-14":                                 "6.9.10-14", // ImageMagick's own
		"5.3.3-7+squeeze19":                         "5.3.3 packaged",
		"5.7.33-0ubuntu0.16.04.1-log":               "5.7.33 packaged",
		"9.18.24-1-Debian":                          "9.18.24 packaged",
		"9.10.3-P4-Ubuntu":                          "9.10.3 p4 packaged",
		"9.11.4-P2-RedHat-9.11.4-26.P2.el7":         "9.11.4 p2 packaged",
		"5.3.6-pl0-gentoo":                          "5.3.6 packaged",
		"5.7.33-log":                                "5.7.33 cut",
		"8.0.21-debug":                              "8.0.21 cut",
		"8.0.21-commercial":                         "8.0.21 cut",
		"5.0.51a-community-nt":                      "5.0.51a cut",
		"5.7.33-enterprise-commercial-advanced-log": "5.7.33 cut",
		"5.6.51-cll-lve":                            "5.6.51 cut",
		"5.7.44-google-log":                         "5.7.44 cut",
		"5.7.44-azure-log":                          "5.7.44 cut",
		"5.7.44-rds.20240408-log":                   "5.7.44 cut",
		"1.0.2k-fips":                               "1.0.2k cut",
		"0.9.8e-FIPS-rhel5":                         "0.9.8e cut",
		"15.00.2000.00; RTM":                        "15.00.2000.00 cut",
		"1.1.1-pre9":                                "1.1.1 pre9",
		"1.0.0-fips-beta4":                          "1.0.0 beta4 cut",
		"10.3.0-enterprise-rc1":                     "10.3.0 rc1 cut",
		"8.3.0~rc1-1+b1":                            "8.3.0 rc1 packaged",
		"1.1.1~~pre9-1":                             "1.1.1 pre9 cut",
		"5:24.0.0~rc.2-1~debian.12~bookworm":        "24.0.0 rc2 packaged",
		"16~rc1-1.pgdg120+1":                        "16 rc1 packaged",
		"3.0.0-0.beta1.1.el9":                       "3.0.0 beta1 packaged",
		"1:3.0.0-0.beta1.1.el9":                     "3.0.0 beta1 packaged",
		"2.4.0+really2.3.1-1":                       "2.3.1 packaged",
		"2.4.0+really2.3.1-1ubuntu1":                "2.3.1 packaged",
		"1:9.11.5.P4+dfsg-5.1+deb10u5":              "9.11.5 p4 packaged",
		"8.0.0 RC1":                                 "8.0.0 rc1",
		"5.5 beta 2":                                "5.5 beta2",
		"2012 R2":                                   "2012 r2",
		"10.3.6 SP2":                                "10.3.6 sp2",
		"7.0 Update 3":                              "7.0 update3",
		"5.7.33-1debug":                             "5.7.33-1debug",
		"1.2.3+arc5":                                "1.2.3 cut",
		"1.18.0 (Unix)":                             "1.18.0",
		"9.8.2rc1-RedHat-9.8.2-0.17.rc1.el6_4.6":    "9.8.2 rc1 packaged",
		"3.0.0-beta1-fips":                          "3.0.0 beta1 cut",
		"8.0.0 (RC1)":                               "8.0.0 rc1",
		"2012 R2 Datacenter":                        "2012 r2 cut",
		"1.9.7 r1800392":                            "1.9.7 cut",
		"1:3.0~really1.2-1":                         "1.2 packaged",
		"2.0-logical":                               "2.0-logical",
		"7.10.2-SNAPSHOT":                           "7.10.2-snapshot", // not 7.10.2 yet
		"9.4.31.v20200723":                          "9.4.31 20200723",
		"1.1.1k":                                    "1.1.1k",
		"V2.4":                                      "2.4",
	} {
		var n name
		packaged, cut, err := n.setVersion(in)
		got := strings.TrimSpace(n.version + " " + n.update)
		if packaged {
			got += " packaged"
		}
		if cut {
			got += " cut"
		}
		if err != nil || got != want {
			t.Errorf("setVersion(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"8.0+", "2.4.0-2.4.9", "2.4.0 - 2.4.9", "2.4.0 through 2.4.49", "2.4.0 to 2.4.49", "2.4.1 and later", "2.4.1 or newer",
		"2.4.49, 2.4.50", "~2.4", "2.4.?", "2.4.*", ">=2.4", "7.x", "3.X - 4.X", "before 7.4", "latest", "-", "",
	} {
		var n name
		if _, _, err := n.setVersion(in); err == nil {
			t.Errorf("setVersion(%q) took %+v for one exact version", in, n)
		}
	}
}

func TestNamesDifferingOnlyInSigns(t *testing.T) {
	for _, tt := range []struct {
		cpe, called string
		want        bool
	}{
		{"cpe:/a:notepad-plus-plus:notepad++", "Notepad", false},
		{"cpe:/a:notepad-plus-plus:notepad++", "Notepad++", true},
		{"cpe:/a:x:c", "C#", false},
		{"cpe:/a:nodejs:node.js", "NodeJS", true},
		{"cpe:/a:apache:http_server", "Apache HTTP Server", true},
	} {
		if n, _ := parseCPE(tt.cpe); n.calls(tt.called) != tt.want {
			t.Errorf("%s calls(%q) = %v", tt.cpe, tt.called, !tt.want)
		}
	}
}

func TestSoldAs(t *testing.T) {
	for _, tt := range []struct {
		cpe, vendor, product string
		want                 kinship
	}{
		{"cpe:/a:f5:nginx", "F5", "NGINX Open Source", related},
		{"cpe:/a:f5:nginx", "0xJacky", "nginx-ui", unrelated},
		{"cpe:/a:apache:http_server", "Apache Software Foundation", "Apache HTTP Server", same},
		{"cpe:/a:apache:http_server", "Apache Software Foundation", "Apache Traffic Server", unrelated},
		{"cpe:/a:php:php", "PHP Group", "PHP", same},
		{"cpe:/a:php:php", "nette", "php-generator", unrelated},
		{"cpe:/a:apache:http_server", "n/a", "Apache HTTP Server", same},
		{"cpe:/a:apache:http_server", "Acme", "HTTP Server Pro", unrelated},
		{"cpe:/a:php:php", "phpMyAdmin", "phpMyAdmin", unrelated},
		{"cpe:/a:openssl:openssl", "Red Hat", "Red Hat Enterprise Linux 9", unrelated},
		{"cpe:/a:haxx:curl", "curl", "curl", same},
		{"cpe:/a:postgresql:postgresql", "n/a", "PostgreSQL", same},
		{"cpe:/a:sudo_project:sudo", "sudo", "Sudo", same},
		{"cpe:/a:nodejs:node.js", "nodejs", "node", same},
		{"cpe:/a:nodejs:node.js", "nodejs", "", unrelated},
		{"cpe:/a:openbsd:openssh", "n/a", "n/a", unrelated},
		{"cpe:/a:openbsd:openssh", "", "", unrelated},
		{"cpe:/o:linux:linux_kernel", "Linux", "Linux", same},
		{"cpe:/o:linux:linux_kernel", "Bitdefender", "Endpoint Security Tools for Linux", unrelated},
	} {
		n, _ := parseCPE(tt.cpe)
		if got := n.soldAs(tt.vendor, tt.product); got != tt.want {
			t.Errorf("%s soldAs(%q, %q) = %v", tt.cpe, tt.vendor, tt.product, got)
		}
	}
}

func TestAffectedVersions(t *testing.T) {
	const all, windows, other = "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "cpe:2.3:a:other:app:1.0:*:*:*:*:*:*:*"
	host := obj{"vulnerable": false, "criteria": windows}
	php, _ := parseCPE(php743)
	for name, tt := range map[string]struct {
		configs            []obj
		versions, onlyWith []string
	}{
		"bounds": {
			configs: []obj{config([]obj{
				vulnerable(all, "versionStartIncluding", "7.4.0", "versionEndExcluding", "7.4.33"),
				vulnerable(all, "versionStartExcluding", "8.0", "versionEndIncluding", "8.1"),
				vulnerable(other), {"vulnerable": false, "criteria": php743}, vulnerable(all), vulnerable("cpe:2.3:a:php:php:-:*:*:*:*:*:*:*"), vulnerable("cpe:2.3:a:php:php:8.2.0:rc1:*:*:*:*:*:*"),
			})},
			versions: []string{"from 7.4.0 before 7.4.33", "after 8.0 through 8.1", "all versions", "unspecified version", "8.2.0 rc1"},
		},
		"only on Windows": {
			configs:  []obj{config([]obj{vulnerable(all, "versionEndExcluding", "8")}, []obj{host})},
			versions: []string{"before 8"}, onlyWith: []string{"microsoft:windows"},
		},
		"on Windows or anywhere": {
			configs:  []obj{config([]obj{vulnerable(all, "versionEndExcluding", "8")}, []obj{host}), config([]obj{vulnerable(all, "versionEndExcluding", "7")})},
			versions: []string{"before 8", "before 7"},
		},
		"only on Windows, and another product elsewhere": {
			configs:  []obj{config([]obj{vulnerable(all, "versionEndExcluding", "8")}, []obj{host}), config([]obj{vulnerable(other)})},
			versions: []string{"before 8"}, onlyWith: []string{"microsoft:windows"},
		},
		"on Windows or on another app": {
			configs:  []obj{config([]obj{vulnerable(all)}, []obj{host}), config([]obj{vulnerable(all)}, []obj{vulnerable(other)})},
			versions: []string{"all versions"}, onlyWith: []string{"microsoft:windows", "other:app"},
		},
		"with an app on Windows": {
			configs:  []obj{config([]obj{vulnerable(all)}, []obj{host}, []obj{vulnerable(other)})},
			versions: []string{"all versions"}, onlyWith: []string{"microsoft:windows and other:app"},
		},
		"another product's condition": {
			configs:  []obj{config([]obj{vulnerable(other)}, []obj{host}), config([]obj{vulnerable(all, "versionEndExcluding", "7")})},
			versions: []string{"before 7"},
		},
	} {
		raw, _ := json.Marshal(obj{"configurations": tt.configs})
		var r record
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if versions, with := r.versionsOf(php); !slices.Equal(versions, tt.versions) || !slices.Equal(with, tt.onlyWith) {
			t.Errorf("%s: versions %q, only with %q; want %q, %q", name, versions, with, tt.versions, tt.onlyWith)
		}
	}

	var many []string
	for i := range maxAffected + 3 {
		many = append(many, strconv.Itoa(i))
	}
	if got := capList(many); len(got) != maxAffected+1 || got[maxAffected] != "and 3 more" {
		t.Errorf("capList = %q", got)
	}
}

func TestAuthorsVersions(t *testing.T) {
	for want, in := range map[string]string{
		"before 10.1":                           `{"defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"10.1","status":"affected"}]}`,
		"from 9.5 through 9.7; 9.9":             `{"versions":[{"version":"9.5","lessThanOrEqual":"9.7","status":"affected"},{"version":"9.9","status":"affected"},{"version":"9.8","status":"unaffected"}]}`,
		"through 10.6":                          `{"versions":[{"version":"0","lessThanOrEqual":"10.6","status":"affected"}]}`,
		"all versions except from 2.0 before 3": `{"defaultStatus":"affected","versions":[{"version":"2.0","lessThan":"3","status":"unaffected"}]}`,
		"all versions":                          `{"defaultStatus":"affected"}`,
		"versions not given":                    `{"defaultStatus":"unknown"}`,
		"from R36 on":                           `{"versions":[{"version":"R36","lessThan":"*","status":"affected"}]}`,
		"all versions except from 7 on":         `{"defaultStatus":"affected","versions":[{"version":"7","lessThanOrEqual":"*","status":"unaffected"}]}`,
		"from 5.4 before 5.4.200":               `{"versions":[{"version":"1da177e4","lessThan":"9f3c","versionType":"git","status":"affected"},{"version":"5.4","lessThan":"5.4.200","versionType":"semver","status":"affected"}]}`,
		"given as git commits":                  `{"versions":[{"version":"1da177e4","lessThan":"9f3c","versionType":"git","status":"affected"}]}`,
	} {
		var a affected
		if err := json.Unmarshal([]byte(in), &a); err != nil {
			t.Fatal(err)
		}
		if got := a.versions(); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}

func TestOpenEndFromZeroIsAllVersions(t *testing.T) {
	for _, in := range []string{`{"versions":[{"version":"0","lessThan":"*","status":"affected"}]}`, `{"versions":[{"lessThanOrEqual":"*","status":"affected"}]}`} {
		var a affected
		if err := json.Unmarshal([]byte(in), &a); err != nil || a.versions() != "all versions" {
			t.Errorf("%s = %q, %v", in, a.versions(), err)
		}
	}
}

// One record can list thousands of ranges, and an agent reads the answer.
func TestAuthorsVersionsAreCapped(t *testing.T) {
	var versions []obj
	for i := range 3000 {
		versions = append(versions, obj{"version": strconv.Itoa(i), "status": "affected"})
	}
	raw, _ := json.Marshal(obj{"versions": versions})
	var a affected
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if got := a.versions(); !strings.HasSuffix(got, "and 2988 more") {
		t.Errorf("%d bytes: %.80s", len(got), got)
	}
	a.DefaultStatus = "affected"
	for i := range a.Versions {
		a.Versions[i].Status = "unaffected"
	}
	if got := a.versions(); !strings.HasPrefix(got, "all versions except") || !strings.HasSuffix(got, "and 2988 more") {
		t.Errorf("%d bytes: %.80s", len(got), got)
	}
}

func TestClosestProductCounts(t *testing.T) {
	r := record{}
	if err := json.Unmarshal([]byte(`{"affected":[{"affectedData":[{"vendor":"F5","product":"NGINX"},{"vendor":"F5","product":"NGINX Plus"}]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	n, _ := parseCPE(f5118)
	if out, closest, anonymous := r.versionsBy(n.soldAs); len(out) != 2 || closest != same || anonymous {
		t.Errorf("%q, %v, %v", out, closest, anonymous)
	}
}

// The update in a CPE is part of the version, and so is the kind of product.
func TestUpdateAndPartOfACPEAreUsed(t *testing.T) {
	const rc1 = "cpe:2.3:a:php:php:7.4.3:rc1:*:*:*:*:*:*"
	f := phpNVD()
	c := f.cves[0]
	f.cves = append(f.cves, cve("CVE-2026-1010", "2026-01-01", rc1, 5, nil))
	if r := lookup(t, start(t, f), Query{CPE: rc1}); r.Matched.CPE != rc1 || ids(r.CVEs) != "1010" {
		t.Errorf("matched %+v, CVEs %s", r.Matched, ids(r.CVEs))
	}

	raw, _ := json.Marshal(c)
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	hardware, _ := parseCPE("cpe:/h:php:php:7.4.3")
	if got, _ := rec.versionsOf(hardware); len(got) != 0 {
		t.Errorf("an application's versions for hardware: %q", got)
	}
}

func TestScores(t *testing.T) {
	for _, tt := range []struct {
		metrics, severity, vector string
		score                     float64
	}{
		{`{"cvssMetricV2":[{"baseSeverity":"MEDIUM","cvssData":{"baseScore":5.1,"vectorString":"AV:N"}}]}`, "medium", "AV:N", 5.1},
		{`{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}],"cvssMetricV2":[{"cvssData":{"baseScore":5}}]}`, "critical", "", 9.8},
		{`{"cvssMetricV40":[{"cvssData":{"baseScore":9.2,"baseSeverity":"CRITICAL","vectorString":"CVSS:4.0/AV:N/AC:H/E:X/MAV:X/U:X"}}]}`, "critical", "CVSS:4.0/AV:N/AC:H", 9.2},
		{`{}`, unscored, "", 0},
	} {
		var r record
		if err := json.Unmarshal([]byte(`{"metrics":`+tt.metrics+`}`), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.cve(); got.Severity != tt.severity || got.Vector != tt.vector || got.Score != tt.score {
			t.Errorf("%s = %s %s %v", tt.metrics, got.Severity, got.Vector, got.Score)
		}
	}
}

func TestLongDescriptionsAreCutInLists(t *testing.T) {
	long := strings.Repeat("a", maxListedDescription-1) + "é and more"
	f := &fakeNVD{products: []string{"a:php:php:7.4.3"}, cves: []obj{cve("CVE-2026-1001", "2026-01-01", php743, 5, obj{"descriptions": []obj{{"lang": "en", "value": long}}})}}
	c := start(t, f)
	for range 2 { // the kept answer stays whole
		if got := lookup(t, c, Query{CPE: php743}).CVEs[0].Description; got != strings.Repeat("a", maxListedDescription-1)+"..." {
			t.Errorf("description = %q", got)
		}
	}
	if got, err := c.Get(context.Background(), "CVE-2026-1001"); err != nil || got.Description != long {
		t.Errorf("Get = %+v, %v", got, err)
	}
}

func TestGet(t *testing.T) {
	refs := []obj{{"url": "https://example.test/poc", "tags": []string{"Exploit"}}}
	for i := range maxReferences {
		refs = append(refs, obj{"url": strconv.Itoa(i)})
	}
	f := &fakeNVD{cves: []obj{
		cve("CVE-2026-1001", "2026-01-01", php743, 5, obj{
			"references": refs, "cisaExploitAdd": "2026-01-02", "cisaRequiredAction": "Patch.",
			"cveTags":    []obj{{"tags": []string{"disputed"}}},
			"weaknesses": []obj{{"description": []obj{{"value": "CWE-79"}, {"value": "NVD-CWE-Other"}}}, {"description": []obj{{"value": "CWE-79"}}}},
		}),
		cve("CVE-2026-1002", "2026-01-01", "", 5, obj{"vulnStatus": "Received", "affected": by("Acme", "App", obj{"version": "1", "status": "affected"})["affected"]}),
	}}
	c := start(t, f)
	got, err := c.Get(context.Background(), " cve-2026-1001 ")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Disputed || got.RequiredAction != "Patch." || !slices.Equal(got.Weaknesses, []string{"CWE-79"}) || got.Status != "Analyzed" ||
		!slices.Equal(got.Affected, []string{"php:php: 7.4.3"}) || len(got.References) != maxReferences || got.References[0].Tags[0] != "Exploit" {
		t.Errorf("Get = %+v", got)
	}
	if got, err = c.Get(context.Background(), "CVE-2026-1002"); err != nil || got.Status != "Received" || !slices.Equal(got.Affected, []string{"Acme App: 1"}) {
		t.Errorf("not analyzed = %+v, %v", got, err)
	}
	if got, err = c.Get(context.Background(), "CVE-2026-9999"); err != nil || got != nil {
		t.Errorf("unknown id = %+v, %v", got, err)
	}
}

const (
	oldSQL = "cpe:2.3:a:mysql:mysql:5.1:*:*:*:*:*:*:*"
	newSQL = "cpe:2.3:a:oracle:mysql:8.0.21:*:*:*:*:*:*:*"
)

// The vendor nmap reports still has the CVEs of old versions, so an empty answer
// under it would hide those of the new one.
func TestOldVendorWithOldCVEs(t *testing.T) {
	f := &fakeNVD{
		products: []string{"a:mysql:mysql:5.1", "a:oracle:mysql:8.0.21", "a:oracle:mysql:8.0.210", "a:fork:mysql:8.0.210", "a:acme:mysql_tool:8.0.21"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", oldSQL, 5, nil), cve("CVE-2026-1002", "2026-01-01", newSQL, 5, nil)},
	}
	c := start(t, f)
	r := lookup(t, c, Query{CPE: "cpe:/a:mysql:mysql:8.0.21-0ubuntu0.20.04.4"})
	if r.Status != StatusMatched || r.Matched.CPE != newSQL || ids(r.CVEs) != "1002" || len(r.Warnings) != 2 ||
		!strings.Contains(r.Warnings[0], "no version 8.0.21 of mysql:mysql, but it has that version of oracle:mysql") ||
		!strings.Contains(r.Warnings[1], "a distribution's build of 8.0.21") {
		t.Errorf("status %s, matched %+v, CVEs %s, warnings %q", r.Status, r.Matched, ids(r.CVEs), r.Warnings)
	}
	if r = lookup(t, c, Query{CPE: oldSQL}); r.Matched.CPE != oldSQL || ids(r.CVEs) != "1001" || len(r.Warnings) != 0 {
		t.Errorf("the old version = %+v", r)
	}

	f.products = append(f.products, "a:percona:mysql:8.0.21")
	r = lookup(t, start(t, f), Query{CPE: "cpe:/a:mysql:mysql:8.0.21"})
	if r.Status != StatusAmbiguous || r.Total != nil || len(r.Candidates) != 2 {
		t.Errorf("with two of that name: %+v", r)
	}
}

// A product whose name fits but that NVD does not have in this version is often
// not the one meant, so its empty answer must not stand for the software.
func TestWrongProductOfTheRightName(t *testing.T) {
	const server, plugin = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "cpe:2.3:a:debian:apache:1.3:*:*:*:*:*:*:*"
	f := &fakeNVD{
		products: []string{
			"a:apache:http_server:2.4.49", "a:debian:apache:1.3", "a:acme:gate:10.0", "a:acme:gate_manager:10.0", "a:acme:gateway_server:8.0|gate", "a:microsoft:iis:10.0", "a:microsoft:internet_information_services:10.0",
			"a:dropbear_ssh_project:dropbear_ssh:2019.78", "!a:old:varnish:6.0.0", "a:new:varnish_cache:6.0.0",
		},
		cves: []obj{
			cve("CVE-2026-1001", "2026-01-01", server, 9, nil), cve("CVE-2026-1002", "2026-01-01", plugin, 5, nil),
			cve("CVE-2026-1003", "2026-01-01", "cpe:2.3:a:old:varnish:1.0:*:*:*:*:*:*:*", 5, nil),
		},
	}
	c := start(t, f)
	for _, tt := range []struct {
		q          Query
		status     Status
		candidates []string
	}{
		{Query{Product: "Apache", Version: "2.4.49"}, StatusAmbiguous, []string{server, "cpe:2.3:a:debian:apache:2.4.49:*:*:*:*:*:*:*"}},
		{Query{Product: "Apache/2.4.49 (Ubuntu)"}, StatusAmbiguous, []string{server, "cpe:2.3:a:debian:apache:2.4.49:*:*:*:*:*:*:*"}},
		{Query{Product: "Gate", Version: "10.0"}, StatusNoCVEs, []string{"cpe:2.3:a:acme:gate_manager:10.0:*:*:*:*:*:*:*", "cpe:2.3:a:acme:gateway_server:10.0:*:*:*:*:*:*:*"}},
		{Query{CPE: "cpe:/a:matt_johnston:dropbear_ssh_server:2019.78"}, StatusUnknown, []string{"cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78:*:*:*:*:*:*:*"}},
		{Query{CPE: "cpe:/a:old:varnish:6.0.0"}, StatusAmbiguous, []string{"cpe:2.3:a:new:varnish_cache:6.0.0:*:*:*:*:*:*:*", "cpe:2.3:a:old:varnish:6.0.0:*:*:*:*:*:*:*"}},
	} {
		r := lookup(t, c, tt.q)
		if r.Status != tt.status || !slices.Equal(r.Candidates, tt.candidates) || r.Total != nil || r.Exploited != nil {
			t.Errorf("%+v: status %s, total %v, candidates %q", tt.q, r.Status, r.Total, r.Candidates)
		}
	}

	const iis = "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"
	f.cves = append(f.cves, cve("CVE-2026-1005", "2026-01-01", iis, 5, nil))
	for _, q := range []Query{{Product: "Microsoft-IIS/10.0"}, {Product: "IIS", Version: "10.0"}, {CPE: "cpe:/a:microsoft:iis:10.0"}} {
		if r := lookup(t, start(t, f), q); r.Matched == nil || r.Matched.CPE != iis || ids(r.CVEs) != "1005" || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "NVD calls microsoft:iis") {
			t.Errorf("%+v: %+v", q, r)
		}
	}

	if r := lookup(t, start(t, f), Query{CPE: "cpe:/a:acme:iis:10.0"}); r.Matched == nil || r.Matched.CPE != iis || len(r.Warnings) != 2 {
		t.Errorf("under a wrong vendor: %+v", r)
	}

	// Without knowing whether the product has the version, there is no zero.
	broken := start(t, f)
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("cpeMatchString") {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		return false
	}
	if r, err := broken.Lookup(context.Background(), Query{Product: "Apache", Version: "2.4.49"}); err == nil {
		t.Errorf("got %+v without the version check", r)
	}
	f.fail = nil

	// With CVEs for the version, the product may well be right.
	f.cves = append(f.cves, cve("CVE-2026-1004", "2026-01-01", "cpe:2.3:a:debian:apache:2.4.49:*:*:*:*:*:*:*", 5, nil))
	r := lookup(t, start(t, f), Query{Product: "Apache", Version: "2.4.49"})
	if r.Status != StatusMatched || ids(r.CVEs) != "1004" || !slices.Equal(r.Candidates, []string{server}) || len(r.Warnings) != 2 {
		t.Errorf("status %s, CVEs %s, candidates %q, warnings %q", r.Status, ids(r.CVEs), r.Candidates, r.Warnings)
	}
}

// The right product with nothing against it is an answer, whatever else has that
// version or mentions the name.
func TestCleanVersionOfTheRightProduct(t *testing.T) {
	f := phpNVD()
	f.products = append(f.products, "a:php:php:8.5.9", "a:phpunit_project:phpunit:8.5.9")
	c := start(t, f)
	for _, q := range []Query{{Product: "PHP", Version: "8.5.9"}, {CPE: "cpe:/a:php:php:8.5.9"}} {
		if r := lookup(t, c, q); r.Status != StatusNone || r.Total == nil || *r.Total != 0 || r.Matched.Product != "php:php" || len(r.Candidates) != 0 {
			t.Errorf("%+v: %+v", q, r)
		}
	}
}

func TestVendorsThatShareAVersion(t *testing.T) {
	const labs, redis = "cpe:2.3:a:redislabs:redis:5.0.7:*:*:*:*:*:*:*", "cpe:2.3:a:redis:redis:5.0.7:*:*:*:*:*:*:*"
	c := start(t, &fakeNVD{
		products: []string{"a:redislabs:redis:5.0.7", "a:redis:redis:5.0.7", "a:third:redis:4.0", "a:fourth:redis:4.0.1", "a:acme:redis_tool:5.0.7"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", labs, 5, nil), cve("CVE-2026-1002", "2026-01-01", redis, 5, nil)},
	})
	r := lookup(t, c, Query{CPE: labs})
	if r.Status != StatusMatched || ids(r.CVEs) != "1001" || !slices.Equal(r.Candidates, []string{redis}) || len(r.Warnings) != 1 {
		t.Errorf("status %s, CVEs %s, candidates %q, warnings %q", r.Status, ids(r.CVEs), r.Candidates, r.Warnings)
	}
	// By name, the one product that has the version is used.
	if r = lookup(t, c, Query{Product: "Redis", Version: "4.0"}); r.Status != StatusNoCVEs || r.Matched.Product != "third:redis" {
		t.Errorf("status %s, matched %+v", r.Status, r.Matched)
	}
}

func TestPartOfAVersionIsFlagged(t *testing.T) {
	c := start(t, phpNVD())
	for version, want := range map[string]string{"7": "only part of a version", "7.4": "only part of a version", "7.4.4": "too new or a vendor's own build", "7.4.3-36": "look up 7.4.3 too", "7.4.3.final": "look up 7.4.3 too", "7.4.3_p1-r0": "look up 7.4.3_p1 too"} {
		r := lookup(t, c, Query{CPE: "cpe:/a:php:php:" + version})
		if !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
			t.Errorf("%s: warnings %q lack %q", version, r.Warnings, want)
		}
	}
}

// MySQL adds "-log" to its version when logging is on, and nmap keeps it in the
// CPE. Whatever a build adds, known or not, must never read as zero CVEs.
func TestBuildSuffixIsNotCleanSoftware(t *testing.T) {
	const mysql = "cpe:2.3:a:oracle:mysql:5.7.33:*:*:*:*:*:*:*"
	c := start(t, &fakeNVD{
		products: []string{"a:oracle:mysql:5.7.33", "!a:mysql:mysql:5.7.33", "a:mysql:mysql:4.1.0"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", mysql, 5, nil), cve("CVE-2026-1002", "2026-01-01", "cpe:2.3:a:mysql:mysql:4.1.0:*:*:*:*:*:*:*", 5, nil)},
	})
	for _, q := range []Query{{CPE: "cpe:/a:mysql:mysql:5.7.33-log"}, {Product: "MySQL", Version: "5.7.33-log"}, {Product: "MySQL/5.7.33-debug-log"}} {
		if r := lookup(t, c, q); r.Status != StatusMatched || r.Matched.CPE != mysql || ids(r.CVEs) != "1001" {
			t.Errorf("%+v: %+v", q, r)
		}
	}
	r := lookup(t, c, Query{CPE: "cpe:/a:mysql:mysql:5.7.33-nosuchword"})
	if r.Status != StatusUnlisted || r.Total != nil || r.Exploited != nil || !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "look up 5.7.33 too") }) {
		t.Errorf("unknown suffix: %+v", r)
	}
}

// A patch level that NVD does not list is a version it does not list, though the
// product is still the right one.
func TestUnlistedUpdate(t *testing.T) {
	const p1 = "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
	c := start(t, &fakeNVD{
		products: []string{"a:openbsd:openssh:8.2:p1", "a:openbsd:openssh:8.2:p3", "!a:openbsd:openssh:8.2:p4", "a:other:openssh:8.2"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", p1, 5, nil)},
	})
	for version, want := range map[string]Status{"8.2p1": StatusMatched, "8.2p3": StatusNone, "8.2p4": StatusUnlisted, "8.2p9": StatusUnlisted} {
		r := lookup(t, c, Query{CPE: "cpe:/a:openbsd:openssh:" + version})
		if r.Status != want || r.Matched == nil || r.Matched.Product != "openbsd:openssh" || (r.Total == nil) != (want == StatusUnlisted) {
			t.Errorf("%s: %+v", version, r)
		}
		if said := slices.ContainsFunc(r.Warnings, func(w string) bool {
			return strings.Contains(w, "has version 8.2 of openbsd:openssh, but no p") && strings.Contains(w, "Look up 8.2 too")
		}); said != (want == StatusUnlisted) {
			t.Errorf("%s: warnings %q", version, r.Warnings)
		}
	}
}

func TestCandidatesForACPEWithoutCVEs(t *testing.T) {
	c := start(t, &fakeNVD{products: []string{"a:quiet:quietd:1.0", "a:acme:quietd_server:2.0"}})
	for _, q := range []Query{{Product: "quietd", Version: "1.0"}, {CPE: "cpe:/a:quiet:quietd:1.0"}} {
		if r := lookup(t, c, q); r.Status != StatusNoCVEs || !slices.Equal(r.Candidates, []string{"cpe:2.3:a:acme:quietd_server:1.0:*:*:*:*:*:*:*"}) {
			t.Errorf("%+v: %+v", q, r)
		}
	}
}

// What is left out of a version is said, and may never turn a prerelease or
// another edition into a release without CVEs.
func TestCutVersionIsSaid(t *testing.T) {
	const beta, k3s = "cpe:2.3:a:acme:app:1.0.0:beta4:*:*:*:*:*:*", `cpe:2.3:a:k3s:k3s:1.24.17\+k3s1:*:*:*:*:*:*:*`
	c := start(t, &fakeNVD{
		products: []string{"a:acme:app:1.0.0", "a:acme:app:1.0.0:beta4", "a:acme:win:2012", `a:k3s:k3s:1.24.17\+k3s1`, "a:k3s:k3s:1.24.17", "a:one:twin:1.0", "a:two:twin:1.0", "a:acme:app:1.0.0_p20"},
		cves: []obj{
			cve("CVE-2026-1001", "2026-01-01", beta, 5, nil), cve("CVE-2026-1002", "2026-01-01", "cpe:2.3:a:acme:win:2012:sp1:*:*:*:*:*:*", 5, nil), cve("CVE-2026-1003", "2026-01-01", k3s, 5, nil), cve("CVE-2026-1004", "2026-01-01", "cpe:2.3:a:acme:app:1.0.0_p20:*:*:*:*:*:*:*", 5, nil),
			cve("CVE-2026-1005", "2026-01-01", "cpe:2.3:a:k3s:k3s:1.0:*:*:*:*:*:*:*", 5, nil),
		},
	})
	for _, tt := range []struct {
		q      Query
		status Status
		cves   string
		cut    bool
	}{
		{Query{CPE: "cpe:/a:acme:app:1.0.0-fips-beta4"}, StatusMatched, "1001", true},
		{Query{CPE: "cpe:/a:acme:app:1.0.0~beta4-1ubuntu1"}, StatusMatched, "1001", false}, // the other warning
		{Query{CPE: "cpe:/a:acme:app:1.0.0-log"}, StatusNone, "", true},
		{Query{CPE: "cpe:/a:acme:app:1.0.0"}, StatusNone, "", false},
		{Query{CPE: "cpe:/a:acme:win", Version: "2012 R2"}, StatusUnlisted, "", false},
		{Query{CPE: k3s}, StatusMatched, "1003", false},
		{Query{CPE: "cpe:/a:k3s:k3s:1.24.17+k3s1"}, StatusMatched, "1003", false},
		{Query{CPE: "cpe:/a:k3s:k3s", Version: "1.24.17+k3s1"}, StatusMatched, "1003", false},
		{Query{Product: "k3s", Version: "1.24.17+K3s1"}, StatusMatched, "1003", false},
		{Query{Product: "k3s", Version: "1.24.17+k3s2"}, StatusNone, "", true},
		{Query{Product: "twin", Version: "1.0-log"}, StatusAmbiguous, "", true},
		{Query{CPE: "cpe:/a:acme:app:1.0.0 Beta4"}, StatusMatched, "1001", false},
		{Query{CPE: "cpe:2.3:a:acme:app:1.0.0_p20:*:*:*:*:*:*:*"}, StatusMatched, "1004", false},
		{Query{CPE: "cpe:2.3:a:acme:app:1.0.0-log:*:*:*:*:*:*:*"}, StatusNone, "", true},
	} {
		r := lookup(t, c, tt.q)
		cut := slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "was looked up as 1.") })
		if r.Status != tt.status || ids(r.CVEs) != tt.cves || cut != tt.cut {
			t.Errorf("%+v: status %s, CVEs %q, warnings %q", tt.q, r.Status, ids(r.CVEs), r.Warnings)
		}
	}
}

func TestPastedAddressIsNotSent(t *testing.T) {
	f := &fakeNVD{products: []string{`a:atmarkweb:\@web_shoppingcart:1.5`}}
	c := start(t, f)
	for _, q := range []Query{
		{Product: "https://admin:hunter2@10.0.0.5/app", Version: "1.0"},
		{Product: "admin:hunter2@10.0.0.5/1.0"},
		{Product: "HTTPS://10.0.0.5/hunter2/1.0"},
		{Product: "https%3A%2F%2Fadmin%3Ahunter2%4010.0.0.5", Version: "1.0"},
		{Product: "https%3a%2f%2f10.0.0.5%2fhunter2", Version: "1.0"},
		{Product: "admin:hunter2%4010.0.0.5", Version: "1.0"},
		{Product: "nginx", Version: "https://admin:hunter2@10.0.0.5"},
		{Product: "nginx", Version: "1.18.0 admin:hunter2@10.0.0.5"},
		{CPE: "https://admin:hunter2@10.0.0.5"},
		{CPE: "cpe:/a:f5:https://hunter2:1.0"},
		{CPE: "cpe:/a:f5:nginx", Version: "admin:hunter2@10.0.0.5"},
		{CPE: "admin:hunter2@10.0.0.5"},
		{CPE: "cpe:/a:f5:nginx:1.18.0 admin:hunter2@10.0.0.5"},
		{CPE: "cpe:/a:f5:admin%3ahunter2%3a%4010.0.0.5:1.0"},
		{CPE: "cpe:/a:admin:hunter2:@10.0.0.5"},
		{CPE: "cpe:/a:admin:hunter2:1.0:@10.0.0.5"},
		{Product: "https:%5C%2F%5C%2F10.0.0.5%5C%2Fhunter2", Version: "1.0"},
		{CPE: "cpe:/a:admin:hunter2@10.0.0.5:1.0"},
		{CPE: `cpe:2.3:a:f5:https\:\/\/admin\:hunter2\@10.0.0.5:1.0:*:*:*:*:*:*:*`},
		{CPE: `cpe:2.3:a:f5:https\:\/\/10.0.0.5\/hunter2:1.0:*:*:*:*:*:*:*`},
		{CPE: "cpe:/a:f5:nginx:1.18.0@hunter2.example.com"},
		{CPE: "cpe:/a:f5:nginx:1.18.0:admin%3ahunter2@10.0.0.5"},
		{Product: `https:\/\/10.0.0.5\/hunter2`, Version: "1.0"},
		{Product: "https%253A%252F%252F10.0.0.5%252Fhunter2", Version: "1.0"},
		{Product: "//10.0.0.5/hunter2", Version: "1.0"},
		{CPE: "cpe:/a:admin:hunter2%4010.0.0.5:1.0"},
		{CPE: `cpe:2.3:a:admin:hunter2\@10.0.0.5:1.0`},
	} {
		r, err := c.Lookup(context.Background(), q)
		if r != nil || !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "nothing was sent") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%+v: %+v, %v", q, r, err)
		}
	}
	for _, id := range []string{"admin:hunter2@10.0.0.5", "https://10.0.0.5/hunter2"} {
		if _, err := c.Get(context.Background(), id); !errors.Is(err, ErrInput) || strings.Contains(strings.ToLower(err.Error()), "hunter2") {
			t.Errorf("%s: %v", id, err)
		}
	}
	if got := f.queries(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
	// Some products do have an @ in their CPE name.
	if r := lookup(t, c, Query{CPE: `cpe:2.3:a:atmarkweb:\@web_shoppingcart:1.5`}); r.Matched == nil {
		t.Errorf("%+v", r)
	}
}

// OpenSSH 8.2p1 has CVEs by range, though NVD lists no p1 of it: no warning.
func TestUnlistedUpdateThatMatches(t *testing.T) {
	f := &fakeNVD{
		products: []string{"a:openbsd:openssh:8.2"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*", 5, nil)},
	}
	if r := lookup(t, start(t, f), Query{CPE: "cpe:/a:openbsd:openssh:8.2p1"}); r.Status != StatusMatched || len(r.Warnings) != 0 {
		t.Errorf("%+v", r)
	}
	if got := f.queries(); len(got) != 4 {
		t.Errorf("%d requests of the 5 that NVD allows: %q", len(got), got)
	}
}

// NVD's keyword search at times finds nothing at all. That may not read as
// "nothing is waiting for analysis", nor be kept for an hour.
func TestSearchThatFindsNothing(t *testing.T) {
	const php743 = "cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"
	for blind, right := range []bool{true, true, false} {
		f := phpNVD()
		f.blind = blind
		c := start(t, f)
		for try := range 2 {
			r := lookup(t, c, Query{CPE: php743})
			said := slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "its search also says when it fails") })
			if ok := right || try == 1; r.Status != StatusMatched || *r.Total == 0 || said == ok || (r.NotAnalyzed != nil) != ok || ok && r.NotAnalyzed.Total != 2 {
				t.Errorf("%d empty replies, lookup %d: %+v", blind, try+1, r)
			}
		}
	}
}

// Whatever a scan reports, the CPE names made of it must be ones NVD takes.
func TestOddInputIsNotRefusedByNVD(t *testing.T) {
	const app = "cpe:2.3:a:acme:my_app:2.0.1:*:*:*:*:*:*:*"
	f := &fakeNVD{
		products: []string{"a:acme:my_app:2.0.1", "a:acme:my_app:2.0.1_build_7"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", app, 5, nil), cve("CVE-2026-1002", "2026-01-01", "cpe:2.3:a:acme:my_app:2.0.1_build_7:*:*:*:*:*:*:*", 5, nil)},
	}
	for version, want := range map[string]string{
		"2.0.1 Python/3.8.10": "1001", "2.0.1 Win64": "1001", "2.0.1  Win64\tOpenSSL/1.1.1g": "1001", "2.0.1 (Win64) OpenSSL/1.1.1g": "1001", "2.0.1 \u00a9 Acme": "1001", "2.0.1; \"x\" [y]": "1001",
		"2.0.1-log b\u00e4r": "1001", "2.0.1  build 7": "1002",
		"2.0.1\\x": "",
	} {
		for _, q := range []Query{
			{Product: "My App", Version: version}, {CPE: "cpe:/a:acme:my_app", Version: version}, {CPE: "cpe:/a:acme:my app", Version: version},
			{CPE: "cpe:/a:acme:my_app:" + url.PathEscape(version)},
		} {
			q.Limit = 10
			r, err := start(t, f).Lookup(context.Background(), q)
			if err != nil {
				t.Errorf("%+v: %v", q, err)
				continue
			}
			status := StatusMatched
			if want == "" {
				status = StatusUnlisted
			}
			if r.Status != status || ids(r.CVEs) != want || r.Matched.Product != "acme:my_app" || len(r.Candidates) != 0 {
				t.Errorf("%+v: %+v", q, r)
			}
		}
	}
	for _, q := range []Query{
		{CPE: "cpe:/a:ac me:tool:1.0:sp 1"}, {CPE: "cpe:/a:ac%09me:tool", Version: "1.0"}, {Product: "caf\u00e9", Version: "1.0"},
	} {
		if _, err := start(t, f).Lookup(context.Background(), q); err != nil {
			t.Errorf("%+v: %v", q, err)
		}
	}
	// To write these as an underscore too would name another product.
	for _, q := range []Query{
		{CPE: "cpe:/a:acme:my\u00e9app:2.0.1"}, {CPE: `cpe:2.3:a:acme:my\*app:2.0.1`}, {CPE: `cpe:2.3:a:acme:my\?app:2.0.1`}, {CPE: "cpe:/a:acm\u00e9:my_app:2.0.1"},
		{CPE: "cpe:/a:acme:my_app:2.0.1:%2a1"}, {CPE: "cpe:/a:acme:my_app:2.0.1\u00e9"}, {Product: "my app", Version: "2.0.1_\xff"}, {CPE: "cpe:/a:acme:my_app:2.0.1\x01"},
	} {
		c := start(t, f)
		f.queries()
		if r, err := c.Lookup(context.Background(), q); !errors.Is(err, ErrInput) || len(f.queries()) != 0 {
			t.Errorf("%+v: %+v, %v", q, r, err)
		}
	}
}

// A version found whole is compared with other products like any other.
func TestSpaceInAVersionFindsOthers(t *testing.T) {
	c := start(t, &fakeNVD{
		products: []string{"a:acme:my_app:2.0.1_build_7", "a:other:my_app:2.0.1_build_7", "a:acme:my_app:1.0"},
		cves: []obj{
			cve("CVE-2026-1001", "2026-01-01", "cpe:2.3:a:other:my_app:2.0.1_build_7:*:*:*:*:*:*:*", 5, nil),
			cve("CVE-2026-1002", "2026-01-01", "cpe:2.3:a:acme:my_app:1.0:*:*:*:*:*:*:*", 5, nil),
		},
	})
	for _, version := range []string{"2.0.1_build_7", "2.0.1 build 7"} {
		r := lookup(t, c, Query{CPE: "cpe:/a:acme:my_app", Version: version})
		if len(r.Candidates) != 1 || !strings.Contains(r.Candidates[0], "a:other:my_app:2.0.1_build_7") {
			t.Errorf("%s: %+v", version, r)
		}
	}
}

// Java 8 has hundreds of updates. One that was not read may not be called missing.
func TestVersionWithManyUpdates(t *testing.T) {
	f := &fakeNVD{cves: []obj{cve("CVE-2026-1001", "2026-01-01", "cpe:2.3:a:oracle:jdk:1.8.0:update1:*:*:*:*:*:*", 5, nil)}}
	for i := range versionReleases + 1 {
		f.products = append(f.products, fmt.Sprintf("a:oracle:jdk:1.8.0:update%d", i))
	}
	r := lookup(t, start(t, f), Query{CPE: fmt.Sprintf("cpe:/a:oracle:jdk:1.8.0:update%d", versionReleases)})
	if r.Status != StatusNone || slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "product list") }) {
		t.Errorf("%+v", r)
	}
}

// The right product stays the answer when others that mention it have the version.
func TestUnlistedUpdateByName(t *testing.T) {
	c := start(t, &fakeNVD{
		products: []string{"a:openbsd:openssh:8.2:p1", "a:acme:openssh_server:8.2"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*", 5, nil)},
	})
	if r := lookup(t, c, Query{Product: "OpenSSH", Version: "8.2p9"}); r.Status != StatusUnlisted || r.Matched == nil || r.Matched.Product != "openbsd:openssh" {
		t.Errorf("%+v", r)
	}
}

// NVD lists IIS as 10.0, and some products as only "8" beside 8.0.1.
func TestListedShortVersion(t *testing.T) {
	c := start(t, &fakeNVD{
		products: []string{"a:acme:app:8", "a:acme:app:8.0.1"},
		cves:     []obj{cve("CVE-2026-1001", "2026-01-01", "cpe:2.3:a:acme:app:8.0.1:*:*:*:*:*:*:*", 5, nil)},
	})
	r := lookup(t, c, Query{CPE: "cpe:/a:acme:app:8"})
	if r.Status != StatusNone || !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "If 8 is only part of the version") }) {
		t.Errorf("%+v", r)
	}
	if r = lookup(t, c, Query{CPE: "cpe:/a:acme:app:8.0.1"}); len(r.Warnings) != 0 {
		t.Errorf("%+v", r)
	}
}

func TestPendingWithoutAProductIsCounted(t *testing.T) {
	f := &fakeNVD{products: []string{"a:php:php:7.4.3"}, cves: []obj{
		cve("CVE-2026-1009", "2026-01-01", php743, 5, nil),
		cve("CVE-2026-1001", "2026-01-01", "", 5, by("n/a", "n/a")["affected"].([]obj)[0]),
		cve("CVE-2026-1002", "2026-01-01", "", 5, by("n/a", "n/a")),
		cve("CVE-2026-1003", "2026-01-01", "", 5, by("Acme", "App")),
	}}
	for _, c := range f.cves {
		c["descriptions"] = []obj{{"lang": "en", "value": "PHP allows code execution"}}
	}
	r := lookup(t, start(t, f), Query{CPE: php743})
	if r.NotAnalyzed.Total != 0 || !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.HasPrefix(w, "2 more CVEs") }) {
		t.Errorf("not analyzed %+v, warnings %q", r.NotAnalyzed, r.Warnings)
	}
}

func TestTooManyProductsIsSaid(t *testing.T) {
	f := &fakeNVD{products: []string{"a:one:server:1.0"}, cves: []obj{}}
	for i := range dictionaryMax {
		f.products = append(f.products, fmt.Sprintf("a:v:server_%d:1.0", i))
	}
	r := lookup(t, start(t, f), Query{Product: "server", Version: "1.0"})
	if len(r.Warnings) == 0 || !strings.Contains(r.Warnings[0], "too many products") {
		t.Errorf("warnings = %q", r.Warnings)
	}
}

// NVD counted 5114 products for "microsoft 10.0" on 2026-12-31 and sent 5108,
// each time it was asked, which failed every lookup of IIS 10.0.
func TestProductsNVDLeavesOut(t *testing.T) {
	short := func(product string, sent, lost int) *fakeNVD {
		f := &fakeNVD{products: []string{"a:acme:" + product + ":1.0"}}
		for i := range sent - 1 {
			f.products = append(f.products, fmt.Sprintf("a:v%d:web_for_server:1.0", i))
		}
		for i := range lost {
			f.products = append(f.products, fmt.Sprintf("-a:lost%d:web_for_server:1.0", i))
		}
		f.cves = []obj{cve("CVE-2026-1", "2026-01-01", "cpe:2.3:a:acme:"+product+":1.0:*:*:*:*:*:*:*", 9, nil)}
		return f
	}
	for name, q := range map[string]Query{
		"by name": {Product: "server", Version: "1.0"},
		"by CPE":  {CPE: "cpe:/a:acme:server:1.0"},
		// The product list has no such version, so the name is searched for too.
		"by another vendor's CPE": {CPE: "cpe:/a:other:server:1.0"},
	} {
		t.Run(name, func(t *testing.T) {
			r := lookup(t, start(t, short("server", 18, 2)), q)
			if r.Status != StatusMatched || *r.Total != 1 || r.Matched.Product != "acme:server" {
				t.Fatalf("result = %+v", r)
			}
			n := 0
			for _, w := range r.Warnings {
				if strings.Contains(w, `NVD counts 20 products for "server 1.0" and left out 2 of them`) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%d warnings about products left out, want 1: %q", n, r.Warnings)
			}

			_, err := start(t, short("server", 17, 3)).Lookup(context.Background(), q)
			if err == nil || !strings.Contains(err.Error(), "incomplete: it has 17 results where 20 were due") {
				t.Errorf("error with more than a tenth left out = %v", err)
			}
		})
	}

	// Without a CVE for the CPE's product, the same search is used again by name.
	t.Run("said once", func(t *testing.T) {
		f := short("server", 19, 2)
		f.products[0] = "a:acme:server:2.0"
		r := lookup(t, start(t, f), Query{CPE: "cpe:/a:other:server:1.0"})
		if n := strings.Count(strings.Join(r.Warnings, "\n"), `for "server 1.0" and left out 2 of them`); n != 1 {
			t.Errorf("said %d times, want 1: %q", n, r.Warnings)
		}
	})

	t.Run("all left out", func(t *testing.T) {
		f := &fakeNVD{products: []string{"-a:acme:server:1.0"}}
		if r, err := start(t, f).Lookup(context.Background(), Query{Product: "server", Version: "1.0"}); err == nil {
			t.Errorf("result = %+v", r)
		}
	})

	t.Run("version may be among them", func(t *testing.T) {
		f := &fakeNVD{products: []string{"-a:acme:server:1.0"}}
		for range 9 {
			f.products = append(f.products, "!a:acme:server:1.0")
		}
		r, err := start(t, f).Lookup(context.Background(), Query{CPE: "cpe:/a:acme:server:1.0"})
		if err == nil || !strings.Contains(err.Error(), "may have this version") {
			t.Errorf("result = %+v, error %v", r, err)
		}
		f.products = append(f.products, "a:acme:server:1.0")
		if r := lookup(t, start(t, f), Query{CPE: "cpe:/a:acme:server:1.0"}); r.Matched == nil {
			t.Errorf("result = %+v", r)
		}
	})

	t.Run("CVEs are never left out", func(t *testing.T) {
		f := phpNVD()
		f.fail = func(w http.ResponseWriter, r *http.Request) bool {
			if !r.URL.Query().Has("cpeName") {
				return false
			}
			list := make([]obj, 99)
			for i := range list {
				list[i] = obj{"cve": cve(fmt.Sprintf("CVE-2026-%d", i), "2026-01-01", php743, 9, nil)}
			}
			json.NewEncoder(w).Encode(obj{"totalResults": 100, "vulnerabilities": list})
			return true
		}
		r, err := start(t, f).Lookup(context.Background(), Query{CPE: php743})
		if err == nil || !strings.Contains(err.Error(), "it has 99 results where 100 were due") {
			t.Errorf("result = %+v, error %v", r, err)
		}
	})
}

// A lookup that fails late must not read the same pages again.
func TestPagesReadAreKept(t *testing.T) {
	f := &fakeNVD{products: []string{"a:php:php:7.4.3"}}
	for i := range 4 * testPage {
		f.cves = append(f.cves, cve(fmt.Sprintf("CVE-2026-%d", 10000+i), "2026-01-01", php743, 5, nil))
	}
	down := true
	f.fail = func(w http.ResponseWriter, r *http.Request) bool {
		if q := r.URL.Query(); down && q.Has("cpeName") && q.Get("startIndex") == strconv.Itoa(3*testPage) {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		return false
	}
	c := startPaged(t, f)
	if r, err := c.Lookup(context.Background(), Query{CPE: php743}); err == nil {
		t.Fatalf("got %+v without the last page", r)
	}
	f.mu.Lock()
	down = false
	f.requests = nil
	f.mu.Unlock()
	if r := lookup(t, c, Query{CPE: php743}); *r.Total != 4*testPage {
		t.Errorf("total = %d", *r.Total)
	}
	if got := f.queries(); len(got) != 1 {
		t.Errorf("asked again for %q", got)
	}
}

func TestCacheIsBoundedByCVEs(t *testing.T) {
	c := New("")
	for i := range 5 {
		c.keep(strconv.Itoa(i), versionCVEs{cves: make([]CVE, cacheCVEs/3)})
	}
	c.keep("4", versionCVEs{cves: make([]CVE, cacheCVEs/3)}) // takes the place of the one before
	if _, newest := c.cache["4"]; len(c.cache) != 3 || !newest {
		t.Errorf("%d entries, newest kept %v", len(c.cache), newest)
	}
}

// Without a key NVD allows so few requests that equal ones must not add up.
func TestEqualLookupsShareRequests(t *testing.T) {
	f := phpNVD()
	c := start(t, f)
	c.apiKey = "key" // without one, lookups take turns
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { lookup(t, c, Query{CPE: php743}) })
	}
	wg.Wait()
	if got := f.queries(); len(got) != 4 {
		t.Errorf("%d requests: %q", len(got), got)
	}

	// One that gives up does not take the others with it.
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	wg.Go(func() {
		remember(ctx, c, "k", func() (int, error) { close(entered); <-ctx.Done(); return 0, ctx.Err() })
	})
	<-entered
	wg.Go(func() {
		if v, err := remember(context.Background(), c, "k", func() (int, error) { return 7, nil }); v != 7 || err != nil {
			t.Errorf("the other caller got %d, %v", v, err)
		}
	})
	cancel()
	wg.Wait()
}

// Without an API key, lookups whose requests mix all wait for the rate limit.
func TestLookupsTakeTurnsWithoutAKey(t *testing.T) {
	f := &fakeNVD{}
	var names []string
	for i := range 4 {
		name := fmt.Sprintf("app%d", i)
		names = append(names, name)
		f.products = append(f.products, "a:acme:"+name+":1.0")
		f.cves = append(f.cves, cve(fmt.Sprintf("CVE-2026-100%d", i), "2026-01-01", "cpe:2.3:a:acme:"+name+":1.0:*:*:*:*:*:*:*", 5, nil))
	}
	// order is the product of each request, repeats left out.
	order := func(key string) []string {
		c := start(t, f)
		c.apiKey = key
		var wg sync.WaitGroup
		for _, name := range names {
			wg.Go(func() { lookup(t, c, Query{CPE: "cpe:/a:acme:" + name + ":1.0"}) })
		}
		wg.Wait()
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []string
		for _, r := range f.requests {
			q, _ := url.QueryUnescape(r.URL.RawQuery)
			out = append(out, q[strings.Index(q, "app"):][:4])
		}
		f.requests = nil
		return slices.Compact(out)
	}
	f.fail = func(http.ResponseWriter, *http.Request) bool { time.Sleep(5 * time.Millisecond); return false }
	if got := order(""); len(got) != len(names) {
		t.Errorf("requests mixed: %q", got)
	}
	if got := order("key"); len(got) == len(names) {
		t.Errorf("lookups with a key took turns: %q", got)
	}
}

func TestWaitingForATurn(t *testing.T) {
	f := phpNVD()
	c := start(t, f)
	c.maxWait = 20 * time.Millisecond
	full := lookup(t, c, Query{CPE: php743})
	lookup(t, c, Query{Product: "PHP", Version: "7.4.3"})
	other := Query{CPE: "cpe:/a:php:php:8.0.0"}

	c.turn <- struct{}{} // another lookup runs
	if r := lookup(t, c, Query{CPE: php743}); *r.Total != *full.Total || r.NotAnalyzed.Total != full.NotAnalyzed.Total || len(r.Warnings) != len(full.Warnings) {
		t.Errorf("a kept answer = %+v, want %+v", r, full)
	}
	if _, err := c.Lookup(context.Background(), Query{CPE: "cpe:/a:php:php"}); !errors.Is(err, ErrInput) {
		t.Errorf("bad input waited: %v", err)
	}
	if _, err := c.Lookup(context.Background(), other); err == nil || !strings.Contains(err.Error(), "too many lookups are waiting") {
		t.Errorf("after the longest wait: %v", err)
	}
	if _, err := c.Get(context.Background(), "CVE-2026-1001"); err == nil || !strings.Contains(err.Error(), "too many lookups are waiting") {
		t.Errorf("one CVE did not wait: %v", err)
	}
	c.maxWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.Lookup(ctx, other); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("given up while waiting: %v", err)
	}

	// What is only partly kept is looked up, and not answered in part.
	c.maxWait = 20 * time.Millisecond
	kept := maps.Clone(c.cache)
	for _, part := range []string{"pending ", "version ", "cves "} {
		c.cache = maps.Clone(kept)
		maps.DeleteFunc(c.cache, func(key string, _ cached) bool {
			return strings.HasPrefix(key, part) || strings.HasPrefix(key, "page ")
		})
		if r, err := c.Lookup(context.Background(), Query{Product: "PHP", Version: "7.4.3"}); err == nil {
			t.Errorf("answered without %q: %+v", part, r)
		}
	}
	<-c.turn
	for range 2 { // each gives its turn back
		if r := lookup(t, c, other); r.Matched == nil {
			t.Errorf("%+v", r)
		}
		c.cache = map[string]cached{}
	}
}

func TestConcurrentLookups(t *testing.T) {
	c := start(t, phpNVD())
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			r, err := c.Lookup(context.Background(), Query{CPE: php743, Offset: i % 5, Limit: 1})
			if err != nil || *r.Total != 5 || len(r.CVEs) != 1 {
				t.Errorf("%+v, %v", r, err)
			}
		})
	}
	wg.Wait()
}
