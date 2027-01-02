package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type jsToolResult struct {
	ScriptsRead int `json:"scripts_read"`
	Total       int `json:"total"`
	Endpoints   []struct {
		Endpoint   string `json:"endpoint"`
		ExchangeID string `json:"exchange_id"`
	} `json:"endpoints"`
	NextOffset      int             `json:"next_offset"`
	Incomplete      []traffic.JSGap `json:"incomplete"`
	IncompleteTotal int             `json:"incomplete_total"`
	OtherHosts      []string        `json:"other_script_hosts"`
	Warnings        []string        `json:"warnings"`
	Note            string          `json:"note"`
	DataNote        string          `json:"data_note"`
	Raw             map[string]any  `json:"-"`
}

func runJSEndpoints(t *testing.T, ctx context.Context, tr *traffic.Traffic, input string) jsToolResult {
	t.Helper()
	r, err := makeTrafficJSEndpoints(tr).Run(ctx, json.RawMessage(input))
	if err != nil || r.IsError {
		t.Fatalf("%s: %v %s", input, err, r.Content)
	}
	var out jsToolResult
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	if out.Note != jsEndpointsNote || out.DataNote != dataNote("endpoints, other_script_hosts and the url of incomplete") {
		t.Errorf("%s: a note is missing: %s", input, r.Content)
	}
	if !strings.Contains(r.Content, `"endpoints":[`) {
		t.Errorf("%s: endpoints is not a list: %s", input, r.Content)
	}
	return out
}

func seedScript(t *testing.T, tr *traffic.Traffic, id, rawURL string, status int, ctype, body string) {
	t.Helper()
	host := strings.Split(strings.TrimPrefix(rawURL, "https://"), "/")[0]
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,?,'GET','/',?,?,?,0,?,'')`,
		id, host, rawURL, status, ctype, len(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,resp_head,resp_body) VALUES(?,?,?)`, id, "HTTP 200\nContent-Type: "+ctype+"\n", []byte(body)); err != nil {
		t.Fatal(err)
	}
}

func openJSTraffic(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func TestTrafficJSEndpointsPages(t *testing.T) {
	tr := openJSTraffic(t)
	var sb strings.Builder
	for i := range 250 {
		fmt.Fprintf(&sb, `"/e/%03d",`, i)
	}
	seedScript(t, tr, "x-1", "https://app.example.com/a.js", 200, "text/javascript", sb.String())
	for _, tc := range []struct {
		args               string
		first, count, next int
	}{
		{``, 0, 100, 100},
		{`,"limit":1000`, 0, 200, 200},
		{`,"limit":-4,"offset":-9`, 0, 100, 100},
		{`,"offset":200`, 200, 50, 0},
		{`,"limit":50,"offset":200`, 200, 50, 0},
		{`,"limit":49,"offset":200`, 200, 49, 249},
		{`,"offset":900`, 0, 0, 0},
	} {
		out := runJSEndpoints(t, t.Context(), tr, `{"host":"app.example.com"`+tc.args+`}`)
		if out.Total != 250 || len(out.Endpoints) != tc.count || out.NextOffset != tc.next {
			t.Errorf("%s: %d of %d, next %d", tc.args, len(out.Endpoints), out.Total, out.NextOffset)
		}
		if tc.count > 0 && (out.Endpoints[0].Endpoint != fmt.Sprintf("/e/%03d", tc.first) || out.Endpoints[0].ExchangeID != "x-1") {
			t.Errorf("%s: starts with %+v", tc.args, out.Endpoints[0])
		}
		if len(out.Warnings) != 0 {
			t.Errorf("%s: warnings %q", tc.args, out.Warnings)
		}
	}
}

// An empty list must say why it is empty.
func TestTrafficJSEndpointsEmptyIsExplained(t *testing.T) {
	tr := openJSTraffic(t)
	warned := func(host string, want ...string) {
		t.Helper()
		out := runJSEndpoints(t, t.Context(), tr, `{"host":"`+host+`"}`)
		all := strings.Join(out.Warnings, "\n")
		for _, w := range want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: no %q in warnings %q", host, w, out.Warnings)
			}
		}
		if len(out.Endpoints) != 0 || !strings.Contains(all, "Nothing was analyzed") {
			t.Errorf("%s: %+v", host, out)
		}
	}
	warned("app.example.com", "no traffic is recorded for this host")
	seedScript(t, tr, "x-1", "https://app.example.com/", 200, "text/html", `<script>f("/a/b")</script>`)
	seedScript(t, tr, "x-2", "https://app.example.com/a.js", 404, "text/html", `gone`)
	seedScript(t, tr, "x-3", "https://cdn.example.com/a.js", 200, "text/javascript", `1`)
	warned("app.example.com", "no readable JavaScript", "1 recorded HTML pages were not read", "1 requests for .js addresses")
	seedScript(t, tr, "x-4", "https://app.example.com/b.js", 304, "", "")
	out := runJSEndpoints(t, t.Context(), tr, `{"host":"app.example.com"}`)
	if len(out.Incomplete) != 1 || out.IncompleteTotal != 1 || out.Incomplete[0].ExchangeID != "x-4" || !slices.Equal(out.OtherHosts, []string{"cdn.example.com"}) {
		t.Errorf("result = %+v", out)
	}
	// A script without an endpoint was analyzed, which is another answer.
	if out := runJSEndpoints(t, t.Context(), tr, `{"host":"cdn.example.com"}`); out.ScriptsRead != 1 || len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "scripts were read, but no string") {
		t.Errorf("result = %+v", out)
	}
}

func TestJSEndpointWarnings(t *testing.T) {
	t.Parallel()
	got := jsEndpointWarnings(&traffic.JSReport{Exchanges: 9, ScriptsRead: 1, ScriptsLeft: 2, EndpointsCut: true, Endpoints: make([]traffic.JSEndpoint, 8), NotScripts: 3, HTMLPages: 4, StaticFiles: 5, LongURLs: 6, OddURLs: 7})
	for i, want := range []string{"2 older responses", "more endpoints than the 8 listed", "3 requests", "4 recorded HTML", "5 references", "6 strings", "7 strings"} {
		if i >= len(got) || !strings.Contains(got[i], want) {
			t.Errorf("warnings = %q, want %q at %d", got, want, i)
		}
	}
	if !strings.Contains(got[0], "missing between two pages") {
		t.Errorf("warning = %q", got[0])
	}
}

func TestTrafficJSEndpointsRefusals(t *testing.T) {
	tr := openJSTraffic(t)
	for input, want := range map[string]string{
		`not json`:           "invalid input",
		`{}`:                 "host is required",
		`{"host":"  "}`:      "host is required",
		`{"host":"h:0"}`:     "invalid port",
		`{"host":"http://"}`: "cannot parse host",
	} {
		r, err := makeTrafficJSEndpoints(tr).Run(t.Context(), json.RawMessage(input))
		if err != nil || !r.IsError || !strings.Contains(r.Content, want) {
			t.Errorf("%s: %v %+v, want %q", input, err, r, want)
		}
	}
}

func TestTrafficJSEndpointsHidesNothingAndMasksPasswords(t *testing.T) {
	tr := openJSTraffic(t)
	seedScript(t, tr, "x-1", "https://app.example.com/a\u202e.js", 206, "text/javascript", "f(\"/a\u202eb\",\"/login?pw=Sup3rS3cret!Value\")")
	e, err := redact.Compile([]redact.Rule{{ID: "t", In: []string{string(redact.LocBody)}, Values: []string{"Sup3rS3cret!Value"}, Type: "credential"}}, redact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithPageMask(t.Context(), func(context.Context) (*redact.Engine, error) { return e, nil })
	out := runJSEndpoints(t, ctx, tr, `{"host":"app.example.com"}`)
	if len(out.Endpoints) != 2 || out.Endpoints[0].Endpoint != `/a\x{E2 80 AE}b` || strings.Contains(out.Endpoints[1].Endpoint, "Sup3r") {
		t.Errorf("endpoints = %+v", out.Endpoints)
	}
	if len(out.Incomplete) != 1 || strings.Contains(out.Incomplete[0].URL, "\u202e") {
		t.Errorf("incomplete = %+v", out.Incomplete)
	}

	// A password across the place where a long address is cut.
	edge := "https://cut.example.com/a.js?p="
	edge += strings.Repeat("a", maxGapURL-len(edge)-9) + "&Sup3rS3cret!Value"
	seedScript(t, tr, "x-2", edge, 206, "text/javascript", "1")
	out = runJSEndpoints(t, ctx, tr, `{"host":"cut.example.com"}`)
	if len(out.Incomplete) != 1 || strings.Contains(out.Incomplete[0].URL, "Sup3r") || len(out.Incomplete[0].URL) > maxGapURL+80 {
		t.Errorf("incomplete = %+v", out.Incomplete)
	}
	seedScript(t, tr, "x-3", "https://h\u202e.example.com/a.js", 200, "text/javascript", "1")
	if out = runJSEndpoints(t, ctx, tr, `{"host":"cut.example.com"}`); !slices.Contains(out.OtherHosts, `h\x{E2 80 AE}.example.com`) {
		t.Errorf("other hosts = %q", out.OtherHosts)
	}
}
