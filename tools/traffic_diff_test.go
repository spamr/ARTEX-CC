package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type diffOut struct {
	Baseline struct {
		ID       string `json:"exchange_id"`
		URL      string `json:"url"`
		Status   int    `json:"status"`
		Location string `json:"location"`

		ContentType string `json:"content_type"`
		Bytes       *int   `json:"body_bytes"`
	} `json:"baseline"`
	Comparison struct {
		ID     string `json:"exchange_id"`
		Status int    `json:"status"`
	} `json:"comparison"`
	Requests    string   `json:"requests"`
	Differences []string `json:"request_differences"`
	Credentials string   `json:"credentials"`
	Differ      []string `json:"credentials_differ"`
	Same        []string `json:"credentials_same"`
	Shared      []string `json:"credentials_shared"`
	Bodies      string   `json:"bodies"`
	Fields      []struct {
		Path, Change string
		Count        int
	} `json:"json_differences"`
	DifferTotal int      `json:"json_differ_total"`
	SameTotal   int      `json:"json_same_total"`
	Warnings    []string `json:"warnings"`
	Note        string   `json:"note"`
	DataNote    string   `json:"data_note"`
}

func runDiff(t *testing.T, reg *Registry, a, b string) (diffOut, string) {
	t.Helper()
	tool, ok := reg.Lookup("traffic_diff")
	if !ok || !tool.ReadOnly {
		t.Fatal("traffic_diff is not registered as read-only")
	}
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"baseline_id":%q,"comparison_id":%q}`, " "+a, b+"\n")))
	if err != nil || r.IsError {
		t.Fatalf("traffic_diff: %v %s", err, r.Content)
	}
	var out diffOut
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	return out, r.Content
}

// An access control test as an agent runs it: the request of one account, then
// replayed as another and without a login.
func TestTrafficDiffOfReplays(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		switch {
		case err != nil:
			http.Redirect(w, r, "/login", http.StatusFound)
		case r.URL.Path == "/mine":
			_, _ = fmt.Fprintf(w, `{"id":7,"mail":"%s@secret.test"}`, c.Value)
		default:
			_, _ = io.WriteString(w, `{"id":7,"mail":"alice@secret.test"}`)
		}
	}))
	defer target.Close()
	host := hostOfURL(t, target.URL)
	tr := startReplayProxy(t)
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{host: true}}, 1, 1, nil)
	replay, _ := reg.Lookup("traffic_replay")
	send := func(path, headers string) string {
		t.Helper()
		r, err := replay.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%q,"modify_headers":%s}`, path, headers)))
		if err != nil || r.IsError {
			t.Fatalf("replay: %v %s", err, r.Content)
		}
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, path := range []string{"/any", "/mine"} {
		insertExchange(t, tr, path, target.URL+path, "GET "+path+" HTTP/1.1\nHost: "+host+"\nCookie: sid=alice\n")
	}

	alice, bob, nobody := send("/any", `{}`), send("/any", `{"cookie":"sid=bob"}`), send("/any", `{"Cookie":""}`)
	out, raw := runDiff(t, reg, alice, bob)
	if out.Requests != "same_except_credentials" || out.Credentials != "different" || !slices.Equal(out.Differ, []string{"cookie sid"}) || out.Bodies != "identical" || out.Warnings != nil ||
		out.Baseline.ID != alice || out.Comparison.ID != bob || out.Baseline.URL != target.URL+"/any" || out.Baseline.Bytes == nil || *out.Baseline.Bytes != 35 || out.Note == "" || out.DataNote != dataNote("baseline, comparison, request_differences, credentials_* and json_differences") {
		t.Errorf("as another account: %s", raw)
	}
	out, raw = runDiff(t, reg, alice, send("/any", `{"cookie":"sid=alice; sid=bob"}`))
	if out.Requests != "same_except_credentials" || !slices.Equal(out.Shared, []string{"cookie sid"}) || len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "credentials_shared") || strings.Contains(raw, "alice") {
		t.Errorf("both accounts at once: %s", raw)
	}
	out, raw = runDiff(t, reg, nobody, alice)
	if out.Requests != "same_except_credentials" || out.Credentials != "only_in_comparison" || out.Bodies != "different" || out.Baseline.Status != 302 || out.Baseline.Location != "/login" || len(out.Warnings) != 2 || !strings.Contains(out.Warnings[0], "The baseline should be") || !strings.Contains(out.Warnings[1], "redirected (302)") {
		t.Errorf("without a login: %s", raw)
	}
	out, raw = runDiff(t, reg, send("/mine", `{}`), send("/mine", `{"cookie":"sid=bob"}`))
	if out.Bodies != "different" || len(out.Fields) != 1 || out.Fields[0].Path != "mail" || out.Fields[0].Change != "value" || out.Fields[0].Count != 1 || out.DifferTotal != 1 || out.SameTotal != 1 {
		t.Errorf("own data: %s", raw)
	}
	for _, secret := range []string{"secret.test", "sid=", "bob"} {
		if strings.Contains(raw, secret) {
			t.Errorf("the result shows the value %q: %s", secret, raw)
		}
	}
}

func TestTrafficDiffWarnings(t *testing.T) {
	side := func(id string, status int) traffic.DiffSide { return traffic.DiffSide{ExchangeID: id, Status: status} }
	cached := side("a", 200)
	cached.Cached = true
	many := make([]string, maxDiffNames+2)
	for _, c := range []struct {
		d    traffic.Diff
		want []string
	}{
		{traffic.Diff{Credentials: traffic.CredentialsDifferent, Requests: traffic.RequestsSameButLogin, Bodies: traffic.BodiesIdentical}, nil},
		{traffic.Diff{Credentials: traffic.CredentialsSame}, []string{"is the same in both requests"}},
		{traffic.Diff{Credentials: traffic.CredentialsNone}, []string{"Neither recorded request"}},
		{traffic.Diff{Credentials: traffic.CredentialsDifferent, CredentialsSame: []string{"cookie x"}}, []string{"credentials_same"}},
		{traffic.Diff{Credentials: traffic.CredentialsDifferent, CredentialsSame: []string{"cookie x"}, CredentialsShared: []string{"cookie y"}}, []string{"credentials_same", "the same login value"}},
		{traffic.Diff{Requests: traffic.RequestsDifferent, RequestDiffers: many}, []string{"more than credentials", "request_differences lists 30 of 32"}},
		{traffic.Diff{Unknown: []string{"not known"}, Bodies: traffic.BodiesEmpty}, []string{"not known", "no body"}},
		{traffic.Diff{Baseline: side("a", 401), Comparison: side("b", 403)}, []string{"a was refused with 401", "b was refused with 403"}},
		{traffic.Diff{Baseline: side("a", 301), Comparison: side("b", 304)}, []string{"a was redirected (301)"}},
		{traffic.Diff{Baseline: side("a", 429), Comparison: side("b", 500)}, []string{"a was answered with 429", "b was answered with 500"}},
		{traffic.Diff{Baseline: cached, Comparison: side("b", 404)}, []string{"a was answered from a cache", "b was answered with 404"}},
		{traffic.Diff{Baseline: side("a", 404), Comparison: side("b", 400)}, []string{"a was answered with 404, which some", "b was answered with 400, an error"}},
		{traffic.Diff{Baseline: side("a", 404), Comparison: side("b", 404)}, []string{"a was answered with 404, an error", "b was answered with 404, an error"}},
		{traffic.Diff{ValuesDiffer: 1, FieldsCut: true}, []string{"there are more"}},
	} {
		got, _ := diffResult(&c.d, pageMask{})["warnings"].([]string)
		if len(got) != len(c.want) {
			t.Errorf("%+v: warnings %q, want %q", c.d, got, c.want)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("warning %q, want %q", got[i], w)
			}
		}
	}
}

func TestTrafficDiffRefusals(t *testing.T) {
	tr := openClearTraffic(t)
	insertExchange(t, tr, "a", "http://app.test/a", "GET /a HTTP/1.1\n")
	stream, err := tr.RecordRawTCPStream(traffic.RawTCPCapture{Host: "app.test", Port: 22, S2CData: []byte("x"), S2CBytes: 1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, nil, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_diff")
	for in, want := range map[string]string{
		`{"baseline_id":"a"}`:                                         "are required",
		`{"baseline_id":" ","comparison_id":"a"}`:                     "are required",
		`{"baseline_id":"a","comparison_id":"a "}`:                    "the same exchange",
		`{"baseline_id":"a","comparison_id":"b"}`:                     `exchange "b" not found`,
		fmt.Sprintf(`{"baseline_id":%q,"comparison_id":"a"}`, stream): "raw TCP stream",
		`{"baseline_id":7}`:                                           "invalid input",
	} {
		if r, err := tool.Run(context.Background(), json.RawMessage(in)); err != nil || !r.IsError || !strings.Contains(r.Content, want) {
			t.Errorf("%s: %q, %v, want %q", in, r.Content, err, want)
		}
	}
}

func TestTrafficDiffOfWholeBodies(t *testing.T) {
	out := diffResult(&traffic.Diff{Baseline: traffic.DiffSide{BodyBytes: -1}, ValuesDiffer: 1, Fields: []traffic.DiffField{{Change: "type", Count: 1}}}, pageMask{})
	if b, _ := json.Marshal(out); !strings.Contains(string(b), `{"path":"(whole body)","change":"type","count":1}`) || strings.Contains(string(b), "-1") {
		t.Errorf("%s", b)
	}
}

// Names and paths come from the target or the client, hidden characters included.
func TestTrafficDiffWritesOutHiddenCharacters(t *testing.T) {
	tr := openClearTraffic(t)
	for i, v := range []string{"1", "2"} {
		if err := tr.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "http://app.test/" + strings.Repeat("u", maxDiffURL) + "?a=" + v, RequestHeaders: map[string]string{"Cookie": "a\u202eb=" + v},
			ResponseHeaders: map[string]string{"location": "/\u202e", "content-type": "a/\u202e"}, ResponseBody: fmt.Sprintf(`{"c\u202ed":%s,"%s":%s}`, v, strings.Repeat("k", 400), v)}); err != nil {
			t.Fatal(i, err)
		}
	}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, nil, 1, 1, nil)
	rows, err := tr.Search("app.test", 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	out, raw := runDiff(t, reg, rows[0].ID, rows[1].ID)
	if strings.Contains(raw, "\u202e") || strings.Contains(raw, `\u202e`) || len(out.Fields) != 2 {
		t.Errorf("hidden characters: %s", raw)
	}
	for _, got := range []string{out.Differ[0], out.Fields[0].Path, out.Baseline.Location, out.Baseline.ContentType} {
		if !strings.Contains(got, `\x{E2 80 AE}`) {
			t.Errorf("%q does not show the hidden character", got)
		}
	}
	if p := out.Fields[1].Path; !strings.HasPrefix(p, strings.Repeat("k", maxDiffName)) || !strings.Contains(p, "truncated") {
		t.Errorf("long path: %q", p)
	}
	if !strings.Contains(out.Baseline.URL, "truncated") {
		t.Errorf("long address: %d characters", len(out.Baseline.URL))
	}

	// Without the stored passwords nothing is shown.
	tool, _ := reg.Lookup("traffic_diff")
	ctx := WithPageMask(context.Background(), func(context.Context) (*redact.Engine, error) { return nil, errors.New("db down") })
	if r, err := tool.Run(ctx, json.RawMessage(fmt.Sprintf(`{"baseline_id":%q,"comparison_id":%q}`, rows[0].ID, rows[1].ID))); err != nil || !r.IsError || !strings.Contains(r.Content, "db down") {
		t.Errorf("without the passwords: %q, %v", r.Content, err)
	}
}
