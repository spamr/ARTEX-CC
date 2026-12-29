package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type scopeMockStore struct {
	mockStore
	inScope bool
	reason  string
}

func (m *scopeMockStore) IsInScope(_ context.Context, _ int64, target string) (bool, string, string, error) {
	return m.inScope, m.reason, "", nil
}

func TestCheckScopeInScope(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{inScope: true, reason: "domain matches scope rule"}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("check_scope")
	if !ok {
		t.Fatal("check_scope not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"in_scope":true`) {
		t.Errorf("expected in_scope:true, got: %s", r.Content)
	}
}

func TestCheckScopeEgressNote(t *testing.T) {
	t.Cleanup(func() { ExecEgress = "" })
	for _, tc := range []struct {
		mode    string
		inScope bool
		want    string
	}{
		{"scope", true, "until its address or range is in scope"},
		{"proxy", true, "rejects every direct connection"},
		{"scope", false, ""},
		{"proxy", false, ""},
		{"off", true, ""},
		{"", true, ""},
	} {
		ExecEgress = tc.mode
		reg := NewRegistry()
		RegisterScopeTools(reg, &scopeMockStore{inScope: tc.inScope}, 1, 1)
		tool, _ := reg.Lookup("check_scope")
		r, err := tool.Run(context.Background(), json.RawMessage(`{"target": "app.example.com"}`))
		if err != nil || r.IsError {
			t.Fatalf("mode %q: %v %s", tc.mode, err, r.Content)
		}
		var got struct {
			Note string `json:"egress_note"`
		}
		if err := json.Unmarshal([]byte(r.Content), &got); err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && got.Note != "" || !strings.Contains(got.Note, tc.want) || tc.want != "" && !strings.Contains(got.Note, "not a closed port") {
			t.Errorf("mode %q, in scope %v: egress_note = %q, want %q", tc.mode, tc.inScope, got.Note, tc.want)
		}
	}
}

func TestCheckScopeOutOfScope(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{inScope: false, reason: "target does not match any scope rule"}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("check_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"target": "evil.com"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success (scope check returns JSON, not error), got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"in_scope":false`) {
		t.Errorf("expected in_scope:false, got: %s", r.Content)
	}
}

func TestCheckScopeEmptyTarget(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("check_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"target": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty target")
	}
	if !strings.Contains(r.Content, "target is required") {
		t.Errorf("expected 'target is required', got: %s", r.Content)
	}
}

func TestCheckScopeInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("check_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
	if !strings.Contains(r.Content, "invalid input:") {
		t.Errorf("expected 'invalid input:' prefix, got: %s", r.Content)
	}
}

func TestRecordCoverageNoTask(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 0, 1)

	tool, ok := reg.Lookup("record_coverage")
	if !ok {
		t.Fatal("record_coverage not found")
	}
	r, err := tool.Run(context.Background(), json.RawMessage(`{"surface":"x","risk_area":"xss","outcome":"no_issue_found"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error when taskID is 0")
	}
	if !strings.Contains(r.Content, "requires a task context") {
		t.Errorf("expected 'requires a task context', got: %s", r.Content)
	}
}

func TestRecordCoverageHappyPath(t *testing.T) {
	t.Parallel()
	ms := &scopeMockStore{}
	reg := NewRegistry()
	RegisterScopeTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("record_coverage")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"surface":"login form","risk_area":"sqli","outcome":"no_issue_found","evidence":"fact-42"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if r.Content != "recorded" {
		t.Errorf("expected 'recorded', got: %s", r.Content)
	}
}

type coverageMockStore struct {
	mockStore
	got []CoverageEntry
}

func (m *coverageMockStore) RecordCoverage(_ context.Context, _ int64, e CoverageEntry) error {
	m.got = append(m.got, e)
	return nil
}

func TestIsDiscoveryRiskArea(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"content_discovery":      true,
		"Content Discovery":      true,
		"route-discovery":        true,
		"api_endpoint_discovery": true,
		"routes":                 true,
		"directory_enumeration":  true,
		"forced_browsing":        true,
		"forced browsing":        true,
		"path_discovery":         true,
		"api_discovery":          true,
		"directory_bruteforce":   true,
		"dir-bruteforce":         true,
		"login_bruteforce":       false,
		"password_bruteforce":    false,
		"sqli":                   false,
		"idor":                   false,
		"discovery":              false,
		"subdomain_takeover":     false,
	} {
		if got := isDiscoveryRiskArea(in); got != want {
			t.Errorf("isDiscoveryRiskArea(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRecordCoverageDiscoveryChecklist(t *testing.T) {
	t.Parallel()
	complete := `{"wordlist":"/opt/wordlists/common.txt","entries_tested":391,"nested_paths":["/api/v1/FUZZ"],` +
		`"parameters_tested":["id","debug"],"methods_tested":["GET","POST","OPTIONS"],"static_reviewed":["/static/app.js"]}`
	cases := []struct {
		name     string
		in       string
		wantErr  []string
		wantEvid string
		recorded bool
	}{
		{
			name:    "no checklist",
			in:      `{"surface":"https://t.example","risk_area":"content_discovery","outcome":"no_issue_found","evidence":"traffic:4"}`,
			wantErr: []string{"needs discovery_checklist", "at least 50 entries", "methods_tested", "needs_follow_up", "not_applicable with a reason"},
		},
		{
			name:    "ruled out without checklist",
			in:      `{"surface":"https://t.example","risk_area":"route discovery","outcome":"ruled_out","reason":"all 404"}`,
			wantErr: []string{"needs discovery_checklist"},
		},
		{
			name: "short wordlist and missing checks",
			in: `{"surface":"https://t.example","risk_area":"content_discovery","outcome":"no_issue_found",` +
				`"discovery_checklist":{"wordlist":"mine","entries_tested":12,"methods_tested":["GET"," "]}}`,
			wantErr: []string{"discovery_checklist incomplete", "entries_tested of at least 50", "nested_paths", "parameters_tested", "static_reviewed", "needs_follow_up", "not_applicable with a reason"},
		},
		{
			name:     "complete",
			in:       `{"surface":"https://t.example","risk_area":"content_discovery","outcome":"no_issue_found","evidence":"traffic:4","discovery_checklist":` + complete + `}`,
			wantEvid: "traffic:4",
			recorded: true,
		},
		{
			name:     "complete without evidence keeps evidence empty",
			in:       `{"surface":"https://t.example","risk_area":"content_discovery","outcome":"no_issue_found","discovery_checklist":` + complete + `}`,
			recorded: true,
		},
		{
			name:     "complete ruled out",
			in:       `{"surface":"https://t.example","risk_area":"route_discovery","outcome":"ruled_out","reason":"done","discovery_checklist":` + complete + `}`,
			recorded: true,
		},
		{
			name:     "follow up needs no checklist",
			in:       `{"surface":"https://t.example","risk_area":"content_discovery","outcome":"needs_follow_up"}`,
			recorded: true,
		},
		{
			name:     "not applicable needs no checklist",
			in:       `{"surface":"ssh://t.example","risk_area":"content_discovery","outcome":"not_applicable","reason":"no HTTP service"}`,
			recorded: true,
		},
		{
			name:     "other risk areas unchanged",
			in:       `{"surface":"/login","risk_area":"sqli","outcome":"no_issue_found","evidence":"fact-42"}`,
			wantEvid: "fact-42",
			recorded: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ms := &coverageMockStore{}
			reg := NewRegistry()
			RegisterScopeTools(reg, ms, 1, 1)
			tool, _ := reg.Lookup("record_coverage")
			r, err := tool.Run(context.Background(), json.RawMessage(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if tc.recorded {
				if r.IsError || len(ms.got) != 1 {
					t.Fatalf("want recorded, got %q (%d entries)", r.Content, len(ms.got))
				}
				if ms.got[0].Evidence != tc.wantEvid {
					t.Errorf("evidence = %q, want %q", ms.got[0].Evidence, tc.wantEvid)
				}
				return
			}
			if !r.IsError || len(ms.got) != 0 {
				t.Fatalf("want refusal, got %q (%d entries)", r.Content, len(ms.got))
			}
			for _, w := range tc.wantErr {
				if !strings.Contains(r.Content, w) {
					t.Errorf("error %q lacks %q", r.Content, w)
				}
			}
		})
	}
}

func TestRecordCoverageDescriptionNamesShippedWordlists(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterScopeTools(reg, &mockStore{}, 1, 1)
	tool, _ := reg.Lookup("record_coverage")
	for _, w := range []string{"/opt/wordlists", "/usr/share/artex-cc/wordlists", "not_applicable with a reason"} {
		if !strings.Contains(tool.Description, w) {
			t.Errorf("description does not mention %s", w)
		}
	}
	for _, n := range []string{"common.txt", "api.txt", "params.txt", "subdomains.txt"} {
		if !strings.Contains(tool.Description, n) {
			t.Errorf("description does not name %s", n)
		}
		if _, err := os.Stat(filepath.Join("..", "wordlists", n)); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}
