package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type findingMockStore struct {
	mockStore
	addFindingID     int64
	addFindingErr    error
	addFindingNodeID int64
	findings         []Finding
	findingsErr      error
	trafficErr       error
	trafficList      []TrafficBinding
	bindErr          error
	mergedFinding    *MergedFinding
	mergeErr         error
	dismissErr       error
	dupes            []Finding
	trafficCount     int
	trafficCountFn   func(int64) (int, error)
	evidenceCount    int
	boundSnapshot    string
	added            FindingInput
}

func (m *findingMockStore) AddFinding(_ context.Context, f FindingInput) (int64, int64, error) {
	m.added = f
	return m.addFindingID, m.addFindingNodeID, m.addFindingErr
}

func (m *findingMockStore) ListFindings(_ context.Context, _ int64) ([]Finding, error) {
	return m.findings, m.findingsErr
}

func (m *findingMockStore) ListFindingTraffic(_ context.Context, _ int64) ([]TrafficBinding, error) {
	return m.trafficList, m.trafficErr
}

func (m *findingMockStore) CitedTraffic(_ context.Context) ([]string, error) {
	return nil, nil
}

func (m *findingMockStore) BindFindingTraffic(_ context.Context, _, _ int64, snapshotID, _, _ string, _ int) error {
	m.boundSnapshot = snapshotID
	return m.bindErr
}

func (m *findingMockStore) FindingTrafficCount(_ context.Context, findingID int64) (int, error) {
	if m.trafficCountFn != nil {
		return m.trafficCountFn(findingID)
	}
	return m.trafficCount, nil
}

func (m *findingMockStore) FindingEvidenceCount(_ context.Context, _ int64) (int, error) {
	return m.evidenceCount, nil
}

func (m *findingMockStore) MergeFindings(_ context.Context, _, _ int64, _ []int64) (*MergedFinding, error) {
	return m.mergedFinding, m.mergeErr
}

func (m *findingMockStore) DismissFinding(_ context.Context, _, _ int64, _ string) error {
	return m.dismissErr
}

func (m *findingMockStore) FindPotentialDuplicates(_ context.Context, _ int64, _, _ string, _ []int64) ([]Finding, error) {
	return m.dupes, nil
}

func TestReportFindingHappyPath(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 7, addFindingNodeID: 40}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("report_finding")
	if !ok {
		t.Fatal("report_finding not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "xss",
		"severity": "high",
		"summary": "Reflected XSS in search param",
		"evidence": "curl output shows injection"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"finding_id":7`) {
		t.Errorf("expected finding_id 7, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"node_id":40`) {
		t.Errorf("expected node_id 40, got: %s", r.Content)
	}
}

func TestReportFindingWithDuplicates(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 8, dupes: []Finding{{ID: 3, VulnClass: "SQLi", Severity: "high", Summary: "SQLi in login"}}}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "sqli",
		"severity": "critical",
		"summary": "SQL injection in login",
		"asset_ids": [1, 2]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"possible_duplicates":[{"id":3,"vulnclass":"SQLi","severity":"high","summary":"SQLi in login"}]`) {
		t.Errorf("expected possible_duplicates, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "merge_findings") {
		t.Errorf("expected a merge hint, got: %s", r.Content)
	}
	if strings.Contains(r.Content, "superseded_by_reopen") {
		t.Errorf("superseded note without a superseded match: %s", r.Content)
	}
}

func TestReportFindingNotesSupersededDuplicate(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 8, dupes: []Finding{{ID: 3, VulnClass: "SQLi", Severity: "high", Summary: "old", SupersededByReopen: 12}}}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, _ := tool.Run(context.Background(), json.RawMessage(`{"vulnclass": "sqli", "severity": "high", "summary": "new", "asset_ids": [1]}`))
	if r.IsError {
		t.Fatalf("report_finding: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"superseded_by_reopen":12`) || !strings.Contains(r.Content, "reopened for a redo") {
		t.Errorf("want the superseded match marked and noted, got: %s", r.Content)
	}
}

func TestReportFindingFingerprintsStructuredFieldsOnly(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 9}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)
	tool, _ := reg.Lookup("report_finding")
	run := func(in string) FindingInput {
		t.Helper()
		if r, _ := tool.Run(context.Background(), json.RawMessage(in)); r.IsError {
			t.Fatalf("report_finding: %s", r.Content)
		}
		return ms.added
	}

	first := run(`{"vulnclass": "Reflected XSS", "severity": "medium", "summary": "q on /search reflects script", "asset_ids": [5],
		"method": "get", "path": "https://shop.test/Search?q=<svg>", "parameter": "Q"}`)
	if first.Location != (FindingLocation{Method: "GET", Path: "/search", Parameter: "q"}) {
		t.Errorf("stored location %+v, want it normalized", first.Location)
	}
	if want := FindingFingerprint("reflected xss", []int64{5}, FindingLocation{Method: "GET", Path: "/search", Parameter: "q"}); first.Fingerprint != want || want == "" {
		t.Errorf("fingerprint %q, want %q", first.Fingerprint, want)
	}

	reworded := run(`{"vulnclass": "reflected-xss", "severity": "high", "name": "XSS", "summary": "Script injection through the lang parameter of /search?q=x&lang=en and /about",
		"evidence": "GET /other?id=1", "asset_ids": [5], "method": "GET", "path": "/search", "parameter": "q"}`)
	if reworded.Fingerprint != first.Fingerprint {
		t.Error("the name, summary and evidence changed the fingerprint")
	}

	other := run(`{"vulnclass": "Reflected XSS", "severity": "medium", "summary": "q on /search reflects script", "asset_ids": [5],
		"method": "GET", "path": "/search", "parameter": "lang"}`)
	if other.Fingerprint == first.Fingerprint {
		t.Error("another parameter got the same fingerprint")
	}

	prose := run(`{"vulnclass": "Reflected XSS", "severity": "medium", "summary": "Reflected XSS in the q parameter of GET /search", "asset_ids": [5]}`)
	if prose.Fingerprint != "" {
		t.Errorf("a finding without method and path got fingerprint %q", prose.Fingerprint)
	}

	distinct := run(`{"vulnclass": "Reflected XSS", "severity": "medium", "summary": "s", "asset_ids": [5],
		"method": "GET", "path": "/search", "parameter": "q", "distinct": true}`)
	if distinct.Fingerprint != "" || distinct.Location.Path != "/search" {
		t.Errorf("distinct: true should keep the location without a fingerprint, got %+v", distinct)
	}

	redirect := run(`{"vulnclass": "open redirect", "severity": "low", "summary": "s", "asset_ids": [5],
		"method": "GET", "path": "https://app.test/r/https://evil.test", "parameter": "next"}`)
	if redirect.Location.Path != "/r/https://evil.test" || redirect.Fingerprint != FindingFingerprint("open redirect", []int64{5}, redirect.Location) {
		t.Errorf("an embedded URL was cut: %+v", redirect)
	}
}

func TestReportFindingExactDuplicate(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		addFindingErr: &DuplicateFindingError{
			Existing: Finding{ID: 4, NodeID: 41, VulnClass: "IDOR", Severity: "high", Summary: "first", Status: "pending"},
			Name:     "Profile IDOR", Evidence: "GET /api/users/2 returned bob",
		},
		dupes: []Finding{{ID: 4, VulnClass: "IDOR", Severity: "high", Summary: "first"}},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"vulnclass": "Insecure Direct Object Reference", "severity": "high", "summary": "IDOR on /api/users/3",
		"asset_ids": [7, 5, 7], "method": "GET", "path": "/api/users/3"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("an exact duplicate should point to the existing finding, got error: %s", r.Content)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	if out["duplicate_of"] != float64(4) || out["node_id"] != float64(41) {
		t.Errorf("want duplicate_of 4 and node_id 41, got: %s", r.Content)
	}
	for _, k := range []string{"finding_id", "possible_duplicates"} {
		if _, ok := out[k]; ok {
			t.Errorf("a refused finding has no %s: %s", k, r.Content)
		}
	}
	matched, _ := json.Marshal(out["matched_on"])
	if want := `{"asset_ids":[5,7],"method":"GET","operation":"","parameter":"","path":"/api/users/{id}","vulnclass":"idor"}`; string(matched) != want {
		t.Errorf("matched_on = %s, want %s", matched, want)
	}
	existing, _ := out["existing"].(map[string]any)
	if existing["name"] != "Profile IDOR" || existing["summary"] != "first" || existing["evidence_excerpt"] != "GET /api/users/2 returned bob" {
		t.Errorf("existing should carry name, summary and evidence, got: %v", out["existing"])
	}
	if !strings.Contains(r.Content, "distinct: true") {
		t.Errorf("note should say how to record a different issue: %s", r.Content)
	}
}

func TestReportFindingLocationTooLong(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterFindingTools(reg, &findingMockStore{addFindingID: 1}, 1, 1)
	tool, _ := reg.Lookup("report_finding")
	in, _ := json.Marshal(map[string]any{"vulnclass": "xss", "severity": "low", "summary": "x", "path": "/" + strings.Repeat("a", maxTextLen)})
	r, _ := tool.Run(context.Background(), in)
	if !r.IsError || !strings.Contains(r.Content, "path exceeds maximum length") {
		t.Errorf("want a path length error, got: %s", r.Content)
	}
}

func TestReportFindingMethodToken(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 1}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)
	tool, _ := reg.Lookup("report_finding")
	run := func(method string) Result {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"vulnclass": "xss", "severity": "low", "summary": "x", "method": method, "path": "/search"})
		r, err := tool.Run(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, m := range []string{"get", " PROPFIND ", "M-SEARCH", "X_CUSTOM.1", strings.Repeat("A", 32)} {
		if r := run(m); r.IsError {
			t.Errorf("method %q refused: %s", m, r.Content)
		}
	}
	for _, m := range []string{`=HYPERLINK("http://evil.test","x")&"`, "@SUM(1)", "GET /x", "GET\tX", "G(ET)", "PÖST", strings.Repeat("A", 33)} {
		r := run(m)
		if !r.IsError || !strings.Contains(r.Content, "method must be an HTTP method") {
			t.Errorf("method %q accepted: %s", m, r.Content)
		}
	}
}

func TestReportFindingRejectsNonIntentIntentID(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 7, addFindingNodeID: 7}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"vulnclass": "xss", "severity": "high", "summary": "x", "intent_id": 7}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError || !strings.Contains(r.Content, "intent_id must be an intent") {
		t.Errorf("expected intent_id error, got: %s", r.Content)
	}
}

func TestNormalizeVulnClass(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"IDOR":                               "idor",
		" idor ":                             "idor",
		"Insecure Direct Object Reference":   "idor",
		"insecure-direct-object-references":  "idor",
		"SQL Injection":                      "sqli",
		"sql_injection":                      "sqli",
		"Cross-Site Scripting (XSS)":         "xss",
		"Server-Side Request Forgery (SSRF)": "ssrf",
		"Stored XSS":                         "storedxss",
		"information-disclosure":             "informationdisclosure",
	}
	for in, want := range cases {
		if got := NormalizeVulnClass(in); got != want {
			t.Errorf("NormalizeVulnClass(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReportFindingMissingVulnclass(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"severity": "high",
		"summary": "test"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing vulnclass")
	}
	if !strings.Contains(r.Content, "vulnclass is required") {
		t.Errorf("expected vulnclass required, got: %s", r.Content)
	}
}

func TestReportFindingMissingSummary(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "xss",
		"severity": "low"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing summary")
	}
	if !strings.Contains(r.Content, "summary is required") {
		t.Errorf("expected summary required, got: %s", r.Content)
	}
}

func TestReportFindingInvalidSeverity(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "xss",
		"severity": "mega",
		"summary": "test"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid severity")
	}
	if !strings.Contains(r.Content, "not valid") {
		t.Errorf("expected severity validation error, got: %s", r.Content)
	}
}

func TestReportFindingSeverityNormalization(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingID: 1}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "xss",
		"severity": "HIGH",
		"summary": "test finding"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success for uppercase severity, got error: %s", r.Content)
	}
}

func TestReportFindingStoreError(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{addFindingErr: fmt.Errorf("unique constraint")}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"vulnclass": "xss",
		"severity": "high",
		"summary": "test"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "unique constraint") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestReportFindingInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("report_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
	if !strings.Contains(r.Content, "invalid input:") {
		t.Errorf("expected 'invalid input:', got: %s", r.Content)
	}
}

func TestListFindingsHappyPath(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		findings: []Finding{
			{ID: 1, VulnClass: "xss", Severity: "high", Summary: "XSS in search"},
			{ID: 2, VulnClass: "sqli", Severity: "critical", Summary: "SQLi in login", Dismissed: true, DismissReason: "false positive"},
		},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("list_findings")
	if !ok {
		t.Fatal("list_findings not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"xss"`) {
		t.Errorf("expected xss vulnclass, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"dismissed":true`) {
		t.Errorf("expected dismissed flag, got: %s", r.Content)
	}
}

func TestListFindingsShowsLocation(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		findings: []Finding{
			{ID: 1, VulnClass: "idor", Severity: "high", Summary: "IDOR on users", Location: FindingLocation{Method: "GET", Path: "/api/users/{id}", Parameter: "id"}},
			{ID: 2, VulnClass: "info_disclosure", Severity: "low", Summary: "Banner"},
		},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)
	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil || r.IsError {
		t.Fatalf("list_findings: %v %s", err, r.Content)
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"method": "GET", "path": "/api/users/{id}", "parameter": "id"}
	if got := out[0]["location"]; !reflect.DeepEqual(got, want) {
		t.Errorf("location = %v, want %v", got, want)
	}
	if _, ok := out[1]["location"]; ok {
		t.Errorf("finding without a location has one: %v", out[1])
	}
}

func TestListFindingsEmpty(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{findings: []Finding{}}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `[]`) {
		t.Errorf("expected empty array, got: %s", r.Content)
	}
}

func TestListFindingsStoreError(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{findingsErr: fmt.Errorf("connection reset")}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "connection reset") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestListFindingsWithMergedInto(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		findings: []Finding{
			{ID: 5, Summary: "merged one", MergedInto: 3},
		},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"merged_into":3`) {
		t.Errorf("expected merged_into, got: %s", r.Content)
	}
}

func TestListFindingsWithTrafficCount(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		findings:     []Finding{{ID: 10, Summary: "has traffic"}},
		trafficCount: 3,
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"traffic_count":3`) {
		t.Errorf("expected traffic_count, got: %s", r.Content)
	}
}

func TestListFindingsWithEvidenceCount(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		findings:      []Finding{{ID: 10, Summary: "has a bound capture"}},
		evidenceCount: 2,
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"evidence_count":2`) {
		t.Errorf("expected evidence_count, got: %s", r.Content)
	}
}

func TestListFindingsOmitsZeroEvidenceCount(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{findings: []Finding{{ID: 10, Summary: "nothing bound"}}}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("list_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if strings.Contains(r.Content, "evidence_count") {
		t.Errorf("expected no evidence_count for a finding with none bound, got: %s", r.Content)
	}
}

type oobCountStore struct {
	*findingMockStore
	count int
	err   error
}

func (m *oobCountStore) FindingOOBCount(context.Context, int64) (int, error) { return m.count, m.err }

func TestListFindingsOOBCount(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		store oobCountStore
		want  bool
	}{
		"bound":   {oobCountStore{count: 2}, true},
		"nothing": {oobCountStore{}, false},
		"unknown": {oobCountStore{count: 2, err: errTestSync}, false},
	} {
		c.store.findingMockStore = &findingMockStore{findings: []Finding{{ID: 10, Summary: "blind"}}}
		r, err := makeListFindings(&c.store, 1).Run(context.Background(), json.RawMessage(`{}`))
		if err != nil || r.IsError {
			t.Fatalf("%s: err=%v res=%+v", name, err, r)
		}
		if strings.Contains(r.Content, `"oob_count":2`) != c.want || strings.Contains(r.Content, "oob_count") != c.want {
			t.Errorf("%s: want oob_count %v, got: %s", name, c.want, r.Content)
		}
	}
}

func snapshotFound(_ string, record func() error) error { return record() }

func noStream(string) (*traffic.RawTCPStream, error) { return nil, nil }

func TestBindFindingTrafficUnknownSnapshot(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, func(string, func() error) error { return traffic.ErrNotRecorded }, noStream)

	r, err := tool.Run(context.Background(), json.RawMessage(`{"finding_id": 7, "snapshot_id": "does-not-exist"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError || !strings.Contains(r.Content, "not found") {
		t.Fatalf("expected not-found error, got: %s", r.Content)
	}
	if ms.boundSnapshot != "" {
		t.Errorf("store.BindFindingTraffic called with %q for unknown snapshot", ms.boundSnapshot)
	}
}

func TestBindFindingTrafficHappyPath(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{trafficList: []TrafficBinding{{ID: 1}}}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 7,
		"snapshot_id": "snap-abc123",
		"role": "proof",
		"note": "shows the XSS payload"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "snap-abc123") {
		t.Errorf("expected snapshot_id in result, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "proof") {
		t.Errorf("expected role in result, got: %s", r.Content)
	}
}

func TestBindFindingTrafficDefaultRole(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 7,
		"snapshot_id": "snap-def456"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "supporting") {
		t.Errorf("expected default role 'supporting', got: %s", r.Content)
	}
}

func TestBindFindingTrafficMissingFindingID(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"snapshot_id": "snap-123"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing finding_id")
	}
	if !strings.Contains(r.Content, "finding_id is required") {
		t.Errorf("expected finding_id required, got: %s", r.Content)
	}
}

func TestBindFindingTrafficMissingSnapshotID(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 7,
		"snapshot_id": ""
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty snapshot_id")
	}
	if !strings.Contains(r.Content, "snapshot_id is required") {
		t.Errorf("expected snapshot_id required, got: %s", r.Content)
	}
}

func TestBindFindingTrafficInvalidRole(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 7,
		"snapshot_id": "snap-123",
		"role": "invalid_role"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid role")
	}
	if !strings.Contains(r.Content, "not valid") {
		t.Errorf("expected role validation error, got: %s", r.Content)
	}
}

func TestBindFindingTrafficStoreError(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{bindErr: fmt.Errorf("foreign key")}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 7,
		"snapshot_id": "snap-123",
		"role": "proof"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "foreign key") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestBindFindingTrafficInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	tool := makeBindFindingTraffic(ms, 1, snapshotFound, noStream)
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestMergeFindingsHappyPath(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		mergedFinding: &MergedFinding{
			ID:        1,
			VulnClass: "xss",
			Severity:  "high",
			Summary:   "merged XSS",
			Status:    "confirmed",
		},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("merge_findings")
	if !ok {
		t.Fatal("merge_findings not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_ids": [1, 2, 3],
		"primary_id": 1
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"vulnclass":"xss"`) {
		t.Errorf("expected merged vulnclass, got: %s", r.Content)
	}
}

func TestMergeFindingsReportsResolvedPrimaryAndSkipped(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{
		mergedFinding: &MergedFinding{
			ID:                 7,
			Status:             "confirmed",
			RequestedPrimaryID: 1,
			Skipped:            []SkippedFinding{{ID: 2, Reason: "already merged into finding 7"}},
			Superseded:         []int64{3},
			ReopenedGoals:      []int64{9},
		},
	}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)
	tool, _ := reg.Lookup("merge_findings")

	r, err := tool.Run(context.Background(), json.RawMessage(`{"finding_ids": [1, 2], "primary_id": 1}`))
	if err != nil || r.IsError {
		t.Fatalf("merge_findings: %v %s", err, r.Content)
	}
	for _, want := range []string{`"id":7`, `"requested_primary_id":1`, `"skipped":[{"id":2,"reason":"already merged into finding 7"}]`, `"superseded":[3]`, `"reopened_goals":[9]`} {
		if !strings.Contains(r.Content, want) {
			t.Errorf("result missing %s: %s", want, r.Content)
		}
	}
}

func TestMergeFindingsMissingPrimaryID(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("merge_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_ids": [1, 2]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing primary_id")
	}
	if !strings.Contains(r.Content, "primary_id is required") {
		t.Errorf("expected primary_id required, got: %s", r.Content)
	}
}

func TestMergeFindingsTooFewIDs(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("merge_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_ids": [1],
		"primary_id": 1
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for too few finding IDs")
	}
	if !strings.Contains(r.Content, "at least two") {
		t.Errorf("expected at least two error, got: %s", r.Content)
	}
}

func TestMergeFindingsPrimaryNotInList(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("merge_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_ids": [2, 3],
		"primary_id": 1
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error when primary_id not in finding_ids")
	}
	if !strings.Contains(r.Content, "must include primary_id") {
		t.Errorf("expected must include primary_id, got: %s", r.Content)
	}
}

func TestMergeFindingsStoreError(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{mergeErr: fmt.Errorf("merge conflict")}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("merge_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_ids": [1, 2],
		"primary_id": 1
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "merge conflict") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestMergeFindingsInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("merge_findings")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestDismissFindingHappyPath(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("dismiss_finding")
	if !ok {
		t.Fatal("dismiss_finding not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 5,
		"reason": "false positive: test data"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "finding 5 dismissed") {
		t.Errorf("expected dismissal confirmation, got: %s", r.Content)
	}
}

func TestDismissFindingMissingFindingID(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("dismiss_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"reason": "not real"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing finding_id")
	}
	if !strings.Contains(r.Content, "finding_id is required") {
		t.Errorf("expected finding_id required, got: %s", r.Content)
	}
}

func TestDismissFindingMissingReason(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("dismiss_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 5,
		"reason": ""
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty reason")
	}
	if !strings.Contains(r.Content, "reason is required") {
		t.Errorf("expected reason required, got: %s", r.Content)
	}
}

func TestDismissFindingStoreError(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{dismissErr: fmt.Errorf("not found")}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("dismiss_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"finding_id": 999,
		"reason": "gone"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "not found") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestDismissFindingInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &findingMockStore{}
	reg := NewRegistry()
	RegisterFindingTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("dismiss_finding")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}
