package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type assetMockStore struct {
	mockStore
	insertErr    error
	insertedID   int64
	listAssets   []Asset
	listTotal    int
	listErr      error
	companies    []Company
	companyTask  int64
	companiesErr error
	scopeErr     error
	scopeAdded   int
	scopePending int
	scopeInvalid int
	scopeErrors  []string
	untestedErr  error
	inScope      bool
	inserted     []AssetInput
	scopeReason  string
}

func (m *assetMockStore) InsertAsset(_ context.Context, _ int64, in AssetInput) (int64, error) {
	if m.insertErr != nil {
		return 0, m.insertErr
	}
	m.inserted = append(m.inserted, in)
	return m.insertedID, nil
}

func (m *assetMockStore) ListAssets(_ context.Context, _ AssetFilter) ([]Asset, int, error) {
	return m.listAssets, m.listTotal, m.listErr
}

func (m *assetMockStore) ListCompanies(_ context.Context, taskID int64) ([]Company, error) {
	m.companyTask = taskID
	return m.companies, m.companiesErr
}

func (m *assetMockStore) AddCompanyScope(_ context.Context, _ int64, _ []string, _ string) (int, int, int, []string, error) {
	return m.scopeAdded, m.scopePending, m.scopeInvalid, m.scopeErrors, m.scopeErr
}

func (m *assetMockStore) ListUntestedAssets(_ context.Context, _ int64, _ string, _, _ int) ([]Asset, int, error) {
	return m.listAssets, m.listTotal, m.untestedErr
}

func (m *assetMockStore) IsInScope(_ context.Context, _ int64, _ string) (bool, string, string, error) {
	return m.inScope, m.scopeReason, "", nil
}

func TestInsertAssetsHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{insertedID: 42, inScope: true}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("insert_assets")
	if !ok {
		t.Fatal("insert_assets not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"assets": [{"type": "root_domain", "domain": "example.com"}]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"id":42`) {
		t.Errorf("expected id 42 in result, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"type":"root_domain"`) {
		t.Errorf("expected type root_domain in result, got: %s", r.Content)
	}
}

func TestInsertAssetsSoftware(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{insertedID: 1, inScope: true}
	r, err := makeInsertAssets(ms, 1).Run(context.Background(), json.RawMessage(`{"assets":[{"type":"service","service_name":"ssh","port":22,
		"software":{"product":"OpenSSH","version":"8.2p1","extra_info":"protocol 2.0","cpe":["cpe:/a:openbsd:openssh:8.2p1"]}}]}`))
	if err != nil || r.IsError || len(ms.inserted) != 1 {
		t.Fatalf("run: %v, %s, inserted %d", err, r.Content, len(ms.inserted))
	}
	want := &Software{Product: "OpenSSH", Version: "8.2p1", ExtraInfo: "protocol 2.0", CPE: []string{"cpe:/a:openbsd:openssh:8.2p1"}}
	if got := ms.inserted[0].Software; !reflect.DeepEqual(got, want) {
		t.Errorf("software = %+v, want %+v", got, want)
	}
}

func TestSoftwareClean(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ in, want *Software }{
		{nil, nil},
		{&Software{}, nil},
		{&Software{Product: " ", Version: "\t", ExtraInfo: "\n", CPE: []string{"", " "}}, nil},
		{&Software{Product: " a "}, &Software{Product: "a"}},
		{&Software{Version: " 1 "}, &Software{Version: "1"}},
		{&Software{ExtraInfo: " x "}, &Software{ExtraInfo: "x"}},
		{&Software{CPE: []string{" ", " cpe:/a:b "}}, &Software{CPE: []string{"cpe:/a:b"}}},
	} {
		if got := tt.in.Clean(); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Clean(%+v) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}

func TestInsertAssetsMultiple(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{insertedID: 10, inScope: true}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"assets": [
			{"type": "root_domain", "domain": "a.com"},
			{"type": "ip", "ip": "10.0.0.1"}
		]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"results"`) {
		t.Errorf("expected results array, got: %s", r.Content)
	}
}

func TestInsertAssetsEmptyArray(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{inScope: true}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"assets": []}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty assets array")
	}
	if !strings.Contains(r.Content, "must not be empty") {
		t.Errorf("expected 'must not be empty', got: %s", r.Content)
	}
}

func TestInsertAssetsInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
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

func TestInsertAssetsMissingType(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{inScope: true}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"assets": [{"domain": "example.com"}]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected partial success with error entry, got full error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "type is required") {
		t.Errorf("expected 'type is required' in errors, got: %s", r.Content)
	}
}

func TestInsertAssetsStoreError(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{insertErr: fmt.Errorf("db constraint violation"), inScope: true}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"assets": [{"type": "root_domain", "domain": "test.com"}]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(r.Content, "db constraint violation") {
		t.Errorf("expected store error in response, got: %s", r.Content)
	}
}

func TestInsertAssetsOutOfScope(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{inScope: false, scopeReason: "not in scope"}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"assets": [{"type": "root_domain", "domain": "evil.com"}]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(r.Content, "out of scope") {
		t.Errorf("expected out of scope error, got: %s", r.Content)
	}
}

func TestListAssetsHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{
		listAssets: []Asset{
			{ID: 1, Type: "root_domain", Label: "example.com"},
			{ID: 2, Type: "ip", Label: "10.0.0.1"},
		},
		listTotal: 2,
	}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("list_assets")
	if !ok {
		t.Fatal("list_assets not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"dsl": "domain=example"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"count":2`) {
		t.Errorf("expected count 2, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"example.com"`) {
		t.Errorf("expected example.com in result, got: %s", r.Content)
	}
}

func TestListAssetsEmptyDSLNoID(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty dsl without id")
	}
	if !strings.Contains(r.Content, "dsl must not be empty") {
		t.Errorf("expected dsl validation error, got: %s", r.Content)
	}
}

func TestListAssetsByID(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{
		listAssets: []Asset{{ID: 5, Type: "ip", Label: "192.168.1.1"}},
		listTotal:  1,
	}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"id": 5}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"count":1`) {
		t.Errorf("expected count 1, got: %s", r.Content)
	}
}

func TestListAssetsByIDs(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{listAssets: []Asset{}, listTotal: 0}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"ids": [1, 2, 3]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
}

func TestListAssetsStoreError(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{listErr: fmt.Errorf("connection lost")}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"dsl": "ip=10"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "connection lost") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestListAssetsInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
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

func TestListCompaniesHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{
		companies: []Company{
			{ID: 1, Name: "Acme Corp", AssetCount: 5},
			{ID: 2, Name: "Beta Inc", AssetCount: 3},
		},
	}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("list_companies")
	if !ok {
		t.Fatal("list_companies not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"count":2`) {
		t.Errorf("expected count 2, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"Acme Corp"`) {
		t.Errorf("expected Acme Corp, got: %s", r.Content)
	}
}

func TestListCompaniesWithSearch(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{
		companies: []Company{
			{ID: 1, Name: "Acme Corp", AssetCount: 5},
			{ID: 2, Name: "Beta Inc", AssetCount: 3},
		},
	}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_companies")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"search": "acme"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"count":1`) {
		t.Errorf("expected count 1, got: %s", r.Content)
	}
	if strings.Contains(r.Content, `"Beta Inc"`) {
		t.Error("expected Beta Inc to be filtered out")
	}
}

func TestListCompaniesStoreError(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{companiesErr: fmt.Errorf("db error")}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_companies")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "db error") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestListCompaniesInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_companies")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestAddCompanyScopeHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{scopeAdded: 2, scopePending: 1}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("add_company_scope")
	if !ok {
		t.Fatal("add_company_scope not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"company": "Acme",
		"scope": "*.acme.com\n10.0.0.0/24",
		"reason": "contract"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"added":2`) {
		t.Errorf("expected added 2, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"pending":1`) || !strings.Contains(r.Content, `"note"`) {
		t.Errorf("expected pending 1 with a note, got: %s", r.Content)
	}
}

func TestAddCompanyScopeEmptyCompany(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("add_company_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"company": "",
		"scope": "*.acme.com",
		"reason": "contract"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty company")
	}
	if !strings.Contains(r.Content, "company must not be empty") {
		t.Errorf("expected company validation error, got: %s", r.Content)
	}
}

func TestAddCompanyScopeInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("add_company_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestAddCompanyScopeStoreError(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{scopeErr: fmt.Errorf("insert failed")}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("add_company_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"company": "Test",
		"scope": "*.test.com",
		"reason": "testing"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "insert failed") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestAddTaskScopeHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("add_task_scope")
	if !ok {
		t.Fatal("add_task_scope not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"kind": "root_domain",
		"value": "example.com",
		"reason": "primary target"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"added"`) {
		t.Errorf("expected added in result, got: %s", r.Content)
	}
}

type pendingScopeStore struct {
	assetMockStore
	pendingKinds map[string]bool
	heldByPolicy bool
}

func (m *pendingScopeStore) AddTaskScopes(_ context.Context, _ int64, entries []ScopeInput, _, source string) ([]ScopeResult, error) {
	if source != "agent" {
		return nil, fmt.Errorf("source = %q, want agent", source)
	}
	out := make([]ScopeResult, len(entries))
	for i, e := range entries {
		p := m.pendingKinds[e.Kind]
		out[i] = ScopeResult{Rule: e.Value, Pending: p, HeldByPolicy: p && m.heldByPolicy}
	}
	return out, nil
}

func TestAddTaskScopeReportsPending(t *testing.T) {
	t.Parallel()
	ms := &pendingScopeStore{pendingKinds: map[string]bool{"root_domain": true}}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)
	tool, _ := reg.Lookup("add_task_scope")

	r, err := tool.Run(context.Background(), json.RawMessage(`{"entries": [
		{"kind": "root_domain", "value": "other.example"},
		{"kind": "keyword", "value": "acme"}
	], "reason": "found in a CNAME"}`))
	if err != nil || r.IsError {
		t.Fatalf("add_task_scope: %v %s", err, r.Content)
	}
	var out struct {
		Added []map[string]any `json:"added"`
		Note  string           `json:"note"`
	}
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Added) != 2 || out.Added[0]["pending"] != true || out.Added[1]["pending"] != nil || out.Note == "" {
		t.Errorf("result = %s, want the root_domain pending with a note", r.Content)
	}

	if strings.Contains(out.Note, "ARTEX_EGRESS_POLICY") {
		t.Errorf("note = %q, want no policy named", out.Note)
	}

	ms.heldByPolicy = true
	r, _ = tool.Run(context.Background(), json.RawMessage(`{"kind": "root_domain", "value": "other.example"}`))
	if !strings.Contains(r.Content, "ARTEX_EGRESS_POLICY=block") || !strings.Contains(r.Content, "web UI Scope page") {
		t.Errorf("held entry = %s, want the policy and the next step named", r.Content)
	}

	ms.pendingKinds = nil
	r, _ = tool.Run(context.Background(), json.RawMessage(`{"kind": "root_domain", "value": "acme.example"}`))
	if strings.Contains(r.Content, "pending") || strings.Contains(r.Content, "note") {
		t.Errorf("enforced entry reported as pending: %s", r.Content)
	}
}

type storedRuleStore struct {
	assetMockStore
	calls int
}

func (m *storedRuleStore) AddTaskScopes(_ context.Context, _ int64, entries []ScopeInput, _, _ string) ([]ScopeResult, error) {
	m.calls++
	out := make([]ScopeResult, len(entries))
	for i, e := range entries {
		out[i].Rule = "stored.example"
		if e.Value == "bad" {
			out[i] = ScopeResult{Err: errors.New("invalid root domain: bad")}
		}
	}
	return out, nil
}

func TestAddTaskScopeReportsStoredRule(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	ms := &storedRuleStore{}
	RegisterAssetTools(reg, ms, 1)
	tool, _ := reg.Lookup("add_task_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"entries":[{"kind":"root_domain","value":"https://stored.example/app"},{"kind":"root_domain","value":"bad"}]}`))
	if err != nil || r.IsError {
		t.Fatalf("add_task_scope: %v %s", err, r.Content)
	}
	var out struct {
		Added  []map[string]any  `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Added) != 1 || out.Added[0]["value"] != "stored.example" || out.Errors["1"] == "" {
		t.Errorf("result = %s, want the stored rule and an error for the second entry", r.Content)
	}
	if ms.calls != 1 {
		t.Errorf("the entries were stored in %d calls, want 1", ms.calls)
	}
}

func TestAddTaskScopeBatch(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("add_task_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"entries": [
			{"kind": "root_domain", "value": "a.com"},
			{"kind": "ip", "value": "10.0.0.1"}
		],
		"reason": "scope expansion"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
}

func TestAddTaskScopeNoTask(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 0)

	tool, _ := reg.Lookup("add_task_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"kind": "root_domain",
		"value": "example.com",
		"reason": "test"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error when taskID is 0")
	}
	if !strings.Contains(r.Content, "requires a task context") {
		t.Errorf("expected task context error, got: %s", r.Content)
	}
}

func TestAddTaskScopeInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("add_task_scope")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestListUntestedAssetsHappyPath(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{
		listAssets: []Asset{{ID: 3, Type: "service", Label: "https://api.example.com"}},
		listTotal:  1,
	}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, ok := reg.Lookup("list_untested_assets")
	if !ok {
		t.Fatal("list_untested_assets not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"total":1`) {
		t.Errorf("expected total 1, got: %s", r.Content)
	}
}

func TestListUntestedAssetsWithType(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{listAssets: []Asset{}, listTotal: 0}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"type": "service", "page": 2, "page_size": 5}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"page":2`) {
		t.Errorf("expected page 2, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"page_size":5`) {
		t.Errorf("expected page_size 5, got: %s", r.Content)
	}
}

func TestListUntestedAssetsRejectsUnknownType(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterAssetTools(reg, &assetMockStore{}, 1)
	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"type": "services"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError || !strings.Contains(r.Content, `unknown asset type "services"`) {
		t.Errorf("result = %+v, want an error naming the type", r)
	}
}

func TestListUntestedAssetsNoTask(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 0)

	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error when taskID is 0")
	}
	if !strings.Contains(r.Content, "requires a task context") {
		t.Errorf("expected task context error, got: %s", r.Content)
	}
}

func TestListUntestedAssetsStoreError(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{untestedErr: fmt.Errorf("timeout")}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
	if !strings.Contains(r.Content, "timeout") {
		t.Errorf("expected store error, got: %s", r.Content)
	}
}

func TestListUntestedAssetsInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestListUntestedAssetsDefaultPagination(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{listAssets: []Asset{}, listTotal: 0}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("list_untested_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"page":1`) {
		t.Errorf("expected default page 1, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"page_size":10`) {
		t.Errorf("expected default page_size 10, got: %s", r.Content)
	}
}

// hostListStore has the listed targets in scope and no others.
type hostListStore struct {
	assetMockStore
	hosts    []string
	inserted []AssetInput
}

func (m *hostListStore) IsInScope(_ context.Context, _ int64, target string) (bool, string, string, error) {
	return slices.Contains(m.hosts, target), "no rule", "", nil
}

func (m *hostListStore) InsertAsset(_ context.Context, _ int64, item AssetInput) (int64, error) {
	m.inserted = append(m.inserted, item)
	return int64(len(m.inserted)), nil
}

func TestInsertAssetsChecksEveryHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, item string
		stored     bool
		outside    string
	}{
		{"all in scope", `{"type":"service","url":"https://app.example.com/","ip":"203.0.113.7","domain":"app.example.com"}`, true, ""},
		{"address no rule names", `{"type":"service","url":"https://app.example.com/","ip":"198.51.100.7"}`, true, "198.51.100.7"},
		{"subdomain with its address", `{"type":"subdomain","domain":"app.example.com","ip":"198.51.100.7"}`, true, "198.51.100.7"},
		{"address with a name no rule names", `{"type":"service","service_name":"ssh","port":22,"ip":"203.0.113.7","domain":"other.test"}`, true, "other.test"},
		{"enrichment address", `{"type":"service","service_name":"ssh","port":22,"domain":"app.example.com","service_ip":"198.51.100.7"}`, true, "198.51.100.7"},
		{"app", `{"type":"app","app_name":"x","domain":"other.test"}`, true, "other.test"},
		{"url out of scope", `{"type":"endpoint","method":"GET","url":"https://other.test/","ip":"203.0.113.7","domain":"app.example.com"}`, false, ""},
		{"address out of scope", `{"type":"service","service_name":"ssh","port":22,"ip":"198.51.100.7","domain":"app.example.com"}`, false, ""},
		{"only an enrichment address", `{"type":"service","service_name":"ssh","port":22,"service_ip":"198.51.100.7"}`, false, ""},
		{"user info", `{"type":"service","url":"https://u:p@app.example.com/"}`, false, ""},
	} {
		ms := &hostListStore{hosts: []string{"https://app.example.com/", "app.example.com", "203.0.113.7"}}
		reg := NewRegistry()
		RegisterAssetTools(reg, ms, 1)
		tool, _ := reg.Lookup("insert_assets")
		r, err := tool.Run(context.Background(), json.RawMessage(`{"assets":[`+tc.item+`]}`))
		if err != nil || r.IsError {
			t.Fatalf("%s: %v %s", tc.name, err, r.Content)
		}
		var out struct {
			Errors []struct{ Error string }
			Note   string
		}
		if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
			t.Fatal(err)
		}
		if stored := len(ms.inserted) == 1; stored != tc.stored || stored != (len(out.Errors) == 0) {
			t.Errorf("%s: %s, want stored %v", tc.name, r.Content, tc.stored)
		}
		if (tc.outside == "") != (out.Note == "") || !strings.HasSuffix(out.Note, tc.outside) {
			t.Errorf("%s: note %q, want it to name %q", tc.name, out.Note, tc.outside)
		}
	}
}

func TestInsertAssetsOutOfScopeRedactsUserinfo(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{inScope: false, scopeReason: "not in scope"}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 1)

	tool, _ := reg.Lookup("insert_assets")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"assets": [{"type": "service", "url": "https://admin:pa/ss@evil.com/x"}]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(r.Content, "out of scope (https://evil.com/x)") || strings.Contains(r.Content, "pa/ss") {
		t.Errorf("expected redacted out of scope error, got: %s", r.Content)
	}
}

func TestListCompaniesCountsForTheEngagement(t *testing.T) {
	t.Parallel()
	ms := &assetMockStore{}
	reg := NewRegistry()
	RegisterAssetTools(reg, ms, 7)
	tool, _ := reg.Lookup("list_companies")
	if r, err := tool.Run(context.Background(), json.RawMessage(`{}`)); err != nil || r.IsError {
		t.Fatalf("%s, %v", r.Content, err)
	}
	if ms.companyTask != 7 {
		t.Errorf("counted for engagement %d, want 7", ms.companyTask)
	}
}

func TestAssetToolsNeedAnEngagement(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterAssetTools(reg, &assetMockStore{inScope: true}, 0)
	RegisterIngestTools(reg, &assetMockStore{inScope: true}, 0, 0)
	for name, in := range map[string]string{
		"insert_assets":         `{"assets":[{"type":"ip","ip":"192.0.2.1"}]}`,
		"list_assets":           `{"dsl":"ip=192"}`,
		"ingest_scanner_output": `{"scanner":"httpx","output":"{\"url\":\"http://192.0.2.1/\"}"}`,
		"ingest_masscan":        `{"output":"[]"}`,
	} {
		tool, _ := reg.Lookup(name)
		r, err := tool.Run(context.Background(), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		if !r.IsError || r.Content != name+" requires a task context" {
			t.Errorf("%s: %s", name, r.Content)
		}
	}
}
