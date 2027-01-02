package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type exportMockStore struct {
	mockStore
	exportData *EngagementExport
	exportErr  error
	importTask int64
	importExpl int64
	importErr  error
}

func (m *exportMockStore) ExportEngagementData(_ context.Context, _ int64) (*EngagementExport, error) {
	return m.exportData, m.exportErr
}

func (m *exportMockStore) ImportEngagementData(_ context.Context, _ *EngagementExport) (int64, int64, error) {
	return m.importTask, m.importExpl, m.importErr
}

func TestExportEngagementJSONHappy(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{
		Version: 1,
		Goal:    "test goal",
		Assets:  []map[string]any{{"id": float64(1), "type": "ip"}},
	}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("export_engagement")
	if !ok {
		t.Fatal("export_engagement not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"version":1`) {
		t.Errorf("expected version 1, got: %s", r.Content)
	}
	if strings.Contains(r.Content, `"command_captures"`) {
		t.Errorf("expected empty command_captures to be omitted, got: %s", r.Content)
	}
}

func TestExportEngagementJSONCommandCaptures(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{
		Version: 1,
		Goal:    "captures",
		CommandCaptures: []map[string]any{{
			"id": int64(7), "evidence_id": "ev0123456789abcdef", "command": "id",
			"sha256": "abc123", "output_offset": int64(16),
			"finished_at": "2026-12-20T12:34:56Z",
		}},
	}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"command_captures":[{"command":"id","evidence_id":"ev0123456789abcdef","finished_at":"2026-12-20T12:34:56Z","id":7,"output_offset":16,"sha256":"abc123"}]`) {
		t.Errorf("unexpected command_captures JSON: %s", r.Content)
	}
}

func TestExportEngagementCSVHappy(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{
		Version: 1,
		Goal:    "csv test",
		Assets:  []map[string]any{{"id": float64(1), "type": "ip", "ip": "10.0.0.1"}},
		Findings: []map[string]any{{
			"id": float64(1), "name": "XSS", "severity": "high",
			"status": "confirmed", "summary": "reflected xss",
		}},
		Nodes: []map[string]any{{
			"id": float64(1), "kind": "fact", "state": "confirmed",
			"payload": map[string]any{"text": "some fact"},
		}},
	}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"format": "csv"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"format":"csv"`) {
		t.Errorf("expected csv format, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "assets_csv") {
		t.Errorf("expected assets_csv, got: %s", r.Content)
	}
}

func TestExportEngagementUnsupportedFormat(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{Version: 1}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"format": "xml"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for unsupported format")
	}
	if !strings.Contains(r.Content, "unsupported format") {
		t.Errorf("expected unsupported format error, got: %s", r.Content)
	}
}

func TestExportEngagementExplicitTaskID(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{Version: 1, Goal: "explicit"}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"task_id": 5}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
}

func TestExportEngagementNoTaskID(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 0, 0)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error when no task_id available")
	}
	if !strings.Contains(r.Content, "task_id is required") {
		t.Errorf("expected task_id required, got: %s", r.Content)
	}
}

func TestExportEngagementStoreError(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportErr: fmt.Errorf("not found")}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
}

func TestExportEngagementInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestImportEngagementHappy(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{importTask: 10, importExpl: 20}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("import_engagement")
	if !ok {
		t.Fatal("import_engagement not found")
	}

	exportJSON := `{"version":1,"goal":"imported","description":"test","nodes":[],"edges":[],"constraints":[],"assets":[],"findings":[],"credentials":[],"coverage":[],"scope":[]}`
	input := fmt.Sprintf(`{"data": %q}`, exportJSON)
	r, err := tool.Run(context.Background(), json.RawMessage(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"task_id":10`) {
		t.Errorf("expected task_id 10, got: %s", r.Content)
	}
}

func TestImportEngagementReportsCredentialsWithoutPassword(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterExportTools(reg, &exportMockStore{importTask: 10, importExpl: 20}, 1, 1)
	tool, _ := reg.Lookup("import_engagement")
	for _, tc := range []struct{ creds, want string }{
		{`{"username":"a","password":"x"},{"username":"b","password":""}`, ""},
		{`{"username":"a","password":"x"},{"username":"b","password_error":"e"},{"username":"c","encrypted_password":"enc:00"}`, "no readable password: 2;"},
	} {
		in, _ := json.Marshal(map[string]string{"data": `{"version":1,"credentials":[` + tc.creds + `]}`})
		r, err := tool.Run(context.Background(), in)
		if err != nil || r.IsError {
			t.Fatalf("import: %v %s", err, r.Content)
		}
		if strings.Contains(r.Content, `"warning"`) != (tc.want != "") || !strings.Contains(r.Content, tc.want) {
			t.Errorf("credentials %s: result %s, want a warning with %q", tc.creds, r.Content, tc.want)
		}
	}
}

func TestImportEngagementReportsUnreadableAssetLogins(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterExportTools(reg, &exportMockStore{importTask: 10, importExpl: 20}, 1, 1)
	tool, _ := reg.Lookup("import_engagement")
	for _, tc := range []struct {
		data string
		want []string
	}{
		{`"assets":[{"extra":{"auth":[{"p":1}]}},{}]`, nil},
		{`"assets":[{"extra":{"auth_error":"2 of 3 logins cannot be decrypted: x"}},{"extra":{"auth_error":"1 of 1 logins cannot be decrypted: x"}}]`, []string{"logins the export could not read: 3;"}},
		{`"assets":[{"extra":{"auth_error":"-5 of 2 logins"}},{"extra":{"auth_error":"4 of 4 logins"}}]`, []string{"logins the export could not read: 5;"}},
		{`"credentials":[{"username":"b"}],"assets":[{"extra":{"auth_error":"1 of 1 logins"}}]`, []string{"no readable password: 1;", "could not read: 1;"}},
	} {
		in, _ := json.Marshal(map[string]string{"data": `{"version":1,` + tc.data + `}`})
		r, err := tool.Run(context.Background(), in)
		if err != nil || r.IsError {
			t.Fatalf("import: %v %s", err, r.Content)
		}
		if strings.Contains(r.Content, `"warning"`) != (tc.want != nil) {
			t.Errorf("%s: %s", tc.data, r.Content)
		}
		for _, w := range tc.want {
			if !strings.Contains(r.Content, w) {
				t.Errorf("%s: %s, want a warning with %q", tc.data, r.Content, w)
			}
		}
	}
}

func TestImportEngagementEmptyData(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("import_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"data": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for empty data")
	}
	if !strings.Contains(r.Content, "data is required") {
		t.Errorf("expected data required, got: %s", r.Content)
	}
}

func TestImportEngagementInvalidExportData(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("import_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"data": "not valid json"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid export data")
	}
	if !strings.Contains(r.Content, "invalid export data") {
		t.Errorf("expected invalid export data, got: %s", r.Content)
	}
}

func TestImportEngagementStoreError(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{importErr: fmt.Errorf("duplicate key")}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("import_engagement")
	exportJSON := `{"version":1,"goal":"test","description":"","nodes":[],"edges":[],"constraints":[],"assets":[],"findings":[],"credentials":[],"coverage":[],"scope":[]}`
	input := fmt.Sprintf(`{"data": %q}`, exportJSON)
	r, err := tool.Run(context.Background(), json.RawMessage(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error on store failure")
	}
}

func TestImportEngagementInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("import_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestExportCSVEmptyExport(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{
		Version: 1,
		Goal:    "empty",
	}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"format": "csv"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success for empty CSV export, got error: %s", r.Content)
	}
}

func TestExportCSVWithAssetIDs(t *testing.T) {
	t.Parallel()
	ms := &exportMockStore{exportData: &EngagementExport{
		Version: 1,
		Findings: []map[string]any{{
			"id": float64(1), "name": "test", "severity": "high",
			"status": "open", "summary": "s",
			"asset_ids": []any{float64(1), float64(2)},
		}},
	}}
	reg := NewRegistry()
	RegisterExportTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("export_engagement")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"format": "csv"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
}

func TestExportFindingsCSVEndpoint(t *testing.T) {
	t.Parallel()
	out, err := exportFindingsCSV([]map[string]any{
		{"id": float64(1), "name": "idor", "severity": "high", "status": "pending", "summary": "s",
			"method": "POST", "path": "/graphql", "operation": "user", "parameter": "id"},
		{"id": float64(2), "name": "banner", "severity": "low", "status": "pending", "summary": "s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "id,name,severity,status,summary,asset_ids,endpoint\n" +
		"1,idor,high,pending,s,,\"POST /graphql (operation user, parameter id)\"\n" +
		"2,banner,low,pending,s,,\n"
	if out != want {
		t.Errorf("findings csv =\n%s\nwant\n%s", out, want)
	}
}

func TestExportCSVNeutralizesFormulas(t *testing.T) {
	t.Parallel()
	findings, err := exportFindingsCSV([]map[string]any{
		{"id": float64(1), "name": "@SUM(1)", "severity": "high", "status": "+x", "summary": "=1+1",
			"method": `=HYPERLINK("http://evil.test","x")&"`, "path": "/a"},
		{"id": float64(2), "name": "-2", "severity": "low", "status": "pending", "summary": "\tx", "parameter": "q"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "id,name,severity,status,summary,asset_ids,endpoint\n" +
		"1,'@SUM(1),high,'+x,'=1+1,,\"'=HYPERLINK(\"\"http://evil.test\"\",\"\"x\"\")&\"\" /a\"\n" +
		"2,'-2,low,pending,\"'\tx\",,parameter q\n"
	if findings != want {
		t.Errorf("findings csv =\n%s\nwant\n%s", findings, want)
	}

	assets, err := exportAssetsCSV([]map[string]any{{"id": float64(1), "type": "url", "url": "http://a.test/", "page_title": "=cmd|' /C calc'!A0"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(assets, ",'=cmd|' /C calc'!A0,") {
		t.Errorf("asset page title not neutralized:\n%s", assets)
	}
	assets, err = exportAssetsCSV([]map[string]any{{"id": float64(1), "type": "service", "port": float64(53), "extra": map[string]any{"proto": "udp"}}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "id,type,domain,ip,url,service_name,port,status_code,page_title,proto\n1,service,,,,,53,,,udp\n"; assets != want {
		t.Errorf("assets csv = %q, want %q", assets, want)
	}
	nodes, err := exportNodesCSV([]map[string]any{{"id": float64(1), "kind": "fact", "payload": map[string]any{"text": "+1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nodes, ",'+1,") {
		t.Errorf("node text not neutralized:\n%s", nodes)
	}
}

func TestCsvMapStr(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		m    map[string]any
		key  string
		want string
	}{
		{"string", map[string]any{"k": "hello"}, "k", "hello"},
		{"float_int", map[string]any{"k": float64(42)}, "k", "42"},
		{"float_decimal", map[string]any{"k": float64(3.14)}, "k", "3.14"},
		{"int", map[string]any{"k": 7}, "k", "7"},
		{"int64", map[string]any{"k": int64(99)}, "k", "99"},
		{"missing", map[string]any{}, "k", ""},
		{"json_number", map[string]any{"k": json.Number("123")}, "k", "123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := csvMapStr(tt.m, tt.key)
			if got != tt.want {
				t.Errorf("csvMapStr(%v, %q) = %q, want %q", tt.m, tt.key, got, tt.want)
			}
		})
	}
}
