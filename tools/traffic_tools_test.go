package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestAttributionLine(t *testing.T) {
	t.Parallel()
	valid, invalid := true, false
	for _, tc := range []struct {
		a    traffic.Attribution
		want string
	}{
		{traffic.Attribution{}, ""},
		{traffic.Attribution{ClientAddr: "127.0.0.1"}, "ATTRIBUTION: untagged, client 127.0.0.1\n\n"},
		{traffic.Attribution{Identity: "chat/1", TagValid: &valid, ClientAddr: "127.0.0.1"}, "ATTRIBUTION: tag chat/1 (claimed), client 127.0.0.1\n\n"},
		{traffic.Attribution{Identity: "chat/1", TagValid: &invalid}, "ATTRIBUTION: invalid tag chat/1\n\n"},
	} {
		if got := attributionLine(tc.a); got != tc.want {
			t.Errorf("attributionLine(%+v) = %q, want %q", tc.a, got, tc.want)
		}
	}
}

func TestTrafficSearchRegistered(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_search")
	if !ok {
		t.Fatal("traffic_search not found")
	}
	if tool.Name != "traffic_search" {
		t.Errorf("expected name traffic_search, got %s", tool.Name)
	}
	if !tool.ReadOnly {
		t.Error("expected traffic_search to be read-only")
	}
}

func TestTrafficSearchMissingHost(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_search")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"host": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing host")
	}
	if !strings.Contains(r.Content, "host is required") {
		t.Errorf("expected host required, got: %s", r.Content)
	}
}

func TestTrafficSearchInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_search")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficGetMissingID(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_get")
	if !ok {
		t.Fatal("traffic_get not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"id": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing id")
	}
	if !strings.Contains(r.Content, "id is required") {
		t.Errorf("expected id required, got: %s", r.Content)
	}
}

func TestTrafficGetInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_get")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficBlobMissingHash(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_blob")
	if !ok {
		t.Fatal("traffic_blob not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"hash": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing hash")
	}
	if !strings.Contains(r.Content, "hash is required") {
		t.Errorf("expected hash required, got: %s", r.Content)
	}
}

func TestTrafficBlobInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_blob")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficMessagesMissingID(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_messages")
	if !ok {
		t.Fatal("traffic_messages not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"id": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing id")
	}
	if !strings.Contains(r.Content, "id is required") {
		t.Errorf("expected id required, got: %s", r.Content)
	}
}

func TestTrafficMessagesInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_messages")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficFiltersThatCannotBeApplied(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &mockStore{}, 1, 1, nil)
	for _, tt := range []struct{ tool, in, want string }{
		{"traffic_search", `{"host":"a.test","body_contains":"id"}`, "body"},
		{"traffic_search", `{"host":"a.test","body_contains":"   "}`, "body"},
		{"traffic_har_export", `{"status":"4x"}`, "status"},
	} {
		tool, _ := reg.Lookup(tt.tool)
		r, err := tool.Run(t.Context(), json.RawMessage(tt.in))
		if err != nil || !r.IsError || !strings.Contains(r.Content, tt.want) {
			t.Errorf("%s %s = %s, %v; want an error naming %s", tt.tool, tt.in, r.Content, err, tt.want)
		}
	}
}

func TestTrafficMessagesRows(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	db := tr.DB()
	if _, err := db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ws-1',1,'ws.example.com','GET','/ws','wss://ws.example.com/ws',101,'websocket',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	for i, dir := range []string{"c2s", "s2c", "meta"} {
		if _, err := db.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,truncated) VALUES('ws-1',?,1,?,1,'','an id',5,1,?,0)`,
			i+1, dir, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &mockStore{}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_messages")

	r, err := tool.Run(context.Background(), json.RawMessage(`{"id": "ws-1"}`))
	if err != nil || r.IsError {
		t.Fatalf("traffic_messages = %v, %v", r.Content, err)
	}
	var got struct {
		Total        int               `json:"total"`
		MessageTotal *int              `json:"message_total"`
		Messages     []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal([]byte(r.Content), &got); err != nil {
		t.Fatalf("decode %s: %v", r.Content, err)
	}
	if got.Total != 3 || len(got.Messages) != 3 || got.MessageTotal == nil || *got.MessageTotal != 2 {
		t.Fatalf("result = %s; want total 3, 3 rows and message_total 2", r.Content)
	}
	if m := string(got.Messages[0]); !strings.Contains(m, `"id":"an id"`) || !strings.Contains(m, `"retry":5`) {
		t.Errorf("message = %s; want its id and retry", m)
	}
}

func TestTrafficReplayMissingID(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_replay")
	if !ok {
		t.Fatal("traffic_replay not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"id": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing id")
	}
	if !strings.Contains(r.Content, "id is required") {
		t.Errorf("expected id required, got: %s", r.Content)
	}
}

func TestTrafficReplayInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_replay")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficHARExportInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_har_export")
	if !ok {
		t.Fatal("traffic_har_export not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficTimelineMissingHost(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_timeline")
	if !ok {
		t.Fatal("traffic_timeline not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"host": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing host")
	}
	if !strings.Contains(r.Content, "host is required") {
		t.Errorf("expected host required, got: %s", r.Content)
	}
}

func TestTrafficTimelineInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_timeline")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrafficToolsAllRegistered(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	expected := []string{
		"traffic_search", "traffic_get", "traffic_blob",
		"traffic_messages", "traffic_replay", "traffic_hosts",
		"traffic_har_export", "traffic_stats", "traffic_timeline",
		"traffic_patterns", "traffic_clear",
	}
	for _, name := range expected {
		if _, ok := reg.Lookup(name); !ok {
			t.Errorf("expected %s to be registered", name)
		}
	}
}

func TestTrafficClearMissingHost(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_clear")
	if !ok {
		t.Fatal("traffic_clear not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{"host": ""}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing host")
	}
	if !strings.Contains(r.Content, "host is required") {
		t.Errorf("expected host required, got: %s", r.Content)
	}
}

func TestTrafficClearInvalidJSON(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, _ := reg.Lookup("traffic_clear")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestParseRawRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		raw        string
		wantMethod string
		wantURL    string
		wantHost   string
		wantBody   string
	}{
		{
			name:       "basic_get",
			raw:        "GET /api/users HTTP/1.1\nHost: example.com\nAccept: application/json\n\n",
			wantMethod: "GET",
			wantURL:    "https://example.com/api/users",
			wantHost:   "example.com",
			wantBody:   "",
		},
		{
			name:       "post_with_body",
			raw:        "POST /login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{\"user\":\"admin\"}",
			wantMethod: "POST",
			wantURL:    "https://example.com/login",
			wantHost:   "example.com",
			wantBody:   `{"user":"admin"}`,
		},
		{
			name:       "full_url",
			raw:        "GET https://example.com/path HTTP/1.1\nHost: example.com\n\n",
			wantMethod: "GET",
			wantURL:    "https://example.com/path",
			wantHost:   "example.com",
			wantBody:   "",
		},
		{
			name:       "no_host",
			raw:        "GET /path HTTP/1.1\n\n",
			wantMethod: "GET",
			wantURL:    "/path",
		},
		{
			name:       "empty",
			raw:        "",
			wantMethod: "",
			wantURL:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, reqURL, headers, body := parseRawRequest(tt.raw, "https", "")
			if method != tt.wantMethod {
				t.Errorf("method = %q, want %q", method, tt.wantMethod)
			}
			if reqURL != tt.wantURL {
				t.Errorf("url = %q, want %q", reqURL, tt.wantURL)
			}
			if tt.wantHost != "" {
				if got := headerValue(headers, "Host"); got != tt.wantHost {
					t.Errorf("host = %q, want %q", got, tt.wantHost)
				}
			}
			if tt.wantBody != "" {
				if string(body) != tt.wantBody {
					t.Errorf("body = %q, want %q", string(body), tt.wantBody)
				}
			}
		})
	}
}

func TestPageStart(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		s    string
		max  int
		want string
	}{
		{"short", "hello", 10, "hello"},
		{"exact", "hello", 5, "hello"},
		{"truncated", "hello world", 5, "hello"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pageMask{}.start(tt.s, tt.max)
			if !strings.HasPrefix(got, tt.want) {
				t.Errorf("start(%q, %d) = %q, want prefix %q", tt.s, tt.max, got, tt.want)
			}
			if tt.name == "truncated" && !strings.Contains(got, "truncated") {
				t.Errorf("expected truncation marker, got: %s", got)
			}
		})
	}
}

func TestTrafficStatsRegistered(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_stats")
	if !ok {
		t.Fatal("traffic_stats not found")
	}
	if !tool.ReadOnly {
		t.Error("expected traffic_stats to be read-only")
	}
}

func TestTrafficHostsRegistered(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterTrafficTools(reg, nil, &mockStore{}, 1, 1, nil)

	tool, ok := reg.Lookup("traffic_hosts")
	if !ok {
		t.Fatal("traffic_hosts not found")
	}
	if !tool.ReadOnly {
		t.Error("expected traffic_hosts to be read-only")
	}
}

type clearMockStore struct {
	mockStore
	cited    []string
	citedErr error
	logged   []ActivityEntry
}

func (m *clearMockStore) CitedTraffic(_ context.Context) ([]string, error) {
	return m.cited, m.citedErr
}

func (m *clearMockStore) LogActivity(_ context.Context, _ int64, e ActivityEntry) (int64, error) {
	m.logged = append(m.logged, e)
	return int64(len(m.logged)), nil
}

func openClearTraffic(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	for _, id := range []string{"evidence-1", "noise-1", "noise-2"} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
			VALUES(?,1,'app.example.com','GET','/','https://app.example.com/',200,'text/html',0,0,'')`, id); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

type recordingAuditor struct {
	events []audit.Event
}

func (r *recordingAuditor) Emit(stream audit.Stream, ev audit.Event) error {
	if stream != audit.StreamAgent {
		return errors.New("wrong stream " + string(stream))
	}
	r.events = append(r.events, ev)
	return nil
}

func (r *recordingAuditor) Alert(stream audit.Stream, a audit.Alert) error {
	return r.Emit(stream, a.Event())
}

func TestTrafficClearKeepsEvidenceAndLogs(t *testing.T) {
	t.Parallel()
	tr := openClearTraffic(t)
	store := &clearMockStore{cited: []string{"evidence-1"}}
	reg := NewRegistry()
	auditor := &recordingAuditor{}
	RegisterTrafficTools(reg, tr, store, 1, 1, auditor)
	tool, _ := reg.Lookup("traffic_clear")

	r, err := tool.Run(WithIdentity(context.Background(), "alice"), json.RawMessage(`{"host": "app.example.com"}`))
	if err != nil || r.IsError {
		t.Fatalf("traffic_clear = %v, %v", r.Content, err)
	}
	if !strings.Contains(r.Content, `"deleted":2`) || !strings.Contains(r.Content, `"kept_as_evidence":1`) {
		t.Errorf("result = %s; want 2 deleted, 1 kept", r.Content)
	}
	if ok, _ := tr.Exists("evidence-1"); !ok {
		t.Error("the exchange a finding cites was deleted")
	}
	if len(store.logged) != 1 || store.logged[0].Kind != "traffic_clear" || store.logged[0].IsError {
		t.Fatalf("activity = %+v; want one traffic_clear entry", store.logged)
	}
	if !strings.Contains(store.logged[0].Detail, `"app.example.com"`) {
		t.Errorf("activity detail %q does not name the host pattern", store.logged[0].Detail)
	}
	if len(auditor.events) != 1 {
		t.Fatalf("audit events = %d; want 1", len(auditor.events))
	}
	ev := auditor.events[0]
	if ev.Name != "artex.alert" || ev.Severity != audit.SeverityError {
		t.Errorf("event = %q severity %d; want artex.alert error", ev.Name, ev.Severity)
	}
	want := map[string]any{
		"security_rule.name": "audit.tamper", "artex.alert.severity": "high",
		"artex.traffic.host": "app.example.com", "artex.traffic.deleted": int64(2),
		"artex.traffic.kept": int64(1), "artex.identity": "alice",
		"artex.attribution.identity_trust": "verified",
	}
	for k, v := range want {
		if ev.Attrs[k] != v {
			t.Errorf("attr %s = %v; want %v", k, ev.Attrs[k], v)
		}
	}
}

func (m *clearMockStore) DatabaseID(context.Context) (string, error) { return "B", nil }

func TestTrafficClearRefusesAnotherDatabase(t *testing.T) {
	t.Parallel()
	for recorded, refused := range map[string]bool{"": false, "B": false, "A": true} {
		tr := openClearTraffic(t)
		if recorded != "" {
			if _, err := tr.SetDatabase(recorded, "old on h:1"); err != nil {
				t.Fatal(err)
			}
		}
		store := &clearMockStore{}
		reg := NewRegistry()
		auditor := &recordingAuditor{}
		RegisterTrafficTools(reg, tr, store, 1, 1, auditor)
		tool, _ := reg.Lookup("traffic_clear")
		r, err := tool.Run(context.Background(), json.RawMessage(`{"host": "app.example.com"}`))
		if err != nil || r.IsError != refused || refused && !strings.Contains(r.Content, "belongs to database old on h:1 (id A)") {
			t.Errorf("recorded %q: %v, %v; want refused %v", recorded, r.Content, err, refused)
		}
		if ok, _ := tr.Exists("evidence-1"); ok != refused {
			t.Errorf("recorded %q: exchange left %v; want %v", recorded, ok, refused)
		}
		if len(auditor.events) != 1 || len(store.logged) != 1 || store.logged[0].IsError != refused {
			t.Errorf("recorded %q: %d audit events, activity %+v; want the call in both", recorded, len(auditor.events), store.logged)
		}
	}
}

func TestTrafficClearReportsTCPStreams(t *testing.T) {
	t.Parallel()
	tr := openClearTraffic(t)
	cited := ""
	for range 2 {
		var err error
		if cited, err = tr.RecordRawTCPStream(traffic.RawTCPCapture{Host: "ssh.example.com", Port: 22, C2SData: []byte("SSH-2.0")}, 0); err != nil {
			t.Fatal(err)
		}
	}
	store := &clearMockStore{cited: []string{cited}}
	reg := NewRegistry()
	auditor := &recordingAuditor{}
	RegisterTrafficTools(reg, tr, store, 1, 1, auditor)
	tool, _ := reg.Lookup("traffic_clear")

	r, err := tool.Run(context.Background(), json.RawMessage(`{"host": "ssh.example.com"}`))
	if err != nil || r.IsError {
		t.Fatalf("traffic_clear = %v, %v", r.Content, err)
	}
	if !strings.Contains(r.Content, `"deleted":0`) || !strings.Contains(r.Content, `"deleted_tcp_streams":1`) || !strings.Contains(r.Content, `"kept_tcp_streams":1`) {
		t.Errorf("result = %s; want 0 exchanges and 1 TCP stream deleted, 1 kept", r.Content)
	}
	if ok, _ := tr.Exists(cited); !ok {
		t.Error("the stream a finding cites was deleted")
	}
	if len(store.logged) != 1 || !strings.Contains(store.logged[0].Summary, "deleted 0 exchanges and 1 TCP streams, kept 0 and 1 TCP streams") {
		t.Errorf("activity = %+v; want the TCP stream counted", store.logged)
	}
	if len(auditor.events) != 1 || auditor.events[0].Attrs["artex.traffic.deleted_tcp_streams"] != int64(1) || auditor.events[0].Attrs["artex.traffic.kept_tcp_streams"] != int64(1) || !strings.Contains(auditor.events[0].Body, "1 TCP streams") {
		t.Errorf("audit events = %+v; want the TCP stream counted", auditor.events)
	}
}

func TestTrafficClearLogsFailure(t *testing.T) {
	t.Parallel()
	tr := openClearTraffic(t)
	store := &clearMockStore{citedErr: errors.New("db down")}
	reg := NewRegistry()
	auditor := &recordingAuditor{}
	RegisterTrafficTools(reg, tr, store, 1, 1, auditor)
	tool, _ := reg.Lookup("traffic_clear")

	r, _ := tool.Run(context.Background(), json.RawMessage(`{"host": "app.example.com"}`))
	if !r.IsError {
		t.Fatalf("traffic_clear = %s; want an error when citations cannot be read", r.Content)
	}
	if ok, _ := tr.Exists("noise-1"); !ok {
		t.Error("traffic was deleted although the evidence bindings could not be read")
	}
	if len(store.logged) != 1 || !store.logged[0].IsError {
		t.Fatalf("activity = %+v; want one failed traffic_clear entry", store.logged)
	}
	if len(auditor.events) != 1 || auditor.events[0].Attrs["security_rule.name"] != "audit.tamper" {
		t.Fatalf("audit events = %+v; want one audit.tamper alert", auditor.events)
	}
	if _, ok := auditor.events[0].Attrs["artex.identity"]; ok {
		t.Error("artex.identity set for a caller with no identity")
	}
	if got := auditor.events[0].Attrs["error.message"]; got != "db down" {
		t.Errorf("error.message = %v; want db down", got)
	}
}

func TestTrafficSearchLongText(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &mockStore{}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_search")
	for _, field := range []string{"query", "body_contains"} {
		for size, tooLong := range map[int]bool{10000: false, 10001: true} {
			in, _ := json.Marshal(map[string]string{"host": "a.example", field: strings.Repeat("a", size)})
			r, err := tool.Run(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if r.IsError != tooLong || (tooLong && !strings.Contains(r.Content, "at most 10000")) {
				t.Errorf("%s of %d characters: %+v", field, size, r)
			}
		}
	}
}
