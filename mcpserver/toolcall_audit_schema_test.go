package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/server"
)

func TestToolCallEventsMatchSchema(t *testing.T) {
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:       dir,
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	reg := tools.NewRegistry()
	reg.Register(tools.Tool{Name: "start_intent", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "ok"}, nil
	}})
	reg.Register(tools.Tool{Name: "graph_overview", ReadOnly: true, Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{Content: "nope", IsError: true}, nil
	}})
	reg.Register(tools.Tool{Name: "insert_asset", Run: func(context.Context, json.RawMessage) (tools.Result, error) {
		return tools.Result{}, errors.New("db down")
	}})
	srv := New(reg, WithAudit(log), WithAuditKey([]byte("0123456789abcdef0123456789abcdef")),
		WithClaudeSessionID("2f1c8a7e-5d3b-4e6f-9a0c-1b2d3e4f5a6b"), WithEngagement(nil, 3, 11))

	ctx := tools.WithIdentity(context.Background(), "chat/7f3a")
	ctx = srv.MCPServer().WithContext(ctx, server.NewInProcessSession("http-session-1", nil))
	callTool(srv, ctx, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"start_intent","arguments":{"intent_id":42},"_meta":{"claudecode/toolUseId":"toolu_01ABC"}}}`)
	callTool(srv, context.Background(), `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"graph_overview","arguments":{}}}`)
	callTool(srv, context.Background(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"insert_asset","arguments":{"value":"example.test"}}}`)

	lines := schematest.ReadLines(t, filepath.Join(dir, "agent.jsonl"), 3)
	schematest.Check(t, audit.EventToolCall, lines)
}

func TestEngagementSwitchAlertMatchesSchema(t *testing.T) {
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:       dir,
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 1},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	st := &deleteGuardStore{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	srv := New(reg, WithAudit(log), WithAuditKey([]byte("0123456789abcdef0123456789abcdef")), WithEngagement(st, 1, 1))
	ctx := tools.WithIdentity(context.Background(), "chat/7f3a")
	for _, id := range []string{"2", "2", "1"} {
		callTool(srv, ctx, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"switch_engagement","arguments":{"task_id":`+id+`}}}`)
		ctx = context.Background()
	}
	var alerts [][]byte
	for _, l := range schematest.ReadLines(t, filepath.Join(dir, "agent.jsonl"), 5) {
		if bytes.Contains(l, []byte(audit.EventAlert)) {
			alerts = append(alerts, l)
		}
	}
	if len(alerts) != 2 {
		t.Fatalf("%d alerts, want one for each change of engagement: %s", len(alerts), alerts)
	}
	schematest.Check(t, audit.EventAlert+".engagement.switch", alerts)
}
