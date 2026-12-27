package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// TestTCPStreamBacksLead follows a raw TCP stream through the tools as the
// evidence of a scanner lead: what it cannot back, the goal it proves, a merge,
// a dismissal, and traffic_clear and a prune at each step.
func TestTCPStreamBacksLead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "stream-lead")
	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "read the cache"}}, false); err != nil {
		t.Fatal(err)
	}
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	record := func(answer string) string {
		t.Helper()
		id, err := tr.RecordRawTCPStream(traffic.RawTCPCapture{Host: "cache.example.com", Port: 6379, StartedAt: time.Unix(1000000000, 0), C2SData: []byte("INFO\r\n"), C2SBytes: 6, S2CData: []byte(answer), S2CBytes: int64(len(answer))}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	silent, proof, noise := record(""), record("redis_version:7.2.4 no password"), record("+OK")

	reg := tools.NewRegistry()
	tools.RegisterIngestTools(reg, s, taskID, expID)
	tools.RegisterExplorationTools(reg, s, expID)
	tools.RegisterFindingTools(reg, s, taskID, expID)
	tools.RegisterReportTools(reg, s, taskID, expID)
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	run := func(name string, in any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}
	want := func(name string, in any, isErr bool, contains string) {
		t.Helper()
		if r := run(name, in); r.IsError != isErr || !strings.Contains(r.Content, contains) {
			t.Errorf("%s %v = error %v, %s; want error %v, %q", name, in, r.IsError, r.Content, isErr, contains)
		}
	}

	var lines []string
	for _, id := range []string{"redis-unauth", "redis-exposed"} {
		lines = append(lines, fmt.Sprintf(`{"template-id":%q,"info":{"name":"Redis","severity":"high"},"type":"tcp","host":"cache.example.com:6379","matched-at":"cache.example.com:6379"}`, id))
	}
	want("ingest_scanner_output", map[string]any{"scanner": "nuclei", "output": strings.Join(lines, "\n")}, false, "")
	nodes, err := s.ListNodes(ctx, expID, KindFinding, 10)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("leads = %v, %v", nodes, err)
	}
	findingID := func(n tools.Node) int64 { id, _ := n.Payload["finding_id"].(float64); return int64(id) }
	first, second := findingID(nodes[0]), findingID(nodes[1])
	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, %v", goals, err)
	}
	prove := map[string]any{"goal_id": goals[0].ID, "evidence_id": nodes[0].ID, "reason": "read it"}

	want("bind_finding_traffic", map[string]any{"finding_id": first, "snapshot_id": silent, "role": "proof"}, true, "no bytes from the target")
	want("prove_goal", prove, true, "neither traffic nor captured output is bound to it")
	want("bind_finding_traffic", map[string]any{"finding_id": first, "snapshot_id": silent, "role": "supporting"}, false, "as supporting")
	want("prove_goal", prove, true, "only baseline or supporting")
	want("bind_finding_traffic", map[string]any{"finding_id": first, "snapshot_id": proof, "role": "proof"}, false, "as proof")
	want("prove_goal", prove, false, "marked met")
	want("bind_finding_traffic", map[string]any{"finding_id": first, "snapshot_id": proof, "role": "supporting"}, true, `"read the cache"`)
	want("list_findings", map[string]any{}, false, `"traffic_count":2`)

	want("merge_findings", map[string]any{"finding_ids": []int64{first, second}, "primary_id": second}, false, "")
	if got := findingBindings(t, s, second); !slices.Contains(got, boundTraffic{proof, "proof", "", 1}) {
		t.Errorf("bindings after the merge = %+v, want the stream as proof", got)
	}
	want("generate_report", map[string]any{}, false, "Scanner lead, backed by recorded traffic bound as proof or verification")

	want("dismiss_finding", map[string]any{"finding_id": second, "reason": "test"}, false, "")
	if got := goalState(t, s, goals[0].ID); got == "met" {
		t.Error("the goal is still met by a dismissed finding")
	}
	want("traffic_clear", map[string]any{"host": "cache.example.com"}, false, `"deleted_tcp_streams":1,"host":"cache.example.com","kept_as_evidence":0,"kept_tcp_streams":2`)
	if p, err := tr.Prune(ctx, time.Now(), s.CitedTraffic, false); err != nil || p.TCPStreams != 0 || p.KeptTCPStreams != 2 {
		t.Errorf("prune = %+v, %v; want both cited streams kept", p, err)
	}
	for id, kept := range map[string]bool{silent: true, proof: true, noise: false} {
		if ok, err := tr.Exists(id); err != nil || ok != kept {
			t.Errorf("Exists(%s) = %v, %v; want %v", id, ok, err, kept)
		}
	}
	want("bind_finding_traffic", map[string]any{"finding_id": second, "snapshot_id": noise}, true, "not found in captured traffic")

	if _, err := s.ExecContext(ctx, `DELETE FROM findings WHERE task_id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	if cited, err := s.CitedTraffic(ctx); err != nil || slices.Contains(cited, proof) {
		t.Errorf("the stream is still cited once its findings are gone: %v", err)
	}
}
