package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestImportRefusesTargetChangeTimesOutsideRange(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "import-change-times")
	intentID, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := s.RecordTargetChange(ctx, expID, tools.TargetChangeInput{
		Target: "WIN01", Resource: script, Kind: "modify", OriginalFingerprint: "sha256:orig",
		IntentID: intentID, RecordedBy: "agent-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	restored := recordChange(t, s, expID, "WIN02", "absent", "agent-a")
	if _, err := s.RecordTargetRestore(ctx, expID, []int64{restored.Change.ID}, "absent", "agent-a"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, field string
		value       any
		changeID    int64
	}{
		{"infinity recorded_at", "recorded_at", "infinity", recorded.Change.ID},
		{"negative infinity recorded_at", "recorded_at", "-infinity", recorded.Change.ID},
		{"far future year recorded_at", "recorded_at", "294276-12-31T23:59:59Z", recorded.Change.ID},
		{"year 9999 recorded_at", "recorded_at", "9999-12-31T23:59:59Z", recorded.Change.ID},
		{"before 2000 recorded_at", "recorded_at", "1999-12-31T23:59:59Z", recorded.Change.ID},
		{"words recorded_at", "recorded_at", "next tuesday", recorded.Change.ID},
		{"blank recorded_at", "recorded_at", "   ", recorded.Change.ID},
		{"numeric recorded_at", "recorded_at", 1735689600, recorded.Change.ID},
		{"infinity restored_at", "restored_at", "infinity", restored.Change.ID},
		{"far future year restored_at", "restored_at", "294276-12-31T23:59:59Z", restored.Change.ID},
		{"before 2000 restored_at", "restored_at", "1999-12-31T23:59:59Z", restored.Change.ID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			export, err := s.ExportEngagementData(ctx, taskID)
			if err != nil {
				t.Fatal(err)
			}
			export.Description = "import-change-times " + tc.name
			found := false
			for _, c := range export.TargetChanges {
				if exportMapInt64(c, "id") == tc.changeID {
					c[tc.field] = tc.value
					found = true
				}
			}
			if !found {
				t.Fatalf("target change %d not in export", tc.changeID)
			}
			countExplorations := func() int {
				t.Helper()
				var n int
				if err := s.QueryRowContext(ctx, `SELECT count(*) FROM explorations WHERE description = $1`, export.Description).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := countExplorations()
			_, _, err = s.ImportEngagementData(ctx, export)
			if err == nil {
				t.Fatalf("import accepted %s %q", tc.field, tc.value)
			}
			wantEntry := fmt.Sprintf("import target change (old id %d)", tc.changeID)
			want := []string{wantEntry, tc.field}
			if v, ok := tc.value.(string); ok {
				want = append(want, v)
			}
			for _, w := range want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error = %q, want it to name %q", err, w)
				}
			}
			if after := countExplorations(); after != before {
				t.Errorf("%d explorations left after the refused import", after-before)
			}
		})
	}
}

func TestImportAcceptsTargetChangeTimesInRange(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for _, at := range []string{"2000-01-01T00:00:00Z", "2026-06-01T12:00:00Z", "2100-01-01T00:00:00Z"} {
		t.Run(at, func(t *testing.T) {
			taskID, expID := testEngagement(t, s, "import-change-in-range")
			intentID, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.RecordTargetChange(ctx, expID, tools.TargetChangeInput{
				Target: "WIN01", Resource: script, Kind: "modify", OriginalFingerprint: "sha256:orig",
				IntentID: intentID, RecordedBy: "agent-a",
			}); err != nil {
				t.Fatal(err)
			}
			export, err := s.ExportEngagementData(ctx, taskID)
			if err != nil {
				t.Fatal(err)
			}
			export.TargetChanges[0]["recorded_at"] = at
			newTask, newExp, err := s.ImportEngagementData(ctx, export)
			if err != nil {
				t.Fatalf("import refused recorded_at %s: %v", at, err)
			}
			changes, err := s.ListTargetChanges(ctx, newExp, false)
			if err != nil {
				t.Fatalf("ListTargetChanges: %v", err)
			}
			if len(changes) != 1 {
				t.Fatalf("imported %d target changes, want 1", len(changes))
			}
			if got := changes[0].RecordedAt.UTC().Format(time.RFC3339); got != at {
				t.Errorf("recorded_at = %s, want %s", got, at)
			}
			if _, err := s.GraphOverview(ctx, newExp); err != nil {
				t.Errorf("GraphOverview: %v", err)
			}
			if _, err := s.ExportEngagementData(ctx, newTask); err != nil {
				t.Errorf("ExportEngagementData: %v", err)
			}
			if _, err := s.ClaimIntent(ctx, newExp, changes[0].IntentID, "agent-a", time.Minute); err != nil {
				t.Errorf("ClaimIntent on a change recorded at %s: %v", at, err)
			}
		})
	}
}

func TestImportNullSupersededByReopenReadsAsNotSet(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "import-null-superseded")
	if _, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "sqli", Severity: "high",
		Summary: "s", Evidence: "e", Status: FindingStatusConfirmed, Worker: "agent",
	}); err != nil {
		t.Fatal(err)
	}
	export, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	edited := 0
	for _, n := range export.Nodes {
		if n["kind"] != KindFinding {
			continue
		}
		if p, ok := n["payload"].(map[string]any); ok {
			p["superseded_by_reopen"] = nil
			edited++
		}
	}
	if edited == 0 {
		t.Fatal("export has no finding node payload to edit")
	}
	newTask, newExp, err := s.ImportEngagementData(ctx, export)
	if err != nil {
		t.Fatal(err)
	}
	// list_changes failed with "converting NULL to int64 is unsupported".
	changes, err := s.ListChanges(ctx, newExp, newTask, tools.ChangeCursor{At: time.Now().Add(-time.Hour)}, 50)
	if err != nil {
		t.Fatalf("ListChanges on the imported engagement: %v", err)
	}
	seen := false
	for _, ch := range changes {
		if ch.Kind != "finding" {
			continue
		}
		seen = true
		if v, ok := ch.Fields["superseded_by_reopen"]; ok {
			t.Errorf("list_changes shows superseded_by_reopen %v for a null mark, want unset", v)
		}
	}
	if !seen {
		t.Error("imported finding not in list_changes")
	}
	got, err := s.ListFindings(ctx, newExp)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SupersededByReopen != 0 {
		t.Errorf("imported findings = %+v, want one finding with no superseded_by_reopen", got)
	}
	nodes, err := s.ListNodes(ctx, newExp, KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("imported %d finding nodes, want 1", len(nodes))
	}
	if _, ok := nodes[0].Payload["superseded_by_reopen"]; ok {
		t.Errorf("imported payload still carries superseded_by_reopen: %v", nodes[0].Payload)
	}
}

func TestImportStillRemapsSupersededByReopen(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "import-superseded-remap")
	intentID, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intentID, VulnClass: "sqli", Severity: "high",
		Summary: "s", Evidence: "e", Status: FindingStatusConfirmed, Worker: "agent",
	}); err != nil {
		t.Fatal(err)
	}
	export, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	edited := 0
	for _, n := range export.Nodes {
		if n["kind"] != KindFinding {
			continue
		}
		if p, ok := n["payload"].(map[string]any); ok {
			// The mark holds the old node id of the intent that was reopened.
			p["superseded_by_reopen"] = intentID
			edited++
		}
	}
	if edited == 0 {
		t.Fatal("export has no finding node payload to edit")
	}
	_, newExp, err := s.ImportEngagementData(ctx, export)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ListFindings(ctx, newExp)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("imported %d findings, want 1", len(got))
	}
	intents, err := s.ListNodes(ctx, newExp, KindIntent, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("imported %d intent nodes, want 1", len(intents))
	}
	if got[0].SupersededByReopen != intents[0].ID {
		t.Errorf("superseded_by_reopen = %d, want the imported intent %d (old %d)", got[0].SupersededByReopen, intents[0].ID, intentID)
	}
}

// A JSON null mark stored before the import refused it (or written by hand)
// still reads as not set.
func TestStoredNullSupersededByReopenReadsAsNotSet(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "stored-null-superseded")
	if _, nodeID, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "sqli", Severity: "high",
		Summary: "s", Evidence: "e", Status: FindingStatusConfirmed, Worker: "agent",
	}); err != nil {
		t.Fatal(err)
	} else if _, err := s.ExecContext(ctx,
		`UPDATE exploration_nodes SET payload = payload || '{"superseded_by_reopen": null}'::jsonb WHERE id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}
	changes, err := s.ListChanges(ctx, expID, taskID, tools.ChangeCursor{At: time.Now().Add(-time.Hour)}, 50)
	if err != nil {
		t.Fatalf("ListChanges with a stored null mark: %v", err)
	}
	for _, ch := range changes {
		if ch.Kind == "finding" {
			if v, ok := ch.Fields["superseded_by_reopen"]; ok {
				t.Errorf("list_changes shows superseded_by_reopen %v for a stored null mark, want unset", v)
			}
		}
	}
	findings, err := s.ListFindings(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].SupersededByReopen != 0 {
		t.Errorf("findings = %+v, want one with no superseded_by_reopen", findings)
	}
}
