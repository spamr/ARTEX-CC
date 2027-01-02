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
		{"just past 2100 recorded_at", "recorded_at", "2100-01-01T00:00:01Z", recorded.Change.ID},
		{"mid 2100 recorded_at", "recorded_at", "2100-06-01T00:00:00Z", recorded.Change.ID},
		{"before 2000 recorded_at", "recorded_at", "1999-12-31T23:59:59Z", recorded.Change.ID},
		{"words recorded_at", "recorded_at", "next tuesday", recorded.Change.ID},
		{"blank recorded_at", "recorded_at", "   ", recorded.Change.ID},
		{"numeric recorded_at", "recorded_at", 1735689600, recorded.Change.ID},
		{"infinity restored_at", "restored_at", "infinity", restored.Change.ID},
		{"far future year restored_at", "restored_at", "294276-12-31T23:59:59Z", restored.Change.ID},
		{"just past 2100 restored_at", "restored_at", "2100-01-01T00:00:01Z", restored.Change.ID},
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
				t.Fatalf("import accepted %s %v", tc.field, tc.value)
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

func TestImportAcceptsUnsetTargetChangeTimes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "import-unset-times")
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
	restored := recordChange(t, s, expID, "WIN02", "absent", "agent-a")
	if _, err := s.RecordTargetRestore(ctx, expID, []int64{restored.Change.ID}, "absent", "agent-a"); err != nil {
		t.Fatal(err)
	}

	nowRecorded := func(t *testing.T, c tools.TargetChange) {
		t.Helper()
		if d := time.Since(c.RecordedAt); d < -time.Minute || d > time.Minute {
			t.Errorf("recorded_at = %s, want about now", c.RecordedAt)
		}
	}
	noRestore := func(t *testing.T, c tools.TargetChange) {
		t.Helper()
		if c.RestoredAt != nil {
			t.Errorf("restored_at = %s, want unset", c.RestoredAt)
		}
	}
	unset := func(key string) func(map[string]any) {
		return func(c map[string]any) { c[key] = nil }
	}
	blank := func(key string) func(map[string]any) {
		return func(c map[string]any) { c[key] = "" }
	}
	missing := func(key string) func(map[string]any) {
		return func(c map[string]any) { delete(c, key) }
	}
	for _, tc := range []struct {
		name, target string
		edit         func(map[string]any)
		check        func(*testing.T, tools.TargetChange)
	}{
		{"null recorded_at", "WIN01", unset("recorded_at"), nowRecorded},
		{"empty recorded_at", "WIN01", blank("recorded_at"), nowRecorded},
		{"missing recorded_at", "WIN01", missing("recorded_at"), nowRecorded},
		{"null restored_at", "WIN02", unset("restored_at"), noRestore},
		{"empty restored_at", "WIN02", blank("restored_at"), noRestore},
		{"missing restored_at", "WIN02", missing("restored_at"), noRestore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			export, err := s.ExportEngagementData(ctx, taskID)
			if err != nil {
				t.Fatal(err)
			}
			edited := false
			for _, c := range export.TargetChanges {
				if exportMapString(c, "target") == tc.target {
					tc.edit(c)
					edited = true
				}
			}
			if !edited {
				t.Fatalf("target change on %s not in export", tc.target)
			}
			_, newExp, err := s.ImportEngagementData(ctx, export)
			if err != nil {
				t.Fatalf("import refused %s: %v", tc.name, err)
			}
			changes, err := s.ListTargetChanges(ctx, newExp, false)
			if err != nil {
				t.Fatalf("ListTargetChanges: %v", err)
			}
			for _, c := range changes {
				if c.Target == tc.target {
					tc.check(t, c)
					return
				}
			}
			t.Fatalf("imported target change on %s not found", tc.target)
		})
	}
}

func TestImportIgnoresNonFinitePayloadTimesOnOpenIntent(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for _, tc := range []struct{ name, key, value string }{
		{"closed_at infinity", "closed_at", "infinity"},
		{"released_at infinity", "released_at", "infinity"},
		{"closed_at negative infinity", "closed_at", "-infinity"},
		{"released_at far future", "released_at", "9999-12-31T23:59:59Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			taskID, expID := testEngagement(t, s, "import-payload-time")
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
			edited := 0
			for _, n := range export.Nodes {
				if n["kind"] != KindIntent {
					continue
				}
				if p, ok := n["payload"].(map[string]any); ok {
					p[tc.key] = tc.value
					edited++
				}
			}
			if edited == 0 {
				t.Fatal("export has no intent node payload to edit")
			}
			newTask, newExp, err := s.ImportEngagementData(ctx, export)
			if err != nil {
				t.Fatal(err)
			}
			changes, err := s.ListTargetChanges(ctx, newExp, false)
			if err != nil {
				t.Fatalf("ListTargetChanges: %v", err)
			}
			if len(changes) != 1 || changes[0].IntentID == 0 {
				t.Fatalf("imported target changes = %+v, want one owned by the intent", changes)
			}
			if _, err := s.ListTargetChanges(ctx, newExp, true); err != nil {
				t.Fatalf("ListTargetChanges(unrestored): %v", err)
			}
			if _, err := s.GraphOverview(ctx, newExp); err != nil {
				t.Fatalf("GraphOverview: %v", err)
			}
			if _, err := s.ExportEngagementData(ctx, newTask); err != nil {
				t.Fatalf("ExportEngagementData: %v", err)
			}
			if _, err := s.ClaimIntent(ctx, newExp, changes[0].IntentID, "agent-a", time.Minute); err != nil {
				t.Fatalf("ClaimIntent: %v", err)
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
	if _, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x", "superseded_by_reopen": nil}, 5, "open", "agent", nil); err != nil {
		t.Fatal(err)
	}
	export, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	edited := 0
	for _, n := range export.Nodes {
		if n["kind"] != KindFinding && n["kind"] != KindIntent {
			continue
		}
		if p, ok := n["payload"].(map[string]any); ok {
			p["superseded_by_reopen"] = nil
			edited++
		}
	}
	if edited < 2 {
		t.Fatalf("export has %d node payloads to edit, want at least 2", edited)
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
	for _, kind := range []string{KindFinding, KindIntent} {
		nodes, err := s.ListNodes(ctx, newExp, kind, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 1 {
			t.Fatalf("imported %d %s nodes, want 1", len(nodes), kind)
		}
		if _, ok := nodes[0].Payload["superseded_by_reopen"]; ok {
			t.Errorf("imported %s payload still carries superseded_by_reopen: %v", kind, nodes[0].Payload)
		}
	}
}

// A JSON null mark stored by an older import (or written by hand) still reads
// as not set.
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

func TestImportNullNodePayloadTreatedAsAbsent(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	export := &tools.EngagementExport{
		Version:     1,
		Goal:        "null payloads",
		Description: "null payloads",
		Nodes: []map[string]any{
			{"id": int64(1), "kind": KindIntent, "state": "done", "payload": nil},
			{"id": int64(2), "kind": KindFact, "state": "origin", "payload": nil},
		},
	}
	newTask, newExp, err := s.ImportEngagementData(ctx, export)
	if err != nil {
		t.Fatalf("import refused null payloads: %v", err)
	}
	changes, err := s.ListChanges(ctx, newExp, newTask, tools.ChangeCursor{At: time.Now().Add(-time.Hour)}, 50)
	if err != nil {
		t.Fatalf("ListChanges: %v", err)
	}
	if len(changes) != 2 {
		t.Errorf("list_changes returned %d entries, want 2", len(changes))
	}
	var storedNulls int
	if err := s.QueryRowContext(ctx,
		`SELECT count(*) FROM exploration_nodes WHERE exploration_id = $1 AND payload::text = 'null'`, newExp).Scan(&storedNulls); err != nil {
		t.Fatal(err)
	}
	if storedNulls != 0 {
		t.Errorf("%d imported nodes stored a JSON null payload", storedNulls)
	}
	intents, err := s.ListNodes(ctx, newExp, KindIntent, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("imported %d intent nodes, want 1", len(intents))
	}
	if _, err := s.ReopenNode(ctx, newExp, intents[0].ID, "web-ui", "redo"); err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
}

func TestMigrationRepairsImportedNullsAndInfiniteDates(t *testing.T) {
	s, migrate := migrationDB(t)
	ctx := context.Background()
	migrate("0024")
	taskID, expID := testEngagement(t, s, "repair-imported")
	stored := func(kind, state, owner string) int64 {
		t.Helper()
		var id int64
		if err := s.QueryRowContext(ctx, `
			INSERT INTO exploration_nodes (exploration_id, kind, payload, state, owner, claim_expires_at)
			VALUES ($1, $2, 'null', $3, NULLIF($4, ''), CASE WHEN $4 <> '' THEN now() + interval '1 hour' END) RETURNING id`,
			expID, kind, state, owner).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	done, released, completed := stored(KindIntent, "done", ""), stored(KindIntent, "running", "sess-a"), stored(KindIntent, "running", "sess-b")
	hint := stored(KindHint, tools.StateHintActive, "")
	kept, err := s.AddNode(ctx, expID, KindFact, map[string]any{"text": "f"}, 0, "origin", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	insertRawTargetChange(t, s, expID, 0, "WIN01", "infinity")
	insertRawTargetChange(t, s, expID, 0, "WIN02", "-infinity")
	badRestore := insertRawTargetChange(t, s, expID, 0, "WIN03", "2026-01-02T03:04:05Z")
	if _, err := s.ExecContext(ctx, `UPDATE target_changes SET restored_at = 'infinity' WHERE id = $1`, badRestore); err != nil {
		t.Fatal(err)
	}
	good := insertRawTargetChange(t, s, expID, 0, "WIN04", "2026-01-02T03:04:05Z")
	migrate("9999")

	changes, err := s.ListTargetChanges(ctx, expID, false)
	if err != nil || len(changes) != 4 {
		t.Fatalf("ListTargetChanges = %d, %v, want 4", len(changes), err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range changes {
		if (c.RestoredAt != nil) != (c.ID == badRestore) || c.RestoredAt != nil && time.Since(*c.RestoredAt).Abs() > time.Minute {
			t.Errorf("%s restored at %v, want about now for WIN03 only", c.Target, c.RestoredAt)
		}
		if c.ID == good || c.ID == badRestore {
			if !c.RecordedAt.Equal(at) {
				t.Errorf("%s recorded at %v, want it unchanged", c.Target, c.RecordedAt)
			}
		} else if d := time.Since(c.RecordedAt).Abs(); d > time.Minute {
			t.Errorf("%s recorded at %v, want about now", c.Target, c.RecordedAt)
		}
	}
	if _, err := s.ListChanges(ctx, expID, taskID, tools.ChangeCursor{At: time.Now().Add(-time.Hour)}, 50); err != nil {
		t.Errorf("ListChanges: %v", err)
	}
	if _, err := s.ExportEngagementData(ctx, taskID); err != nil {
		t.Errorf("ExportEngagementData: %v", err)
	}
	if _, err := s.ReopenNode(ctx, expID, done, "web-ui", "redo"); err != nil {
		t.Errorf("ReopenNode: %v", err)
	}
	if err := s.ReleaseIntent(ctx, expID, released, "sess-a", "web-ui", "note"); err != nil {
		t.Errorf("ReleaseIntent: %v", err)
	}
	if err := s.UpdateNodeFields(ctx, expID, completed, "done", map[string]any{"result": "r"}); err != nil {
		t.Errorf("UpdateNodeFields: %v", err)
	}
	if err := s.ConsumeHint(ctx, expID, hint, "sess-a", ""); err != nil {
		t.Errorf("ConsumeHint: %v", err)
	}
	var text string
	if err := s.QueryRowContext(ctx, `SELECT payload->>'text' FROM exploration_nodes WHERE id = $1`, kept).Scan(&text); err != nil || text != "f" {
		t.Errorf("text of an intact fact = %q, %v", text, err)
	}
}

func storedMark(t *testing.T, s *Store, nodeID int64, mark any) {
	t.Helper()
	var err error
	if mark == nil {
		_, err = s.ExecContext(context.Background(),
			`UPDATE exploration_nodes SET payload = payload || '{"superseded_by_reopen": null}'::jsonb WHERE id = $1`, nodeID)
	} else {
		_, err = s.ExecContext(context.Background(),
			`UPDATE exploration_nodes SET payload = payload || jsonb_build_object('superseded_by_reopen', $2::bigint) WHERE id = $1`, nodeID, mark)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func findingNodeID(t *testing.T, s *Store, findingID int64) int64 {
	t.Helper()
	var nodeID int64
	if err := s.QueryRowContext(context.Background(), `SELECT node_id FROM findings WHERE id = $1`, findingID).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	return nodeID
}

// The superseded_by_reopen checks in liveProofSource, mergeFindings and
// fingerprintImportedFindings take a stored JSON null as not set and a real
// mark as set.
func TestStoredSupersededByReopenMarkReadBySQL(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for _, null := range []bool{true, false} {
		name := "real mark"
		if null {
			name = "null mark"
		}
		t.Run("liveProofSource/"+name, func(t *testing.T) {
			_, expID := testEngagement(t, s, "sql-mark-reopen")
			intent, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ClaimIntent(ctx, expID, intent, "sess-a", time.Hour); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateNodeFields(ctx, expID, intent, "done", map[string]any{"completed_by": "sess-a", "result": "r"}); err != nil {
				t.Fatal(err)
			}
			fact, err := s.AddNode(ctx, expID, KindFact, map[string]any{"text": "proof"}, 0, "origin", "agent", nil)
			if err != nil {
				t.Fatal(err)
			}
			goal := provedGoal(t, s, expID, intent, fact)
			mark := any(intent)
			if null {
				mark = nil
			}
			storedMark(t, s, fact, mark)
			if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
				t.Fatalf("ReopenNode: %v", err)
			}
			want := "met"
			if !null {
				want = "open"
			}
			if got := goalState(t, s, goal); got != want {
				t.Errorf("goal state = %q, want %q", got, want)
			}
		})
		t.Run("mergeFindings/"+name, func(t *testing.T) {
			taskID, expID := testEngagement(t, s, "sql-mark-merge")
			intent, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
			if err != nil {
				t.Fatal(err)
			}
			primary := addAt(t, s, taskID, expID, "", "")
			secondary := addAt(t, s, taskID, expID, "fp-m", "/m")
			if err := s.SetFindingStatus(secondary, FindingStatusLead); err != nil {
				t.Fatal(err)
			}
			mark := any(intent)
			if null {
				mark = nil
			}
			storedMark(t, s, findingNodeID(t, s, primary), mark)
			if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
				t.Fatalf("MergeFindings: %v", err)
			}
			fp, path := findingFingerprint(t, s, primary), findingPath(t, s, primary)
			if null {
				if fp != "fp-m" || path != "/m" {
					t.Errorf("primary with a null mark has fingerprint %q at %q, want fp-m at /m", fp, path)
				}
			} else if fp != "" || path != "" {
				t.Errorf("superseded primary has fingerprint %q at %q, want none", fp, path)
			}
		})
		t.Run("fingerprintImportedFindings/"+name, func(t *testing.T) {
			taskID, expID := testEngagement(t, s, "sql-mark-fp")
			intent, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
			if err != nil {
				t.Fatal(err)
			}
			assetID, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetSubdomain, Domain: "app.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			findingID, nodeID, err := s.AddFinding(ctx, tools.FindingInput{
				TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "s",
				AssetIDs: []int64{assetID}, Location: tools.FindingLocation{Method: "GET", Path: "/api/users/{id}"},
			})
			if err != nil {
				t.Fatal(err)
			}
			mark := any(intent)
			if null {
				mark = nil
			}
			storedMark(t, s, nodeID, mark)
			tx, err := s.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := fingerprintImportedFindings(ctx, tx, taskID); err != nil {
				_ = tx.Rollback()
				t.Fatalf("fingerprintImportedFindings: %v", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			fp := findingFingerprint(t, s, findingID)
			if null && fp == "" {
				t.Error("finding with a null mark got no fingerprint")
			}
			if !null && fp != "" {
				t.Errorf("superseded finding got fingerprint %q", fp)
			}
		})
	}
}

func insertRawTargetChange(t *testing.T, s *Store, expID, intentID int64, target, createdAt string) int64 {
	t.Helper()
	var intent any
	if intentID > 0 {
		intent = intentID
	}
	var id int64
	if err := s.QueryRowContext(context.Background(), `
		INSERT INTO target_changes (exploration_id, target, resource, kind, intent_id, original_fingerprint, baseline, created_at)
		VALUES ($1, $2, $3, 'modify', $4, 'sha256:orig', 'absent', $5::timestamptz) RETURNING id`,
		expID, target, script, intent, createdAt).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func maxUnownedSeconds(t *testing.T, s *Store, changeID int64) int {
	t.Helper()
	var n int
	if err := s.QueryRowContext(context.Background(), `SELECT max_unowned_seconds FROM target_changes WHERE id = $1`, changeID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Target changes an older import stored with a date far from the database
// clock do not overflow max_unowned_seconds when they are restored or claimed.
func TestUnownedWindowClampHandlesStoredBadDates(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	t.Run("old past date on restore", func(t *testing.T) {
		_, expID := testEngagement(t, s, "clamp-restore-past")
		id := insertRawTargetChange(t, s, expID, 0, "WIN09", "1900-01-01T00:00:00Z")
		out, err := s.RecordTargetRestore(ctx, expID, []int64{id}, "absent", "agent-a")
		if err != nil {
			t.Fatalf("RecordTargetRestore: %v", err)
		}
		if len(out) != 1 || out[0].Status != tools.RestoreStatusRestored {
			t.Errorf("outcomes = %+v, want restored", out)
		}
		if got := maxUnownedSeconds(t, s, id); got != 2147483647 {
			t.Errorf("max_unowned_seconds = %d, want 2147483647", got)
		}
	})
	t.Run("infinity on claim", func(t *testing.T) {
		_, expID := testEngagement(t, s, "clamp-claim-infinity")
		intentID, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "x"}, 5, "open", "agent", nil)
		if err != nil {
			t.Fatal(err)
		}
		id := insertRawTargetChange(t, s, expID, intentID, "WIN10", "infinity")
		if _, err := s.ClaimIntent(ctx, expID, intentID, "sess-a", time.Minute); err != nil {
			t.Fatalf("ClaimIntent: %v", err)
		}
		if got := maxUnownedSeconds(t, s, id); got != 0 {
			t.Errorf("max_unowned_seconds = %d, want 0", got)
		}
	})
}
