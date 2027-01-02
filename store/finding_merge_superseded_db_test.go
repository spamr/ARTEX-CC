package store

import (
	"context"
	"slices"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// supersededFinding reports a finding that proves goals, and reopens its intent.
func supersededFinding(t *testing.T, s *Store, taskID, expID int64, goals ...int64) int64 {
	t.Helper()
	ctx := context.Background()
	intent := doneIntent(t, s, expID, "got admin")
	id, node, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "idor", Severity: "high", Summary: "idor",
	})
	if err != nil {
		t.Fatal(err)
	}
	bindAll(t, s, taskID, id, boundTraffic{snapshot: "ex-old", role: "proof"})
	bindCapture(t, s, taskID, id)
	for _, goal := range goals {
		proveGoal(t, s, expID, goal, node)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "the session was a test account"); err != nil {
		t.Fatal(err)
	}
	return id
}

func merge(t *testing.T, s *Store, taskID, primary int64, secondaries ...int64) {
	t.Helper()
	if _, err := s.MergeFindings(context.Background(), taskID, primary, secondaries); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
}

func wantGoal(t *testing.T, s *Store, goal int64, want string) {
	t.Helper()
	if got := goalState(t, s, goal); got != want {
		t.Errorf("goal state = %q, want %q", got, want)
	}
}

// A goal stays met only through evidence somebody proved it with.
func TestMergeLeavesSupersededGoalProofBehind(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, expID := testEngagement(t, s, "merge-superseded-proof")
	shared, moved := openGoal(t, s, expID, "own the box"), openGoal(t, s, expID, "read the logs")
	old := supersededFinding(t, s, taskID, expID, shared)
	other, otherNode := addTestFinding(t, s, taskID, expID)
	proveGoal(t, s, expID, shared, otherNode)
	live, liveNode := addTestFinding(t, s, taskID, expID)
	proveGoal(t, s, expID, moved, liveNode)
	primary, _ := addTestFinding(t, s, taskID, expID)

	merge(t, s, taskID, primary, old, live)
	wantGoal(t, s, shared, "met")
	wantGoal(t, s, moved, "met")
	if got := findingBindings(t, s, primary); !slices.Contains(got, boundTraffic{snapshot: "ex-old", role: "proof"}) {
		t.Errorf("bindings = %+v, want the old traffic kept for the report", got)
	}
	if err := s.DismissFinding(t.Context(), taskID, other, "false positive"); err != nil {
		t.Fatal(err)
	}
	wantGoal(t, s, shared, "open")
	wantGoal(t, s, moved, "met")
	if err := s.DismissFinding(t.Context(), taskID, primary, "false positive"); err != nil {
		t.Fatal(err)
	}
	wantGoal(t, s, moved, "open")
}

// Old proof does not back a scanner lead, alone or for the goal of a finding
// merged along with it.
func TestMergeSupersededIntoLeadDoesNotBackIt(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-superseded-lead")
	goal := openGoal(t, s, expID, "own the box")
	old := supersededFinding(t, s, taskID, expID)
	// Its capture is older than the lead. It stays behind, so that does not matter.
	if _, err := s.ExecContext(ctx, `INSERT INTO command_captures (task_id, command, description, windows, evidence_id, started_at)
		SELECT $1, 'id', 'old', '[]', evidence_id, now() - interval '1 hour' FROM finding_evidence_bindings WHERE finding_id = $2`, taskID, old); err != nil {
		t.Fatal(err)
	}
	lead, leadNode := addTestLead(t, s, taskID, expID)
	live, liveNode := addTestFinding(t, s, taskID, expID)
	proveGoal(t, s, expID, goal, liveNode)

	if _, err := s.MergeFindings(ctx, taskID, lead, []int64{old, live}); err == nil {
		t.Error("merge taken, want it refused: the goal would rest on an unbacked lead")
	}
	wantGoal(t, s, goal, "met")

	merge(t, s, taskID, lead, old)
	if got := findingBindings(t, s, lead); len(got) != 0 {
		t.Errorf("bindings of the lead = %+v, want none", got)
	}
	if got := findingBindings(t, s, old); len(got) != 1 {
		t.Errorf("bindings of the superseded finding = %+v, want its own kept", got)
	}
	if err := s.ProveGoal(ctx, expID, openGoal(t, s, expID, "read the logs"), leadNode); err == nil {
		t.Error("the lead proved a goal, want it refused as unbacked")
	}
	bindAll(t, s, taskID, lead, boundTraffic{snapshot: "ex-new", role: "proof"})
	merge(t, s, taskID, lead, live)
	wantGoal(t, s, goal, "met")
}
