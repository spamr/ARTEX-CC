package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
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
	if got := findingBindings(t, s, primary); !slices.Contains(got, boundTraffic{snapshot: "ex-old", role: "supporting"}) {
		t.Errorf("bindings = %+v, want the old traffic kept for the report, not as proof", got)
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

// Old proof does not back a scanner lead through an ordinary finding either,
// while what that finding shows itself still does.
func TestMergeSupersededThroughFindingDoesNotBackLead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := t.Context()
	taskID, expID := testEngagement(t, s, "merge-superseded-two-steps")
	first, second := supersededFinding(t, s, taskID, expID), supersededFinding(t, s, taskID, expID)
	bindAll(t, s, taskID, first,
		boundTraffic{snapshot: "ex-shared", role: "verification", position: 1},
		boundTraffic{snapshot: "ex-again", role: "verification", position: 2},
		boundTraffic{snapshot: "ex-base", role: "baseline", note: "logged out", position: 3})
	lead, leadNode := addTestLead(t, s, taskID, expID)
	goal := openGoal(t, s, expID, "own the box")
	mid, midNode := addTestFinding(t, s, taskID, expID)
	bindAll(t, s, taskID, mid, boundTraffic{snapshot: "ex-shared", role: "supporting", note: "mine"})
	proveGoal(t, s, expID, goal, midNode)

	merge(t, s, taskID, mid, first, second)
	want := []boundTraffic{
		{snapshot: "ex-shared", role: "supporting", note: "mine"},
		{snapshot: "ex-old", role: "supporting", position: 1},
		{snapshot: "ex-again", role: "supporting", position: 2},
		{snapshot: "ex-base", role: "baseline", note: "logged out", position: 3},
	}
	if got := findingBindings(t, s, mid); !slices.Equal(got, want) {
		t.Errorf("bindings of the finding in between = %+v, want %+v", got, want)
	}
	for id, n := range map[int64]int{first: 1, second: 1, mid: 0} {
		if got, err := s.FindingEvidenceCount(ctx, id); err != nil || got != n {
			t.Errorf("captures of finding %d = %d, %v, want %d", id, got, err, n)
		}
	}

	if _, err := s.MergeFindings(ctx, taskID, lead, []int64{mid}); err == nil {
		t.Error("merge taken, want it refused: the goal would rest on an unbacked lead")
	}
	wantGoal(t, s, goal, "met")
	if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "wrong box"); err != nil {
		t.Fatal(err)
	}
	merge(t, s, taskID, lead, mid)
	if err := s.ProveGoal(ctx, expID, goal, leadNode); err == nil {
		t.Error("the lead proved a goal, want it refused as unbacked")
	}

	own, _ := addTestFinding(t, s, taskID, expID)
	bindAll(t, s, taskID, own, boundTraffic{snapshot: "ex-old", role: "proof"})
	merge(t, s, taskID, own, supersededFinding(t, s, taskID, expID))
	merge(t, s, taskID, lead, own)
	if err := s.ProveGoal(ctx, expID, goal, leadNode); err != nil {
		t.Errorf("the lead has proof of its own now: %v", err)
	}
}

// Merged into a superseded finding, a live one would lose what it proves.
func TestMergeLiveIntoSupersededRefused(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-live-superseded")
	refused := func(t *testing.T, primary, root, live int64, secondaries ...int64) {
		t.Helper()
		_, err := s.MergeFindings(ctx, taskID, primary, secondaries)
		if want := fmt.Sprintf("primary_id %d, finding_ids with both %d and %d", live, live, root); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("MergeFindings = %v, want it refused with %q", err, want)
		}
		for _, id := range append(secondaries, root) {
			if into, _ := findingState(t, s, id); into != nil && id != primary {
				t.Errorf("the refused merge marked finding %d merged into %d", id, *into)
			}
		}
	}

	t.Run("one that proves a goal", func(t *testing.T) {
		old, older := supersededFinding(t, s, taskID, expID), supersededFinding(t, s, taskID, expID)
		lead, _ := addTestLead(t, s, taskID, expID)
		live, node := addTestFinding(t, s, taskID, expID)
		goal := openGoal(t, s, expID, "own the box")
		proveGoal(t, s, expID, goal, node)
		refused(t, old, old, live, older, lead, live)
		wantGoal(t, s, goal, "met")

		merge(t, s, taskID, live, old, older, lead)
		wantGoal(t, s, goal, "met")
	})
	t.Run("one that proves no goal yet", func(t *testing.T) {
		old := supersededFinding(t, s, taskID, expID)
		live, node := addTestFinding(t, s, taskID, expID)
		refused(t, old, old, live, live)
		proveGoal(t, s, expID, openGoal(t, s, expID, "read the logs"), node)
	})
	t.Run("through a finding merged into it", func(t *testing.T) {
		old, older := supersededFinding(t, s, taskID, expID), supersededFinding(t, s, taskID, expID)
		merge(t, s, taskID, old, older)
		live, _ := addTestFinding(t, s, taskID, expID)
		refused(t, older, old, live, live)
		merge(t, s, taskID, live, old)
	})
	t.Run("beside one without a graph node", func(t *testing.T) {
		old := supersededFinding(t, s, taskID, expID)
		bare := bareFinding(t, s, taskID, expID)
		live, _ := addTestFinding(t, s, taskID, expID)
		refused(t, old, old, live, bare, live)
		merge(t, s, taskID, old, bare)
	})
	t.Run("scanner leads", func(t *testing.T) {
		old := supersededFinding(t, s, taskID, expID)
		unbacked, _ := addTestLead(t, s, taskID, expID)
		merge(t, s, taskID, old, unbacked)
		backed, _ := addTestLead(t, s, taskID, expID)
		bindAll(t, s, taskID, backed, boundTraffic{snapshot: "ex-new", role: "proof"})
		refused(t, old, old, backed, backed)
		live, _ := addTestFinding(t, s, taskID, expID)
		refused(t, old, old, live, backed, live)
	})
}

func TestMergeNamesSupersededAndReopenedGoals(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-answer")
	old, older, other := supersededFinding(t, s, taskID, expID), supersededFinding(t, s, taskID, expID), supersededFinding(t, s, taskID, expID)
	live, node := addTestFinding(t, s, taskID, expID)
	kept, _ := addTestFinding(t, s, taskID, expID)
	goal := openGoal(t, s, expID, "own the box")
	proveGoal(t, s, expID, goal, node)
	want := func(primary int64, secondaries, superseded, reopened []int64) {
		t.Helper()
		got, err := s.MergeFindings(ctx, taskID, primary, secondaries)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Superseded, superseded) || !slices.Equal(got.ReopenedGoals, reopened) {
			t.Errorf("superseded %v, reopened goals %v; want %v and %v", got.Superseded, got.ReopenedGoals, superseded, reopened)
		}
	}

	want(older, []int64{old}, []int64{old}, nil)
	want(kept, []int64{other, live, older}, []int64{older, other}, nil)

	// The goals of all of them are named, also those of the one merged first.
	second, secondNode := addTestFinding(t, s, taskID, expID)
	goal2, goal3 := openGoal(t, s, expID, "read the logs"), openGoal(t, s, expID, "read the mail")
	proveGoal(t, s, expID, goal3, secondNode)
	proveGoal(t, s, expID, goal2, secondNode)
	want(bareFinding(t, s, taskID, expID), []int64{second, kept}, nil, []int64{goal, goal2, goal3})
	wantGoal(t, s, goal, "open")
}

// bareFinding adds a finding without a graph node, as an import can leave it. It
// proves nothing.
func bareFinding(t *testing.T, s *Store, taskID, expID int64) int64 {
	t.Helper()
	id, _ := addTestFinding(t, s, taskID, expID)
	if _, err := s.Exec(`UPDATE findings SET node_id = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A callback backs no lead, so a lead takes it from a superseded finding too.
func TestMergeCopiesCallbacksOfSupersededIntoLead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, expID := testEngagement(t, s, "merge-superseded-oob")
	old := supersededFinding(t, s, taskID, expID)
	callback := addCallback(t, s, taskID)
	if err := s.BindFindingOOB(t.Context(), taskID, old, callback, "proof", "blind ssrf"); err != nil {
		t.Fatal(err)
	}
	lead, _ := addTestLead(t, s, taskID, expID)
	merge(t, s, taskID, lead, old)
	if got, want := boundCallbacks(t, s, lead), []string{fmt.Sprintf("%d:proof:blind ssrf:0", callback)}; !slices.Equal(got, want) {
		t.Errorf("callbacks of the lead = %v, want %v", got, want)
	}
}
