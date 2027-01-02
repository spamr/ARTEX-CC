package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func provedGoal(t *testing.T, s *Store, expID int64, proofs ...int64) int64 {
	t.Helper()
	ctx := context.Background()
	goal, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil)
	if err != nil {
		t.Fatalf("AddNode goal: %v", err)
	}
	for _, p := range proofs {
		if err := s.AddEdge(ctx, p, RelProves, goal); err != nil {
			t.Fatalf("AddEdge proves: %v", err)
		}
	}
	if err := s.UpdateNodeState(ctx, goal, "met"); err != nil {
		t.Fatalf("UpdateNodeState: %v", err)
	}
	return goal
}

func addTestFinding(t *testing.T, s *Store, taskID, expID int64) (int64, int64) {
	t.Helper()
	id, node, err := s.AddFinding(context.Background(), tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "sqli", Severity: "high", Summary: "sqli",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	return id, node
}

func goalState(t *testing.T, s *Store, goal int64) string {
	t.Helper()
	n, err := s.NodeDetail(context.Background(), goal)
	if err != nil || n == nil {
		t.Fatalf("NodeDetail(%d): %v", goal, err)
	}
	return n.State
}

func TestDismissSoleProofReopensGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, expID := testEngagement(t, s, "reopen-sole")
	f, node := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, node)

	if err := s.DismissFinding(context.Background(), taskID, f, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Errorf("goal state = %q, want open", got)
	}
}

func TestDismissWithOtherValidProofKeepsGoalMet(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, expID := testEngagement(t, s, "reopen-other")
	f1, n1 := addTestFinding(t, s, taskID, expID)
	_, n2 := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, n1, n2)

	if err := s.DismissFinding(context.Background(), taskID, f1, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Errorf("goal state = %q, want met", got)
	}
}

func TestDismissAfterEarlierDismissalReopensGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-both")
	f1, n1 := addTestFinding(t, s, taskID, expID)
	f2, n2 := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, n1, n2)

	for _, f := range []int64{f1, f2} {
		if err := s.DismissFinding(ctx, taskID, f, "false positive"); err != nil {
			t.Fatalf("DismissFinding(%d): %v", f, err)
		}
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Errorf("goal state = %q, want open", got)
	}
}

func TestMergeMovesProofToPrimary(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-merge")
	primary, primaryNode := addTestFinding(t, s, taskID, expID)
	secondary, secondaryNode := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, secondaryNode)

	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Fatalf("goal state after merge = %q, want met", got)
	}
	var src int64
	if err := s.QueryRowContext(ctx,
		`SELECT src_id FROM exploration_edges WHERE dst_id = $1 AND rel = $2`, goal, RelProves,
	).Scan(&src); err != nil {
		t.Fatalf("proves edge: %v", err)
	}
	if src != primaryNode {
		t.Errorf("proves edge source = %d, want primary node %d", src, primaryNode)
	}

	if err := s.DismissFinding(ctx, taskID, primary, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Errorf("goal state after dismissing primary = %q, want open", got)
	}
}

func TestDismissReopensAchievedEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	setup := func(t *testing.T) (taskID, expID, finding, node int64) {
		taskID, expID = testEngagement(t, s, "reopen-engagement")
		finding, node = addTestFinding(t, s, taskID, expID)
		return
	}
	complete := func(t *testing.T, taskID int64) {
		t.Helper()
		if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
			t.Fatalf("CompleteEngagement: %v", err)
		}
	}
	dismiss := func(t *testing.T, taskID, finding int64) {
		t.Helper()
		if err := s.DismissFinding(ctx, taskID, finding, "false positive"); err != nil {
			t.Fatalf("DismissFinding: %v", err)
		}
	}
	check := func(t *testing.T, taskID int64, wantTask, wantExp string) {
		t.Helper()
		if task, exp := engagementStatus(t, s, taskID); task != wantTask || exp != wantExp {
			t.Errorf("engagement status = %s/%s, want %s/%s", task, exp, wantTask, wantExp)
		}
	}

	t.Run("sole proof", func(t *testing.T) {
		taskID, expID, finding, node := setup(t)
		provedGoal(t, s, expID, node)
		complete(t, taskID)
		otherTask, otherExp, _, otherNode := setup(t)
		provedGoal(t, s, otherExp, otherNode)
		complete(t, otherTask)
		dismiss(t, taskID, finding)
		check(t, taskID, "running", "open")
		check(t, otherTask, "done", "achieved")
	})
	t.Run("proves nothing", func(t *testing.T) {
		taskID, expID, finding, _ := setup(t)
		_, node := addTestFinding(t, s, taskID, expID)
		provedGoal(t, s, expID, node)
		complete(t, taskID)
		dismiss(t, taskID, finding)
		check(t, taskID, "done", "achieved")
	})
	t.Run("other live proof", func(t *testing.T) {
		taskID, expID, finding, node := setup(t)
		_, other := addTestFinding(t, s, taskID, expID)
		provedGoal(t, s, expID, node, other)
		complete(t, taskID)
		dismiss(t, taskID, finding)
		check(t, taskID, "done", "achieved")
	})
	t.Run("goal already open", func(t *testing.T) {
		taskID, expID, finding, node := setup(t)
		goal := provedGoal(t, s, expID, node)
		if err := s.UpdateNodeState(ctx, goal, "open"); err != nil {
			t.Fatal(err)
		}
		complete(t, taskID)
		dismiss(t, taskID, finding)
		check(t, taskID, "done", "achieved")
	})
	t.Run("failed engagement", func(t *testing.T) {
		taskID, expID, finding, node := setup(t)
		goal := provedGoal(t, s, expID, node)
		if _, err := s.ExecContext(ctx, `UPDATE explorations SET status = 'failed' WHERE id = $1`, expID); err != nil {
			t.Fatal(err)
		}
		if err := s.SetTaskStatus(taskID, "failed"); err != nil {
			t.Fatal(err)
		}
		dismiss(t, taskID, finding)
		if got := goalState(t, s, goal); got != "open" {
			t.Errorf("goal state = %q, want open", got)
		}
		check(t, taskID, "failed", "failed")
	})
	t.Run("merge moves the proof", func(t *testing.T) {
		taskID, expID, primary, _ := setup(t)
		secondary, node := addTestFinding(t, s, taskID, expID)
		provedGoal(t, s, expID, node)
		complete(t, taskID)
		if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
			t.Fatalf("MergeFindings: %v", err)
		}
		check(t, taskID, "done", "achieved")
	})
	t.Run("merge into superseded finding", func(t *testing.T) {
		taskID, expID, primary, primaryNode := setup(t)
		secondary, node := addTestFinding(t, s, taskID, expID)
		goal := provedGoal(t, s, expID, node)
		intent := doneIntent(t, s, expID, "found it")
		if err := s.AddEdge(ctx, intent, RelYields, primaryNode); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
			t.Fatal(err)
		}
		complete(t, taskID)
		if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
			t.Fatalf("MergeFindings: %v", err)
		}
		if got := goalState(t, s, goal); got != "open" {
			t.Errorf("goal state = %q, want open", got)
		}
		check(t, taskID, "running", "open")
	})
}

func TestDismissRacesCompleteEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "dismiss-complete")

	for round := range 40 {
		finding, node := addTestFinding(t, s, taskID, expID)
		provedGoal(t, s, expID, node)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var dismissErr, completeErr error
		wg.Go(func() {
			<-start
			dismissErr = s.DismissFinding(ctx, taskID, finding, "false positive")
		})
		wg.Go(func() {
			<-start
			completeErr = s.CompleteEngagement(ctx, taskID, "")
		})
		close(start)
		wg.Wait()
		if dismissErr != nil || completeErr != nil {
			t.Fatalf("round %d: dismiss %v, complete %v", round, dismissErr, completeErr)
		}
		switch task, exp := engagementStatus(t, s, taskID); task + "/" + exp {
		case "running/open", "done/achieved":
		default:
			t.Fatalf("round %d: engagement status = %s/%s, want the two to agree", round, task, exp)
		}
	}
}

func TestDismissDoesNotDeadlockWithEngagementWrites(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	for round := range 40 {
		taskID, expID := testEngagement(t, s, "dismiss-deadlock")
		f1, n1 := addTestFinding(t, s, taskID, expID)
		f2, n2 := addTestFinding(t, s, taskID, expID)
		intent := doneIntent(t, s, expID, "found it")
		if err := s.AddEdge(ctx, intent, RelYields, n1); err != nil {
			t.Fatal(err)
		}
		provedGoal(t, s, expID, n1)
		provedGoal(t, s, expID, n2)
		if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
			t.Fatal(err)
		}

		goal := "new goal"
		ops := map[string]func() error{
			"dismiss 1": func() error { return s.DismissFinding(ctx, taskID, f1, "false positive") },
			"dismiss 2": func() error { return s.DismissFinding(ctx, taskID, f2, "false positive") },
			"reopen":    func() error { _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); return err },
			"complete":  func() error { return s.CompleteEngagement(ctx, taskID, "") },
			"update":    func() error { return s.UpdateEngagement(ctx, taskID, &goal, nil) },
			"delete":    func() error { return s.DeleteEngagement(ctx, taskID) },
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for name, op := range ops {
			wg.Go(func() {
				<-start
				if err := op(); err != nil && strings.Contains(err.Error(), "deadlock") {
					t.Errorf("round %d: %s: %v", round, name, err)
				}
			})
		}
		close(start)
		wg.Wait()
	}
}

func TestConcurrentDismissOfBothProofsReopensGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-concurrent")

	for round := range 40 {
		f1, n1 := addTestFinding(t, s, taskID, expID)
		f2, n2 := addTestFinding(t, s, taskID, expID)
		goal := provedGoal(t, s, expID, n1, n2)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, f := range []int64{f1, f2} {
			wg.Go(func() {
				<-start
				errs <- s.DismissFinding(ctx, taskID, f, "false positive")
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: DismissFinding: %v", round, err)
			}
		}
		if got := goalState(t, s, goal); got != "open" {
			t.Fatalf("round %d: goal state = %q, want open", round, got)
		}
	}
}

func TestProveGoalRefusesDeadFinding(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "prove-dead")
	dismissed, dismissedNode := addTestFinding(t, s, taskID, expID)
	primary, primaryNode := addTestFinding(t, s, taskID, expID)
	merged, mergedNode := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID)
	if err := s.UpdateNodeState(ctx, goal, "open"); err != nil {
		t.Fatalf("UpdateNodeState: %v", err)
	}

	if err := s.DismissFinding(ctx, taskID, dismissed, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{merged}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	for _, node := range []int64{dismissedNode, mergedNode} {
		if err := s.ProveGoal(ctx, expID, goal, node); !errors.Is(err, tools.ErrDeadEvidence) {
			t.Errorf("ProveGoal(node %d) = %v, want ErrDeadEvidence", node, err)
		}
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Fatalf("goal state after refused proofs = %q, want open", got)
	}

	if err := s.ProveGoal(ctx, expID, goal, primaryNode); err != nil {
		t.Fatalf("ProveGoal(live): %v", err)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Errorf("goal state = %q, want met", got)
	}
}

func findingState(t *testing.T, s *Store, id int64) (mergedInto *int64, dismissed bool) {
	t.Helper()
	if err := s.QueryRowContext(context.Background(),
		`SELECT merged_into, dismissed FROM findings WHERE id = $1`, id,
	).Scan(&mergedInto, &dismissed); err != nil {
		t.Fatalf("finding %d: %v", id, err)
	}
	return mergedInto, dismissed
}

func TestConcurrentOppositeMergesLeaveOneLive(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for i := range 10 {
		taskID, expID := testEngagement(t, s, fmt.Sprintf("merge-race-%d", i))
		a, aNode := addTestFinding(t, s, taskID, expID)
		b, bNode := addTestFinding(t, s, taskID, expID)
		goal := provedGoal(t, s, expID, aNode, bNode)

		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, pair := range [][2]int64{{a, b}, {b, a}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[j] = s.MergeFindings(ctx, taskID, pair[0], []int64{pair[1]})
			}()
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("round %d: MergeFindings: %v", i, err)
			}
		}

		live := 0
		for _, f := range []int64{a, b} {
			if merged, dismissed := findingState(t, s, f); merged == nil && !dismissed {
				live++
			}
		}
		if live != 1 {
			t.Fatalf("round %d: %d live findings, want 1", i, live)
		}
		if got := goalState(t, s, goal); got != "met" {
			t.Fatalf("round %d: goal state = %q, want met", i, got)
		}
	}
}

func TestMergeIntoMergedPrimaryResolvesRoot(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-resolve")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)
	c, cNode := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, cNode)

	if _, err := s.MergeFindings(ctx, taskID, b, []int64{a}); err != nil {
		t.Fatalf("merge a into b: %v", err)
	}
	merged, err := s.MergeFindings(ctx, taskID, a, []int64{b, c})
	if err != nil {
		t.Fatalf("merge into merged a: %v", err)
	}
	if merged.ID != b || merged.RequestedPrimaryID != a {
		t.Errorf("result id = %d requested = %d, want %d and %d", merged.ID, merged.RequestedPrimaryID, b, a)
	}
	if len(merged.Skipped) != 1 || merged.Skipped[0].ID != b {
		t.Errorf("skipped = %+v, want only %d", merged.Skipped, b)
	}
	if into, _ := findingState(t, s, c); into == nil || *into != b {
		t.Errorf("c merged_into = %v, want %d", into, b)
	}
	if into, dismissed := findingState(t, s, b); into != nil || dismissed {
		t.Errorf("b is not live: merged_into = %v dismissed = %v", into, dismissed)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Errorf("goal state = %q, want met", got)
	}
}

func TestMergeSkipsDeadSecondaries(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-skip")
	p, _ := addTestFinding(t, s, taskID, expID)
	other, _ := addTestFinding(t, s, taskID, expID)
	gone, _ := addTestFinding(t, s, taskID, expID)
	fp, _ := addTestFinding(t, s, taskID, expID)

	if _, err := s.MergeFindings(ctx, taskID, other, []int64{gone}); err != nil {
		t.Fatalf("merge gone into other: %v", err)
	}
	if err := s.DismissFinding(ctx, taskID, fp, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	merged, err := s.MergeFindings(ctx, taskID, p, []int64{gone, fp, p})
	if err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	want := []tools.SkippedFinding{
		{ID: gone, Reason: fmt.Sprintf("already merged into finding %d", other)},
		{ID: fp, Reason: "dismissed"},
	}
	if !slices.Equal(merged.Skipped, want) {
		t.Fatalf("skipped = %+v, want %+v", merged.Skipped, want)
	}
	if into, _ := findingState(t, s, gone); into == nil || *into != other {
		t.Errorf("gone merged_into = %v, want %d", into, other)
	}
	if into, _ := findingState(t, s, fp); into != nil {
		t.Errorf("dismissed finding was merged into %d", *into)
	}
}

func TestMergeIntoDismissedRootFails(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-dismissed-root")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)
	c, _ := addTestFinding(t, s, taskID, expID)

	if _, err := s.MergeFindings(ctx, taskID, b, []int64{a}); err != nil {
		t.Fatalf("merge a into b: %v", err)
	}
	if err := s.DismissFinding(ctx, taskID, b, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	_, err := s.MergeFindings(ctx, taskID, a, []int64{c})
	if err == nil || !strings.Contains(err.Error(), "dismissed") {
		t.Fatalf("err = %v, want dismissed primary error", err)
	}
	if into, dismissed := findingState(t, s, c); into != nil || dismissed {
		t.Errorf("c changed: merged_into = %v dismissed = %v", into, dismissed)
	}
}

func TestMergeSkipsResolvedPrimary(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-skip-root")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)

	if _, err := s.MergeFindings(ctx, taskID, b, []int64{a}); err != nil {
		t.Fatalf("merge a into b: %v", err)
	}
	merged, err := s.MergeFindings(ctx, taskID, a, []int64{b})
	if err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	want := []tools.SkippedFinding{{ID: b, Reason: "is the resolved primary"}}
	if !slices.Equal(merged.Skipped, want) {
		t.Errorf("skipped = %+v, want %+v", merged.Skipped, want)
	}
}

func TestMergeFollowsChainToRoot(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-chain")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)
	c, _ := addTestFinding(t, s, taskID, expID)
	d, _ := addTestFinding(t, s, taskID, expID)

	if _, err := s.MergeFindings(ctx, taskID, b, []int64{a}); err != nil {
		t.Fatalf("merge a into b: %v", err)
	}
	if _, err := s.MergeFindings(ctx, taskID, c, []int64{b}); err != nil {
		t.Fatalf("merge b into c: %v", err)
	}
	merged, err := s.MergeFindings(ctx, taskID, a, []int64{d})
	if err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if merged.ID != c || merged.RequestedPrimaryID != a {
		t.Errorf("result id = %d requested = %d, want %d and %d", merged.ID, merged.RequestedPrimaryID, c, a)
	}
	if into, _ := findingState(t, s, d); into == nil || *into != c {
		t.Errorf("d merged_into = %v, want %d", into, c)
	}
}

func TestMergeChainCycleFails(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-cycle")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)
	c, _ := addTestFinding(t, s, taskID, expID)
	if _, err := s.ExecContext(ctx,
		`UPDATE findings SET merged_into = CASE id WHEN $1 THEN $2 ELSE $1 END WHERE id IN ($1, $2)`, a, b,
	); err != nil {
		t.Fatalf("create cycle: %v", err)
	}

	_, err := s.MergeFindings(ctx, taskID, a, []int64{c})
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("err = %v, want cycle error", err)
	}
	if into, _ := findingState(t, s, c); into != nil {
		t.Errorf("c merged_into = %d, want unchanged", *into)
	}
}

func TestConcurrentMergesAlongChainDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-chain-race")

	for round := range 40 {
		low, _ := addTestFinding(t, s, taskID, expID)
		mid, _ := addTestFinding(t, s, taskID, expID)
		high, _ := addTestFinding(t, s, taskID, expID)
		if _, err := s.MergeFindings(ctx, taskID, low, []int64{mid}); err != nil {
			t.Fatalf("round %d: merge mid into low: %v", round, err)
		}

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, m := range [][2]int64{{mid, high}, {low, mid}} {
			wg.Go(func() {
				<-start
				_, err := s.MergeFindings(ctx, taskID, m[0], []int64{m[1]})
				errs <- err
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: MergeFindings: %v", round, err)
			}
		}
		if into, _ := findingState(t, s, high); into == nil || *into != low {
			t.Fatalf("round %d: high merged_into = %v, want %d", round, into, low)
		}
	}
}

func TestConcurrentMergesOverSharedGoalsDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-goal-race")

	for round := range 40 {
		p1, _ := addTestFinding(t, s, taskID, expID)
		p2, _ := addTestFinding(t, s, taskID, expID)
		s1, n1 := addTestFinding(t, s, taskID, expID)
		s2, n2 := addTestFinding(t, s, taskID, expID)
		s3, n3 := addTestFinding(t, s, taskID, expID)
		s4, n4 := addTestFinding(t, s, taskID, expID)
		g1 := provedGoal(t, s, expID, n1, n4)
		g2 := provedGoal(t, s, expID, n2, n3)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, m := range [][3]int64{{p1, s1, s2}, {p2, s3, s4}} {
			wg.Go(func() {
				<-start
				_, err := s.MergeFindings(ctx, taskID, m[0], m[1:])
				errs <- err
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: MergeFindings: %v", round, err)
			}
		}
		for _, g := range []int64{g1, g2} {
			if got := goalState(t, s, g); got != "met" {
				t.Fatalf("round %d: goal %d state = %q, want met", round, g, got)
			}
		}
	}
}

func TestConcurrentMergeAndProveGoalDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-prove-race")

	for round := range 40 {
		primary, _ := addTestFinding(t, s, taskID, expID)
		s1, n1 := addTestFinding(t, s, taskID, expID)
		s2, n2 := addTestFinding(t, s, taskID, expID)
		goal := provedGoal(t, s, expID, n1)

		start := make(chan struct{})
		var mergeErr, proveErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			_, mergeErr = s.MergeFindings(ctx, taskID, primary, []int64{s1, s2})
		})
		wg.Go(func() {
			<-start
			proveErr = s.ProveGoal(ctx, expID, goal, n2)
		})
		close(start)
		wg.Wait()
		if mergeErr != nil {
			t.Fatalf("round %d: MergeFindings: %v", round, mergeErr)
		}
		if proveErr != nil && !errors.Is(proveErr, tools.ErrDeadEvidence) {
			t.Fatalf("round %d: ProveGoal: %v", round, proveErr)
		}
		if got := goalState(t, s, goal); got != "met" {
			t.Fatalf("round %d: goal state = %q, want met", round, got)
		}
	}
}

// A merge that copies a location onto the kept finding's node, while
// prove_goal cites that node for a goal the merge holds.
func TestMergeWaitsForProveGoalOnThePrimary(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-prove-primary")
	primary := addAt(t, s, taskID, expID, "", "/login")
	node := findingNodeID(t, s, primary)
	secondary, secondaryNode := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, secondaryNode)

	// The open insert stops the merge at the goal proof it is about to copy.
	tx, pid := txPID(t, s)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1, $2, 'proves', $3)`, expID, node, goal); err != nil {
		t.Fatal(err)
	}
	merged, proved := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); merged <- err }()
	waitBlockedBy(t, s, pid)
	var mergePID int
	if err := s.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&mergePID); err != nil {
		t.Fatal(err)
	}
	go func() { proved <- s.ProveGoal(ctx, expID, goal, node) }()
	waitBlockedBy(t, s, mergePID)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-merged; err != nil {
		t.Errorf("MergeFindings: %v", err)
	}
	if err := <-proved; err != nil {
		t.Errorf("ProveGoal: %v", err)
	}
	wantGoal(t, s, goal, "met")
}

// delete_engagement locks the engagement, then its nodes.
func TestDeleteEngagementWaitsForProveGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "delete-prove")
	_, node := addTestFinding(t, s, taskID, expID)
	goal := openGoal(t, s, expID, "g")

	// ProveGoal stops at the goal, with the evidence node locked.
	tx, pid := txPID(t, s)
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM exploration_nodes WHERE id = $1 FOR UPDATE`, goal); err != nil {
		t.Fatal(err)
	}
	proved, deleted := make(chan error, 1), make(chan error, 1)
	go func() { proved <- s.ProveGoal(ctx, expID, goal, node) }()
	waitBlockedBy(t, s, pid)
	var provePID int
	if err := s.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&provePID); err != nil {
		t.Fatal(err)
	}
	go func() { deleted <- s.DeleteEngagement(ctx, taskID) }()
	waitBlockedBy(t, s, provePID)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-proved; err != nil {
		t.Errorf("ProveGoal: %v", err)
	}
	if err := <-deleted; err != nil {
		t.Errorf("DeleteEngagement: %v", err)
	}
	if err := s.ProveGoal(ctx, expID, goal, node); err == nil || !strings.Contains(err.Error(), "not a goal in this engagement") {
		t.Errorf("ProveGoal after the deletion: %v", err)
	}
}

func TestConcurrentCrossedProveGoalsDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "crossed-prove-race")

	for round := range 40 {
		g1 := provedGoal(t, s, expID)
		g2 := provedGoal(t, s, expID)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, p := range [][2]int64{{g1, g2}, {g2, g1}} {
			wg.Go(func() {
				<-start
				errs <- s.ProveGoal(ctx, expID, p[0], p[1])
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: ProveGoal: %v", round, err)
			}
		}
	}
}
