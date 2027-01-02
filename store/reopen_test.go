package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func doneIntent(t *testing.T, s *Store, expID int64, result string) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "test login"}, 5, "open", "agent", nil)
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	if _, err := s.ClaimIntent(ctx, expID, id, "sess-a", time.Hour); err != nil {
		t.Fatalf("ClaimIntent: %v", err)
	}
	if err := s.UpdateNodeFields(ctx, expID, id, "done", map[string]any{"completed_by": "sess-a", "result": result}); err != nil {
		t.Fatalf("UpdateNodeFields: %v", err)
	}
	return id
}

func engagementStatus(t *testing.T, s *Store, taskID int64) (task, exploration string) {
	t.Helper()
	if err := s.QueryRowContext(context.Background(),
		`SELECT t.status, e.status FROM tasks t JOIN explorations e ON e.id = t.exploration_id WHERE t.id = $1`,
		taskID).Scan(&task, &exploration); err != nil {
		t.Fatalf("engagement status: %v", err)
	}
	return task, exploration
}

func TestReopenIntentMovesResultToHistory(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-intent")
	intent := doneIntent(t, s, expID, "no injection found")
	fact, err := s.AddFact(ctx, expID, intent, map[string]any{"text": "login form at /login"}, nil)
	if err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	_, findingNode, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "xss", Severity: "low", Summary: "xss",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	if _, err := s.ExecContext(ctx,
		`UPDATE exploration_nodes SET owner = 'stale', claim_expires_at = now() + interval '1 hour' WHERE id = $1`, intent); err != nil {
		t.Fatal(err)
	}

	res, err := s.ReopenNode(ctx, expID, intent, "web-ui", "the test missed the second form")
	if err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	if want := []int64{fact, findingNode}; !slices.Equal(res.Superseded, want) {
		t.Errorf("superseded = %v, want %v", res.Superseded, want)
	}
	if len(res.ReopenedGoals) != 0 {
		t.Errorf("reopened goals = %v, want none", res.ReopenedGoals)
	}

	n, err := s.NodeDetail(ctx, intent)
	if err != nil {
		t.Fatal(err)
	}
	if n.State != "open" {
		t.Errorf("state = %q, want open", n.State)
	}
	for _, k := range []string{"result", "completed_by"} {
		if _, ok := n.Payload[k]; ok {
			t.Errorf("payload still has %s: %v", k, n.Payload)
		}
	}
	if n.Payload["reopen_reason"] != "the test missed the second form" || n.Payload["reopened_by"] != "web-ui" || n.Payload["reopened_at"] == nil {
		t.Errorf("reopen fields = %v", n.Payload)
	}
	history, _ := n.Payload["history"].([]any)
	if len(history) != 1 {
		t.Fatalf("history = %v, want one entry", n.Payload["history"])
	}
	entry, _ := history[0].(map[string]any)
	if entry["state"] != "done" || entry["result"] != "no injection found" || entry["completed_by"] != "sess-a" ||
		entry["reopened_by"] != "web-ui" || entry["reason"] != "the test missed the second form" || entry["at"] == nil {
		t.Errorf("history entry = %v", entry)
	}
	if _, ok := entry["cancelled_by"]; ok {
		t.Errorf("history entry has empty cancelled_by: %v", entry)
	}

	var owner *string
	var expires *time.Time
	if err := s.QueryRowContext(ctx,
		`SELECT owner, claim_expires_at FROM exploration_nodes WHERE id = $1`, intent).Scan(&owner, &expires); err != nil {
		t.Fatal(err)
	}
	if owner != nil || expires != nil {
		t.Errorf("claim not cleared: owner %v, expires %v", owner, expires)
	}

	for _, id := range []int64{fact, findingNode} {
		y, err := s.NodeDetail(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if y.Payload["superseded_by_reopen"] != float64(intent) || y.Payload["superseded_at"] == nil {
			t.Errorf("node %d payload = %v, want superseded marker", id, y.Payload)
		}
		if y.State == "dismissed" {
			t.Errorf("node %d was dismissed", id)
		}
	}
	findings, err := s.ListFindings(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].SupersededByReopen != intent {
		t.Errorf("findings = %+v, want one superseded by %d", findings, intent)
	}
	report, err := s.ListFindingsForReport(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if len(report) != 1 || report[0].SupersededByReopen != intent {
		t.Errorf("report findings = %+v, want one superseded by %d", report, intent)
	}

	if _, err := s.ClaimIntent(ctx, expID, intent, "sess-b", time.Hour); err != nil {
		t.Fatalf("reopened intent not claimable: %v", err)
	}
	if err := s.UpdateNodeFields(ctx, expID, intent, "stopped", map[string]any{
		"cancelled_by": "sess-b", "reopen_reason": nil, "reopened_by": nil, "reopened_at": nil,
	}); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetail(ctx, intent)
	for _, k := range []string{"reopen_reason", "reopened_by", "reopened_at"} {
		if _, ok := n.Payload[k]; ok {
			t.Errorf("UpdateNodeFields left %s: %v", k, n.Payload)
		}
	}
	if n.State != "stopped" || n.Payload["cancelled_by"] != "sess-b" {
		t.Errorf("after cancel: %+v", n)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "again"); err != nil {
		t.Fatalf("second ReopenNode: %v", err)
	}
	n, _ = s.NodeDetail(ctx, intent)
	history, _ = n.Payload["history"].([]any)
	if len(history) != 2 {
		t.Fatalf("history after second reopen = %v, want two entries", n.Payload["history"])
	}
	if second, _ := history[1].(map[string]any); second["state"] != "stopped" || second["cancelled_by"] != "sess-b" {
		t.Errorf("second history entry = %v", second)
	}
}

func TestReopenIntentReopensGoalItAloneProved(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-intent-goal")
	intent := doneIntent(t, s, expID, "got admin")
	fact, err := s.AddFact(ctx, expID, intent, map[string]any{"text": "admin session"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherNode := addTestFinding(t, s, taskID, expID)
	alone := provedGoal(t, s, expID, fact)
	shared := provedGoal(t, s, expID, fact, otherNode)
	if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
		t.Fatal(err)
	}

	res, err := s.ReopenNode(ctx, expID, intent, "web-ui", "the session was a test account")
	if err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	if !slices.Equal(res.ReopenedGoals, []int64{alone}) {
		t.Errorf("reopened goals = %v, want [%d]", res.ReopenedGoals, alone)
	}
	if got := goalState(t, s, alone); got != "open" {
		t.Errorf("sole-proof goal state = %q, want open", got)
	}
	if got := goalState(t, s, shared); got != "met" {
		t.Errorf("shared-proof goal state = %q, want met", got)
	}
	g, _ := s.NodeDetail(ctx, alone)
	if history, _ := g.Payload["history"].([]any); len(history) != 1 {
		t.Errorf("goal history = %v, want one entry", g.Payload["history"])
	}
	var edges int
	if err := s.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM exploration_edges WHERE dst_id = $1 AND rel = $2`, alone, RelProves).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Errorf("proves edges on reopened goal = %d, want 1 kept", edges)
	}
	if task, exp := engagementStatus(t, s, taskID); task != "running" || exp != "open" {
		t.Errorf("engagement status = %s/%s, want running/open", task, exp)
	}

	redone, err := s.AddFact(ctx, expID, intent, map[string]any{"text": "admin session of another user"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	proveGoal(t, s, expID, alone, redone)
	g, _ = s.NodeDetail(ctx, alone)
	if _, ok := g.Payload["reopen_reason"]; ok {
		t.Errorf("proved goal still carries reopen_reason: %v", g.Payload)
	}
}

func TestReopenIntentWithoutGoalKeepsEngagementDone(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-intent-nogoal")
	intent := doneIntent(t, s, expID, "nothing")
	if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	if task, exp := engagementStatus(t, s, taskID); task != "done" || exp != "achieved" {
		t.Errorf("engagement status = %s/%s, want done/achieved", task, exp)
	}
}

func TestReopenGoalDirectly(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-goal")
	_, node := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, node)
	if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
		t.Fatal(err)
	}

	res, err := s.ReopenNode(ctx, expID, goal, "web-ui", "proof was weak")
	if err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	if res.Kind != KindGoal {
		t.Errorf("kind = %q, want goal", res.Kind)
	}
	g, _ := s.NodeDetail(ctx, goal)
	if g.State != "open" || g.Payload["reopen_reason"] != "proof was weak" {
		t.Errorf("goal = %+v", g)
	}
	if task, exp := engagementStatus(t, s, taskID); task != "running" || exp != "open" {
		t.Errorf("engagement status = %s/%s, want running/open", task, exp)
	}
}

func TestReopenRefusesOtherStates(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-refused")
	_, otherExp := testEngagement(t, s, "reopen-refused-other")

	open, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "open"}, 0, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "blocked"}, 0, "blocked", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	openGoal, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := s.AddFact(ctx, expID, 0, map[string]any{"text": "f"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{open, blocked, openGoal, fact} {
		if _, err := s.ReopenNode(ctx, expID, id, "web-ui", "why"); !errors.Is(err, tools.ErrNotReopenable) {
			t.Errorf("node %d: err = %v, want ErrNotReopenable", id, err)
		}
	}
	if got := goalState(t, s, blocked); got != "blocked" {
		t.Errorf("blocked intent state = %q after refusal", got)
	}

	done := doneIntent(t, s, expID, "r")
	if _, err := s.ReopenNode(ctx, otherExp, done, "web-ui", "why"); !errors.Is(err, tools.ErrNodeNotFound) {
		t.Errorf("other exploration: err = %v, want ErrNodeNotFound", err)
	}
	if _, err := s.ReopenNode(ctx, expID, 1<<40, "web-ui", "why"); !errors.Is(err, tools.ErrNodeNotFound) {
		t.Errorf("missing node: err = %v, want ErrNodeNotFound", err)
	}
}

func TestReopenBothYieldersReopensSharedGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-both-yielders")
	a := doneIntent(t, s, expID, "a")
	b := doneIntent(t, s, expID, "b")
	fa, err := s.AddFact(ctx, expID, a, map[string]any{"text": "fa"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := s.AddFact(ctx, expID, b, map[string]any{"text": "fb"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goal := provedGoal(t, s, expID, fa, fb)

	if _, err := s.ReopenNode(ctx, expID, a, "web-ui", "wrong"); err != nil {
		t.Fatal(err)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Fatalf("goal after reopening a = %q, want met on fb", got)
	}
	res, err := s.ReopenNode(ctx, expID, b, "web-ui", "wrong too")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.ReopenedGoals, []int64{goal}) || goalState(t, s, goal) != "open" {
		t.Errorf("after reopening b: reopened %v, goal %q; want the goal open", res.ReopenedGoals, goalState(t, s, goal))
	}
}

func TestReopenIgnoresDismissedProof(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-dismissed-proof")
	intent := doneIntent(t, s, expID, "r")
	fact, err := s.AddFact(ctx, expID, intent, map[string]any{"text": "f"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dead, err := s.AddFact(ctx, expID, 0, map[string]any{"text": "dead"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goal := provedGoal(t, s, expID, fact, dead)
	if err := s.UpdateNodeState(ctx, dead, "dismissed"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Errorf("goal state = %q, want open: its other proof is dismissed", got)
	}
}

func TestDismissAfterReopenReopensGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-then-dismiss")
	intent := doneIntent(t, s, expID, "r")
	fact, err := s.AddFact(ctx, expID, intent, map[string]any{"text": "f"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, otherNode := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, fact, intent, otherNode)

	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	if got := goalState(t, s, goal); got != "met" {
		t.Fatalf("goal after reopen = %q, want met on the other finding", got)
	}
	if err := s.DismissFinding(ctx, taskID, other, "false positive"); err != nil {
		t.Fatal(err)
	}
	if got := goalState(t, s, goal); got != "open" {
		t.Errorf("goal after dismissing its last live proof = %q, want open", got)
	}
}

func TestReopenGoalLeavesFailedEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-failed")
	_, node := addTestFinding(t, s, taskID, expID)
	goal := provedGoal(t, s, expID, node)
	if _, err := s.ExecContext(ctx, `UPDATE explorations SET status = 'failed' WHERE id = $1`, expID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `UPDATE tasks SET status = 'failed' WHERE id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "weak"); err != nil {
		t.Fatal(err)
	}
	if task, exp := engagementStatus(t, s, taskID); task != "failed" || exp != "failed" {
		t.Errorf("engagement status = %s/%s, want failed/failed", task, exp)
	}
}

func TestReopenHistoryOmitsEmptyAndTruncatesLongOutcome(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-history-fields")

	empty := doneIntent(t, s, expID, "")
	if _, err := s.ReopenNode(ctx, expID, empty, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	n, _ := s.NodeDetail(ctx, empty)
	history, _ := n.Payload["history"].([]any)
	entry, _ := history[0].(map[string]any)
	if _, ok := entry["result"]; ok {
		t.Errorf("history entry kept an empty result: %v", entry)
	}

	long := doneIntent(t, s, expID, strings.Repeat("x", historyFieldLimit+500))
	if _, err := s.ReopenNode(ctx, expID, long, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetail(ctx, long)
	history, _ = n.Payload["history"].([]any)
	entry, _ = history[0].(map[string]any)
	if r, _ := entry["result"].(string); len(r) != historyFieldLimit+len("...") {
		t.Errorf("history result length = %d, want %d", len(r), historyFieldLimit+len("..."))
	}
}

func TestReopenShowsInChangesWithoutHistory(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reopen-changes")
	intent := doneIntent(t, s, expID, "r")
	findingID, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "xss", Severity: "low", Summary: "xss",
	})
	if err != nil {
		t.Fatal(err)
	}
	cursor := overviewCursor(t, s, expID)
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}

	changes, err := s.ListChanges(ctx, expID, taskID, cursor, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := changesByKind(changes)
	if len(got["finding"]) != 1 || got["finding"][0]["id"] != findingID || got["finding"][0]["superseded_by_reopen"] != intent {
		t.Errorf("finding changes = %v, want finding %d superseded by %d", got["finding"], findingID, intent)
	}
	if len(got["intent"]) != 1 || got["intent"][0]["reopen_reason"] != "redo" {
		t.Fatalf("intent changes = %v", got["intent"])
	}
	if _, ok := got["intent"][0]["history"]; ok {
		t.Errorf("list_changes intent carries history: %v", got["intent"][0])
	}

	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.OpenIntents) != 1 || ov.OpenIntents[0]["reopen_reason"] != "redo" {
		t.Fatalf("open intents = %v", ov.OpenIntents)
	}
	if _, ok := ov.OpenIntents[0]["history"]; ok {
		t.Errorf("graph_overview intent carries history: %v", ov.OpenIntents[0])
	}
	if n, _ := s.NodeDetail(ctx, intent); n.Payload["history"] == nil {
		t.Error("node detail lost the history")
	}
}

func TestReopenRacesComplete(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-race")

	for round := range 40 {
		id, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "race"}, 0, "open", "agent", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimIntent(ctx, expID, id, "sess-a", time.Hour); err != nil {
			t.Fatal(err)
		}
		result := fmt.Sprintf("result %d", round)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var completeErr, reopenErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			completeErr = s.UpdateNodeFields(ctx, expID, id, "done", map[string]any{
				"completed_by": "sess-a", "result": result, "reopen_reason": nil, "reopened_by": nil, "reopened_at": nil,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			for range 20 {
				if _, reopenErr = s.ReopenNode(ctx, expID, id, "web-ui", "redo"); !errors.Is(reopenErr, tools.ErrNotReopenable) {
					return
				}
			}
		}()
		close(start)
		wg.Wait()
		if completeErr != nil {
			t.Fatalf("round %d: complete: %v", round, completeErr)
		}

		n, err := s.NodeDetail(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		switch n.State {
		case "open":
			history, _ := n.Payload["history"].([]any)
			entry, _ := lastEntry(history)
			if _, ok := n.Payload["result"]; ok || n.Payload["reopen_reason"] != "redo" || entry["result"] != result {
				t.Fatalf("round %d: reopened intent = %v", round, n.Payload)
			}
		case "done":
			if !errors.Is(reopenErr, tools.ErrNotReopenable) || n.Payload["result"] != result {
				t.Fatalf("round %d: done intent = %v, reopen err %v", round, n.Payload, reopenErr)
			}
		default:
			t.Fatalf("round %d: state %q", round, n.State)
		}
	}
}

func lastEntry(history []any) (map[string]any, bool) {
	if len(history) == 0 {
		return nil, false
	}
	e, ok := history[len(history)-1].(map[string]any)
	return e, ok
}

func TestReopenKeepsOneUnownedWindowFromCloseToClaim(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "reopen-unowned")
	intent := addIntent(t, s, expID, "change the config")
	if _, err := s.ClaimIntent(ctx, expID, intent, "sess-a", time.Hour); err != nil {
		t.Fatal(err)
	}
	change := recordOn(t, s, expID, intent, `C:\app.conf`)
	if err := s.UpdateNodeFields(ctx, expID, intent, "done", map[string]any{"result": "changed"}); err != nil {
		t.Fatal(err)
	}
	closed := changeByID(t, s, expID, change.ID)
	if closed.Unowned != "intent_done" || closed.UnownedSince == nil {
		t.Fatalf("after close: unowned %q since %v, want intent_done", closed.Unowned, closed.UnownedSince)
	}
	time.Sleep(1500 * time.Millisecond)

	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	c := changeByID(t, s, expID, change.ID)
	if c.Unowned != "intent_open" || c.UnownedSince == nil || !c.UnownedSince.Equal(*closed.UnownedSince) {
		t.Errorf("after reopen: unowned %q since %v, want intent_open since the close at %v", c.Unowned, c.UnownedSince, closed.UnownedSince)
	}
	if c.MaxUnownedSeconds != 0 {
		t.Errorf("max_unowned_seconds = %d after reopen, want the window still open", c.MaxUnownedSeconds)
	}
	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if w := ov.UnownedTargetChanges; w == nil || w.Count != 1 || !slices.Equal(w.ChangeIDs, []int64{change.ID}) ||
		w.OldestSince != closed.UnownedSince.UTC().Format(time.RFC3339) {
		t.Errorf("unowned_target_changes = %+v, want change %d unowned since the close", w, change.ID)
	}
	time.Sleep(1500 * time.Millisecond)

	if _, err := s.ClaimIntent(ctx, expID, intent, "sess-b", time.Hour); err != nil {
		t.Fatal(err)
	}
	c = changeByID(t, s, expID, change.ID)
	if c.Unowned != "" || c.UnownedSince != nil {
		t.Errorf("after claiming the reopened intent: unowned %q since %v, want owned", c.Unowned, c.UnownedSince)
	}
	if c.MaxUnownedSeconds < 3 {
		t.Errorf("max_unowned_seconds = %d, want one window of about 3s from the close to the claim", c.MaxUnownedSeconds)
	}
	if n, _ := s.NodeDetail(ctx, intent); n.Payload["closed_at"] == nil {
		t.Errorf("payload = %v, want closed_at kept until the intent closes again", n.Payload)
	}
}

// intentYields reports a finding and records a fact under intent and returns
// their nodes.
func intentYields(t *testing.T, s *Store, taskID, expID, intent int64) (finding, fact int64) {
	t.Helper()
	ctx := context.Background()
	_, finding, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "idor", Severity: "high", Summary: "idor",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	if fact, err = s.AddFact(ctx, expID, intent, map[string]any{"summary": "admin session"}, nil); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	return finding, fact
}

func TestProveGoalRefusesSupersededEvidence(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "prove-superseded")
	intent := doneIntent(t, s, expID, "got admin")
	oldFinding, oldFact := intentYields(t, s, taskID, expID, intent)
	other := doneIntent(t, s, expID, "got admin elsewhere")
	otherFinding, otherFact := intentYields(t, s, taskID, expID, other)
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "the session was a test account"); err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	newFinding, newFact := intentYields(t, s, taskID, expID, intent)

	for _, tc := range []struct {
		name     string
		evidence int64
		refused  bool
	}{
		{name: "superseded finding", evidence: oldFinding, refused: true},
		{name: "superseded fact", evidence: oldFact, refused: true},
		{name: "finding of an intent not reopened", evidence: otherFinding},
		{name: "fact of an intent not reopened", evidence: otherFact},
		{name: "new finding of the reopened intent", evidence: newFinding},
		{name: "new fact of the reopened intent", evidence: newFact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			goal := openGoal(t, s, expID, tc.name)
			err := s.ProveGoal(ctx, expID, goal, tc.evidence)
			if tc.refused {
				if want := (tools.SupersededEvidenceError{IntentID: intent}); !errors.Is(err, want) {
					t.Errorf("ProveGoal = %v, want %v", err, want)
				}
				if got := goalState(t, s, goal); got != "open" {
					t.Errorf("goal state = %q, want open", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ProveGoal: %v", err)
			}
			if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "check again"); err != nil {
				t.Fatalf("ReopenNode(goal): %v", err)
			}
			if err := s.ProveGoal(ctx, expID, goal, tc.evidence); err != nil {
				t.Fatalf("ProveGoal after the goal was reopened: %v", err)
			}
			if got := goalState(t, s, goal); got != "met" {
				t.Errorf("goal state = %q, want met", got)
			}
		})
	}
}

func TestProveGoalReadsSupersededMark(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "prove-superseded-mark")
	for _, tc := range []struct {
		mark string
		want error
	}{
		{mark: `null`},
		{mark: `7`, want: tools.SupersededEvidenceError{IntentID: 7}},
		{mark: `7.5`, want: tools.SupersededEvidenceError{}},
		{mark: `1e30`, want: tools.SupersededEvidenceError{}},
		{mark: `"7"`, want: tools.SupersededEvidenceError{}},
		{mark: `{"id": 7}`, want: tools.SupersededEvidenceError{}},
	} {
		t.Run(tc.mark, func(t *testing.T) {
			fact, err := s.AddFact(ctx, expID, 0, map[string]any{"summary": "admin session", "superseded_by_reopen": json.RawMessage(tc.mark)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			goal := openGoal(t, s, expID, "goal "+tc.mark)
			want := "open"
			if tc.want == nil {
				want = "met"
			}
			if err := s.ProveGoal(ctx, expID, goal, fact); !errors.Is(err, tc.want) {
				t.Errorf("ProveGoal = %v, want %v", err, tc.want)
			}
			if got := goalState(t, s, goal); got != want {
				t.Errorf("goal state = %q, want %q", got, want)
			}
		})
	}
}

// A proof that starts while the reopening is still uncommitted passes every
// check made before its transaction, so the mark has to be read inside it,
// once the evidence is locked.
func TestProveGoalWaitsForReopenOfItsEvidence(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "prove-waits-reopen")
	intent := doneIntent(t, s, expID, "got admin")
	finding, _ := intentYields(t, s, taskID, expID, intent)
	goal := openGoal(t, s, expID, "own the box")
	// The reopening locks the finding, then the goal it proves. Holding that
	// goal stops it in between.
	proved := openGoal(t, s, expID, "proved before")
	proveGoal(t, s, expID, proved, finding)
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	var holder, reopener int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM exploration_nodes WHERE id = $1 FOR UPDATE`, proved).Scan(&holder); err != nil {
		t.Fatal(err)
	}

	reopened, done := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo")
		reopened <- err
	}()
	waitBlockedBy(t, s, holder)
	if err := s.QueryRowContext(ctx,
		`SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, holder).Scan(&reopener); err != nil {
		t.Fatal(err)
	}
	go func() { done <- s.ProveGoal(ctx, expID, goal, finding) }()
	waitBlockedBy(t, s, reopener)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := <-reopened; err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	if err, want := <-done, (tools.SupersededEvidenceError{IntentID: intent}); !errors.Is(err, want) {
		t.Errorf("ProveGoal = %v, want %v", err, want)
	}
	for _, g := range []int64{proved, goal} {
		if got := goalState(t, s, g); got != "open" {
			t.Errorf("goal %d state = %q, want open", g, got)
		}
	}
}
