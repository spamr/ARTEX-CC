package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestTaskCRUD(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	task, err := s.CreateTask(ctx, "test task", "task description", "find bugs", nil)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if task.ID <= 0 {
		t.Fatalf("task.ID = %d, want > 0", task.ID)
	}
	if task.Name != "test task" {
		t.Errorf("Name = %q, want %q", task.Name, "test task")
	}

	got, err := s.GetTask(task.ID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got == nil {
		t.Fatal("GetTask returned nil")
	}
	if got.Goal != "find bugs" {
		t.Errorf("Goal = %q, want %q", got.Goal, "find bugs")
	}

	tasks, err := s.ListTasks()
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	found := false
	for _, tt := range tasks {
		if tt.ID == task.ID {
			found = true
			break
		}
	}
	if !found {
		t.Error("ListTasks did not include our task")
	}

	if err := s.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatalf("SetTaskStatus: %v", err)
	}
	updated, _ := s.GetTask(task.ID)
	if updated.Status != "running" {
		t.Errorf("Status = %q, want %q", updated.Status, "running")
	}
}

func TestGetTaskNonExistent(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	got, err := s.GetTask(999999)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for non-existent task, got %v", got)
	}
}

func TestListEngagements(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, _ = testEngagement(t, s, "list-engagements")

	taskID, _ := testEngagement(t, s, "list-engagements")

	engs, err := s.ListEngagements(ctx)
	if err != nil {
		t.Fatalf("ListEngagements: %v", err)
	}
	found := false
	for _, e := range engs {
		if e.ID == taskID {
			found = true
			if e.Status != "open" {
				t.Errorf("Status = %q, want %q", e.Status, "open")
			}
		}
	}
	if !found {
		t.Errorf("engagement %d not listed", taskID)
	}
}

func TestCompleteEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "complete-engagement")

	if err := s.CompleteEngagement(ctx, taskID, "done testing"); err != nil {
		t.Fatalf("CompleteEngagement: %v", err)
	}

	task, _ := s.GetTask(taskID)
	if task.Status != "done" {
		t.Errorf("Status = %q, want %q", task.Status, "done")
	}

	ov, err := s.GraphOverview(ctx, task.ExplorationID)
	if err != nil {
		t.Fatalf("GraphOverview: %v", err)
	}
	if ov.Task["status"] != "achieved" {
		t.Errorf("overview status = %v, want %q", ov.Task["status"], "achieved")
	}

	engs, err := s.ListEngagements(ctx)
	if err != nil {
		t.Fatalf("ListEngagements: %v", err)
	}
	for _, e := range engs {
		if e.ID == taskID && e.Status != "achieved" {
			t.Errorf("list status = %q, want %q", e.Status, "achieved")
		}
	}
}

func TestCompleteEngagementNotFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	err := s.CompleteEngagement(ctx, 999999, "")
	if err == nil {
		t.Error("expected error for non-existent task")
	}
}

func TestUpdateEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "update-engagement")

	newGoal := "new goal"
	newDesc := "new description"
	if err := s.UpdateEngagement(ctx, taskID, &newGoal, &newDesc); err != nil {
		t.Fatalf("UpdateEngagement: %v", err)
	}

	task, _ := s.GetTask(taskID)
	if task.Goal != "new goal" {
		t.Errorf("Goal = %q, want %q", task.Goal, "new goal")
	}
	if task.Description != "new description" {
		t.Errorf("Description = %q, want %q", task.Description, "new description")
	}
}

func TestDeleteEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "delete-engagement")

	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatalf("DeleteEngagement: %v", err)
	}

	task, _ := s.GetTask(taskID)
	if task != nil {
		t.Error("task should be deleted")
	}
}

func TestDeleteEngagementNotFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	err := s.DeleteEngagement(ctx, 999999)
	if err == nil {
		t.Error("expected error for non-existent task")
	}
}

func TestGetEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "get-engagement")

	detail, err := s.GetEngagement(ctx, taskID)
	if err != nil {
		t.Fatalf("GetEngagement: %v", err)
	}
	if detail == nil {
		t.Fatal("GetEngagement returned nil")
	}
	if detail.ID != taskID {
		t.Errorf("ID = %d, want %d", detail.ID, taskID)
	}
	if detail.Status != "open" {
		t.Errorf("Status = %q, want %q", detail.Status, "open")
	}
}

func TestGetEngagementNotFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	detail, err := s.GetEngagement(ctx, 999999)
	if err != nil {
		t.Fatalf("GetEngagement: %v", err)
	}
	if detail != nil {
		t.Error("expected nil for non-existent engagement")
	}
}

func TestNodeLifecycle(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "node-lifecycle")

	nodeID, err := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "test intent"}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}

	if err := s.UpdateNodeState(ctx, nodeID, "running"); err != nil {
		t.Fatalf("UpdateNodeState: %v", err)
	}

	if err := s.UpdateNodeFields(ctx, expID, nodeID, "done", map[string]any{"result": "success"}); err != nil {
		t.Fatalf("UpdateNodeFields: %v", err)
	}

	detail, err := s.NodeDetail(ctx, nodeID)
	if err != nil {
		t.Fatalf("NodeDetail: %v", err)
	}
	if detail.State != "done" {
		t.Errorf("State = %q, want %q", detail.State, "done")
	}
	if detail.Payload["result"] != "success" {
		t.Errorf("Payload[result] = %v, want 'success'", detail.Payload["result"])
	}
}

func TestNodeDetailNotFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, err := s.NodeDetail(ctx, 999999)
	if err == nil {
		t.Error("expected error for non-existent node")
	}
}

func TestListFacts(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "list-facts")
	_, otherID := testEngagement(t, s, "list-facts-other")

	_, before, err := s.ListFacts(ctx, expID, 1, 0)
	if err != nil {
		t.Fatalf("ListFacts: %v", err)
	}
	var ids []int64
	for i := range 5 {
		id, err := s.AddNode(ctx, expID, KindFact, map[string]any{"summary": fmt.Sprint(i)}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("AddNode: %v", err)
		}
		ids = append(ids, id)
	}
	if _, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil); err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	if _, err := s.AddNode(ctx, otherID, KindFact, map[string]any{"summary": "other"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatalf("AddNode: %v", err)
	}

	for _, tc := range []struct {
		offset int
		want   []int64
	}{
		{0, []int64{ids[4], ids[3]}},
		{2, []int64{ids[2], ids[1]}},
		{before + 5, nil},
	} {
		facts, total, err := s.ListFacts(ctx, expID, 2, tc.offset)
		if err != nil {
			t.Fatalf("ListFacts(offset %d): %v", tc.offset, err)
		}
		var got []int64
		for _, f := range facts {
			got = append(got, f.ID)
		}
		if !slices.Equal(got, tc.want) || total != before+5 {
			t.Errorf("ListFacts(offset %d) = %v, total %d; want %v, total %d", tc.offset, got, total, tc.want, before+5)
		}
	}
}

func TestListNodes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "list-nodes")

	_, _ = s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g1"}, 0, "open", "system", nil)
	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "i1"}, 5, "open", "planner", nil)

	all, err := s.ListNodes(ctx, expID, "", 0)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(all) < 3 {
		t.Errorf("ListNodes() = %d, want >= 3 (origin + goal + intent)", len(all))
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 0)
	if err != nil {
		t.Fatalf("ListNodes(goal): %v", err)
	}
	if len(goals) < 1 {
		t.Error("expected at least 1 goal node")
	}
	for _, n := range goals {
		if n.Kind != KindGoal {
			t.Errorf("filtered node has kind %q, want %q", n.Kind, KindGoal)
		}
	}
}

func TestFrontier(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "frontier")

	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "i1"}, 10, "open", "planner", nil)
	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "i2"}, 5, "open", "planner", nil)
	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "done"}, 1, "done", "planner", nil)

	frontier, err := s.Frontier(ctx, expID, 10)
	if err != nil {
		t.Fatalf("Frontier: %v", err)
	}
	if len(frontier) < 2 {
		t.Fatalf("Frontier returned %d, want >= 2", len(frontier))
	}
	for _, n := range frontier {
		if n.State != "open" {
			t.Errorf("frontier node has state %q, want open", n.State)
		}
	}
}

func TestCountIntents(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "count-intents")

	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "open"}, 5, "open", "planner", nil)
	_, _ = s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "done"}, 5, "done", "planner", nil)

	open, err := s.CountOpenIntents(ctx, expID)
	if err != nil {
		t.Fatalf("CountOpenIntents: %v", err)
	}
	if open < 1 {
		t.Errorf("CountOpenIntents = %d, want >= 1", open)
	}

	finished, err := s.CountFinishedIntents(ctx, expID)
	if err != nil {
		t.Fatalf("CountFinishedIntents: %v", err)
	}
	if finished < 1 {
		t.Errorf("CountFinishedIntents = %d, want >= 1", finished)
	}
}

func TestOriginFactID(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "origin-fact-id")

	id, err := s.OriginFactID(ctx, expID)
	if err != nil {
		t.Fatalf("OriginFactID: %v", err)
	}
	if id <= 0 {
		t.Errorf("OriginFactID = %d, want > 0", id)
	}
}

func TestEdgesRoundtrip(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "edges-roundtrip")

	g, _ := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil)
	i, _ := s.AddNode(ctx, expID, KindIntent, map[string]any{"summary": "i"}, 5, "open", "planner", nil)
	f, _ := s.AddNode(ctx, expID, KindFact, map[string]any{"text": "f"}, 0, "confirmed", "worker", nil)

	err := s.AddEdges(ctx, expID, []Edge{
		{From: g, Rel: RelSpawns, To: i},
		{From: i, Rel: RelYields, To: f},
	})
	if err != nil {
		t.Fatalf("AddEdges: %v", err)
	}

	edges, err := s.Edges(ctx, expID, 100)
	if err != nil {
		t.Fatalf("Edges: %v", err)
	}
	if len(edges) < 2 {
		t.Errorf("Edges returned %d, want >= 2", len(edges))
	}
}

func TestAddEdgesEmpty(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "edges-empty")

	err := s.AddEdges(ctx, expID, nil)
	if err != nil {
		t.Fatalf("AddEdges(nil): %v", err)
	}
}

func TestConstraints(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "constraints")

	id, err := s.AddConstraint(ctx, expID, "deny", "no automated exploitation", "user")
	if err != nil {
		t.Fatalf("AddConstraint: %v", err)
	}
	if id <= 0 {
		t.Fatalf("constraint ID = %d, want > 0", id)
	}

	constraints, err := s.ListConstraints(ctx, expID)
	if err != nil {
		t.Fatalf("ListConstraints: %v", err)
	}
	if len(constraints) < 1 {
		t.Fatal("ListConstraints returned 0 constraints")
	}
	if constraints[0].Text != "no automated exploitation" {
		t.Errorf("Text = %q", constraints[0].Text)
	}
}

func TestRootExploration(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "root-exploration")

	desc, goal, err := s.Root(ctx, expID)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	if desc == "" {
		t.Error("description should not be empty")
	}
	if goal == "" {
		t.Error("goal should not be empty")
	}
}

func TestFindingDismiss(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-dismiss")

	findingID, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "info_leak",
		Name:          "Verbose error messages",
		Severity:      SeverityLow,
		Summary:       "Stack traces in error responses",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}

	if err := s.DismissFinding(ctx, taskID, findingID, "not exploitable"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}

	f, err := s.GetFinding(findingID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if !f.Dismissed {
		t.Error("finding should be dismissed")
	}
	if f.DismissReason != "not exploitable" {
		t.Errorf("DismissReason = %q", f.DismissReason)
	}
	if f.Status != FindingStatusFalsePositive {
		t.Errorf("Status = %q, want %q", f.Status, FindingStatusFalsePositive)
	}

	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatalf("GraphOverview: %v", err)
	}
	if ov.FindingsTotal != 0 || len(ov.FindingList) != 0 {
		t.Errorf("overview counts dismissed finding: total=%d list=%d", ov.FindingsTotal, len(ov.FindingList))
	}
}

func TestFindingDismissNotFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "dismiss-missing")
	err := s.DismissFinding(ctx, taskID, 999999, "reason")
	if err == nil {
		t.Error("expected error for non-existent finding")
	}
}

func TestFindingExists(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-exists")

	findingID, _, _ := s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "xss",
		Name:          "Test XSS",
		Severity:      SeverityMedium,
		Summary:       "test",
	})

	exists, err := s.FindingExists(ctx, taskID, findingID)
	if err != nil {
		t.Fatalf("FindingExists: %v", err)
	}
	if !exists {
		t.Error("finding should exist")
	}

	exists, err = s.FindingExists(ctx, taskID, 999999)
	if err != nil {
		t.Fatalf("FindingExists(999999): %v", err)
	}
	if exists {
		t.Error("non-existent finding should not exist")
	}
}

func TestSetFindingStatus(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "set-finding-status")

	findingID, _, _ := s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "sqli",
		Name:          "SQL injection",
		Severity:      SeverityCritical,
		Summary:       "test",
	})

	if err := s.SetFindingStatus(findingID, FindingStatusConfirmed); err != nil {
		t.Fatalf("SetFindingStatus: %v", err)
	}
	f, _ := s.GetFinding(findingID)
	if f.Status != FindingStatusConfirmed {
		t.Errorf("Status = %q, want %q", f.Status, FindingStatusConfirmed)
	}
}

func TestListFindingsForReport(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "findings-report")

	_, _, _ = s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "xss",
		Name:          "Report XSS",
		Severity:      SeverityHigh,
		Summary:       "reflected xss",
		Evidence:      "proof",
	})

	findings, err := s.ListFindingsForReport(ctx, expID)
	if err != nil {
		t.Fatalf("ListFindingsForReport: %v", err)
	}
	if len(findings) < 1 {
		t.Fatal("expected at least 1 finding for report")
	}
	if findings[0].VulnClass != "xss" {
		t.Errorf("VulnClass = %q, want %q", findings[0].VulnClass, "xss")
	}
}

func TestTaskScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "task-scope")

	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "scope-test.example.com", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope root_domain: %v", err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "ip", "10.10.10.1", "recon found it", "manual"); err != nil {
		t.Fatalf("AddTaskScope ip: %v", err)
	}

	ids, err := s.ListTaskScope(ctx, taskID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(ids) < 2 {
		t.Fatalf("ListTaskScope returned %d, want >= 2", len(ids))
	}

	inScope, reason, _, err := s.IsInScope(ctx, taskID, "sub.scope-test.example.com")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if !inScope {
		t.Errorf("sub.scope-test.example.com should be in scope, reason: %s", reason)
	}

	inScope, _, _, err = s.IsInScope(ctx, taskID, "10.10.10.1")
	if err != nil {
		t.Fatalf("IsInScope IP: %v", err)
	}
	if !inScope {
		t.Error("10.10.10.1 should be in scope")
	}

	inScope, _, _, err = s.IsInScope(ctx, taskID, "out-of-scope.example.org")
	if err != nil {
		t.Fatalf("IsInScope out: %v", err)
	}
	if inScope {
		t.Error("out-of-scope.example.org should not be in scope")
	}
}

func TestTaskScopeValidation(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "task-scope-validate")

	if _, err := s.AddTaskScope(ctx, 0, "root_domain", "example.com", "", "agent"); err == nil {
		t.Error("expected error for task_id=0")
	}
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "", "", "agent"); err == nil {
		t.Error("expected error for empty value")
	}
	if _, err := s.AddTaskScope(ctx, taskID, "unknown_kind", "value", "", "agent"); err == nil {
		t.Error("expected error for unknown kind")
	}
	if _, err := s.AddTaskScope(ctx, taskID, "ip", "not-an-ip", "", "agent"); err == nil {
		t.Error("expected error for invalid IP")
	}
	if _, err := s.AddTaskScope(ctx, taskID, "cidr", "not-a-cidr", "", "agent"); err == nil {
		t.Error("expected error for invalid CIDR")
	}
}

func TestDeleteTaskScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "delete-scope")

	_, _ = s.AddTaskScope(ctx, taskID, "root_domain", "delete-me.example.com", "", "agent")
	ids, _ := s.ListTaskScope(ctx, taskID)
	if len(ids) < 1 {
		t.Fatal("expected at least 1 scope entry")
	}

	if err := s.DeleteTaskScope(ids[0], taskID); err != nil {
		t.Fatalf("DeleteTaskScope: %v", err)
	}

	err := s.DeleteTaskScope(999999, taskID)
	if err == nil {
		t.Error("expected error for non-existent scope entry")
	}
}

func TestIsInScopeNoRules(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "scope-no-rules")

	inScope, reason, _, err := s.IsInScope(ctx, taskID, "anything.com")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if !inScope {
		t.Errorf("should be in scope with no rules, reason: %s", reason)
	}
}

func TestIsInScopeEmptyTarget(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	inScope, _, _, err := s.IsInScope(ctx, 1, "")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if inScope {
		t.Error("empty target should not be in scope")
	}
}

func TestCredentialsEncrypted(t *testing.T) {
	t.Parallel()
	// A private Store so the key never leaks onto the shared one used by parallel tests.
	s := &Store{DB: testDB(t).DB}
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "creds-encrypted")

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s.SetCredentialKeys(CredentialKeys{Current: key})

	_, err := s.SaveCredential(ctx, taskID, tools.CredentialInput{
		Domain:   fmt.Sprintf("enc-test-%d.com", os.Getpid()),
		Username: "admin",
		Password: "s3cr3t",
		Source:   "agent",
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}

	creds, err := s.ListCredentials(ctx, taskID)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	found := false
	for _, c := range creds {
		if c.Username == "admin" {
			found = true
			if c.Password != "s3cr3t" {
				t.Errorf("decrypted Password = %q, want %q", c.Password, "s3cr3t")
			}
		}
	}
	if !found {
		t.Error("credential not found in list")
	}
}

func TestCredentialValidation(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "cred-validate")

	_, err := s.SaveCredential(ctx, taskID, tools.CredentialInput{
		Domain:   "",
		Username: "user",
		Password: "pass",
	})
	if err == nil {
		t.Error("expected error for empty domain")
	}

	_, err = s.SaveCredential(ctx, taskID, tools.CredentialInput{
		Domain:   "example.com",
		Username: "",
		Password: "pass",
	})
	if err == nil {
		t.Error("expected error for empty username")
	}

	_, err = s.SaveCredential(ctx, taskID, tools.CredentialInput{
		Domain:   "example.com",
		Username: "user",
		Password: "",
		Source:   "agent",
	})
	if err == nil {
		t.Error("expected error for agent credential with empty password")
	}
}

func TestCoverageRecordValidation(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "coverage-validate")

	err := s.RecordCoverage(ctx, 0, tools.CoverageEntry{
		Surface: "s", RiskArea: "r", Outcome: OutcomeReported,
	})
	if err == nil {
		t.Error("expected error for task_id=0")
	}

	err = s.RecordCoverage(ctx, taskID, tools.CoverageEntry{
		Surface: "", RiskArea: "r", Outcome: OutcomeReported,
	})
	if err == nil {
		t.Error("expected error for empty surface")
	}

	err = s.RecordCoverage(ctx, taskID, tools.CoverageEntry{
		Surface: "s", RiskArea: "r", Outcome: "invalid",
	})
	if err == nil {
		t.Error("expected error for invalid outcome")
	}
}

func TestCoverageStats(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "coverage-stats")

	_ = s.RecordCoverage(ctx, taskID, tools.CoverageEntry{
		Surface: "login", RiskArea: "auth", Outcome: OutcomeReported,
		Evidence: "brute force", Worker: "test",
	})
	_ = s.RecordCoverage(ctx, taskID, tools.CoverageEntry{
		Surface: "api", RiskArea: "injection", Outcome: OutcomeNeedsFollowUp,
		Worker: "test",
	})

	stats, err := s.CoverageStats(taskID)
	if err != nil {
		t.Fatalf("CoverageStats: %v", err)
	}
	if len(stats.Entries) < 2 {
		t.Errorf("Entries = %d, want >= 2", len(stats.Entries))
	}
	gapFound := false
	for _, g := range stats.Gaps {
		if g.Kind == GapNeedsFollowUp && g.RiskArea == "injection" {
			gapFound = true
		}
	}
	if !gapFound {
		t.Error("expected needs_follow_up gap for injection")
	}
}

func TestDeleteAssetsByHost(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "delete-assets-host")

	host := fmt.Sprintf("delete-host-%d.com", os.Getpid())
	_, _ = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "root_domain", Domain: host})
	_, _ = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "subdomain", Domain: "sub." + host})

	n, err := s.DeleteAssetsByHost(host)
	if err != nil {
		t.Fatalf("DeleteAssetsByHost: %v", err)
	}
	if n < 1 {
		t.Errorf("deleted %d, want >= 1", n)
	}
}

func TestDeleteAssetsByHostEmpty(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	_, err := s.DeleteAssetsByHost("")
	if err == nil {
		t.Error("expected error for empty host")
	}
}

func TestLogAndListActivity(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "activity-log")

	id, err := s.LogActivity(ctx, expID, tools.ActivityEntry{
		Kind:    "test",
		Summary: "did something",
		Worker:  "test-worker",
	})
	if err != nil {
		t.Fatalf("LogActivity: %v", err)
	}
	if id <= 0 {
		t.Fatalf("activity ID = %d, want > 0", id)
	}

	activities, err := s.ListActivity(ctx, expID, tools.ActivityFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	if len(activities) < 1 {
		t.Fatal("ListActivity returned 0 activities")
	}
}

func TestListActivityFiltered(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, expID := testEngagement(t, s, "activity-filter")

	nodeID, _ := s.AddNode(ctx, expID, KindFact, map[string]any{"text": "test"}, 0, "confirmed", "worker", nil)
	_, _ = s.LogActivity(ctx, expID, tools.ActivityEntry{
		NodeID:  nodeID,
		Kind:    "tool_call",
		Summary: "ran nmap",
		Worker:  "worker",
	})
	_, _ = s.LogActivity(ctx, expID, tools.ActivityEntry{
		Kind:    "other",
		Summary: "something else",
		Worker:  "worker",
	})

	byKind, err := s.ListActivity(ctx, expID, tools.ActivityFilter{Kind: "tool_call", Limit: 10})
	if err != nil {
		t.Fatalf("ListActivity by kind: %v", err)
	}
	for _, a := range byKind {
		if a.Kind != "tool_call" {
			t.Errorf("filtered activity has kind %q, want %q", a.Kind, "tool_call")
		}
	}

	byNode, err := s.ListActivity(ctx, expID, tools.ActivityFilter{NodeID: nodeID, Limit: 10})
	if err != nil {
		t.Fatalf("ListActivity by node: %v", err)
	}
	for _, a := range byNode {
		if a.NodeID != nodeID {
			t.Errorf("filtered activity has NodeID %d, want %d", a.NodeID, nodeID)
		}
	}
}

func TestEngagementActivity(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "engagement-activity")

	_, _, _ = s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "xss", Name: "xss1", Severity: SeverityHigh, Summary: "test xss",
	})

	timeline, err := s.EngagementActivity(ctx, expID, 20)
	if err != nil {
		t.Fatalf("EngagementActivity: %v", err)
	}
	if len(timeline) < 1 {
		t.Error("expected at least 1 timeline entry")
	}
}

func TestExportImportRoundtrip(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "export-import")

	_, _ = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "root_domain", Domain: fmt.Sprintf("export-test-%d.com", os.Getpid())})
	_, _, _ = s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "xss", Name: "Export XSS", Severity: SeverityHigh, Summary: "test",
	})
	_ = s.RecordCoverage(ctx, taskID, tools.CoverageEntry{
		Surface: "test", RiskArea: "xss", Outcome: OutcomeReported, Evidence: "proof", Worker: "test",
	})

	export, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatalf("ExportEngagementData: %v", err)
	}
	if export.Goal == "" {
		t.Error("exported goal is empty")
	}
	if len(export.Nodes) < 1 {
		t.Error("exported nodes are empty")
	}

	newTaskID, newExpID, err := s.ImportEngagementData(ctx, export)
	if err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}
	if newTaskID <= 0 || newExpID <= 0 {
		t.Errorf("imported IDs: task=%d exp=%d", newTaskID, newExpID)
	}

	reimport, err := s.ExportEngagementData(ctx, newTaskID)
	if err != nil {
		t.Fatalf("re-export: %v", err)
	}
	if reimport.Goal != export.Goal {
		t.Errorf("re-exported goal = %q, want %q", reimport.Goal, export.Goal)
	}
}

func TestExportNonExistent(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, err := s.ExportEngagementData(ctx, 999999)
	if err == nil {
		t.Error("expected error for non-existent task")
	}
}

func TestImportInvalidVersion(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	_, _, err := s.ImportEngagementData(ctx, &tools.EngagementExport{Version: 0})
	if err == nil {
		t.Error("expected error for invalid version")
	}
}

func TestMergeFindings(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-findings")

	id1, _, _ := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "xss", Name: "XSS 1", Severity: SeverityHigh,
		Summary: "first xss", Evidence: "evidence 1",
	})
	id2, _, _ := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "xss", Name: "XSS 2", Severity: SeverityHigh,
		Summary: "second xss", Evidence: "evidence 2",
	})

	merged, err := s.MergeFindings(ctx, taskID, id1, []int64{id2})
	if err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if merged.ID != id1 {
		t.Errorf("merged ID = %d, want %d", merged.ID, id1)
	}

	secondary, _ := s.GetFinding(id2)
	if secondary.MergedInto == nil || *secondary.MergedInto != id1 {
		t.Errorf("secondary MergedInto = %v, want %d", secondary.MergedInto, id1)
	}
	if secondary.Status != FindingStatusDuplicate {
		t.Errorf("secondary Status = %q, want %q", secondary.Status, FindingStatusDuplicate)
	}

	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatalf("GraphOverview: %v", err)
	}
	if ov.FindingsTotal != 1 || len(ov.FindingList) != 1 {
		t.Errorf("overview after merge: total=%d list=%d, want 1 and 1", ov.FindingsTotal, len(ov.FindingList))
	}
}

// TestListFindingTrafficByFinding: one query returns each finding's bindings
// in position order, and a finding with none has no key.
func TestListFindingTrafficByFinding(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-traffic-batch")

	var ids []int64
	for _, name := range []string{"a", "b", "c"} {
		id, _, err := s.AddFinding(ctx, tools.FindingInput{
			TaskID: taskID, ExplorationID: expID,
			VulnClass: "xss", Name: "batch " + name, Severity: SeverityHigh, Summary: name,
		})
		if err != nil {
			t.Fatalf("AddFinding %s: %v", name, err)
		}
		ids = append(ids, id)
	}
	for _, b := range []struct {
		finding  int64
		snapshot string
		role     string
		position int
	}{
		{ids[0], "snap-a2", "proof", 1},
		{ids[0], "snap-a1", "baseline", 0},
		{ids[1], "snap-b1", "supporting", 0},
	} {
		if err := s.BindFindingTraffic(ctx, taskID, b.finding, b.snapshot, b.role, "", b.position); err != nil {
			t.Fatalf("BindFindingTraffic %s: %v", b.snapshot, err)
		}
	}

	got, err := s.ListFindingTrafficByFinding(ctx, ids)
	if err != nil {
		t.Fatalf("ListFindingTrafficByFinding: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got bindings for %d findings, want 2: %+v", len(got), got)
	}
	a := got[ids[0]]
	if len(a) != 2 || a[0].SnapshotID != "snap-a1" || a[1].SnapshotID != "snap-a2" || a[1].Role != "proof" {
		t.Errorf("finding a bindings = %+v, want snap-a1 then snap-a2 (proof)", a)
	}
	if b := got[ids[1]]; len(b) != 1 || b[0].SnapshotID != "snap-b1" || b[0].FindingID != ids[1] {
		t.Errorf("finding b bindings = %+v, want snap-b1", b)
	}
	if _, ok := got[ids[2]]; ok {
		t.Errorf("finding c has bindings %+v, want none", got[ids[2]])
	}

	only, err := s.ListFindingTrafficByFinding(ctx, ids[1:2])
	if err != nil {
		t.Fatalf("ListFindingTrafficByFinding: %v", err)
	}
	if len(only) != 1 || len(only[ids[1]]) != 1 {
		t.Errorf("bindings for finding b alone = %+v, want only its own", only)
	}

	empty, err := s.ListFindingTrafficByFinding(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Errorf("no ids = %+v, %v, want an empty map", empty, err)
	}
}

func TestFindingTrafficBindings(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-traffic")

	findingID, _, _ := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "xss", Name: "Traffic XSS", Severity: SeverityHigh, Summary: "test",
	})

	if err := s.BindFindingTraffic(ctx, taskID, findingID, "snap-123", "request", "initial req", 0); err != nil {
		t.Fatalf("BindFindingTraffic: %v", err)
	}

	bindings, err := s.ListFindingTraffic(ctx, findingID)
	if err != nil {
		t.Fatalf("ListFindingTraffic: %v", err)
	}
	if len(bindings) != 1 {
		t.Fatalf("got %d bindings, want 1", len(bindings))
	}
	if bindings[0].SnapshotID != "snap-123" {
		t.Errorf("SnapshotID = %q, want %q", bindings[0].SnapshotID, "snap-123")
	}

	count, err := s.FindingTrafficCount(ctx, findingID)
	if err != nil {
		t.Fatalf("FindingTrafficCount: %v", err)
	}
	if count != 1 {
		t.Errorf("count = %d, want 1", count)
	}

	cited, err := s.CitedTraffic(ctx)
	if err != nil {
		t.Fatalf("CitedTraffic: %v", err)
	}
	if !slices.Contains(cited, "snap-123") {
		t.Errorf("CitedTraffic = %v, want it to include snap-123", cited)
	}
}

func TestListCoverageGaps(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "coverage-gaps")
	services := tools.CoverageGapLimit + 5
	for i := range services {
		if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "service", URL: fmt.Sprintf("https://gaps-%d-%d.example/", taskID, i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "ip", IP: "198.51.100.77"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(`INSERT INTO exploration_nodes (exploration_id, kind, state) SELECT $1, 'intent', 'open' FROM generate_series(1, $2)`, expID, tools.CoverageGapLimit); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "gap goal"}}, false); err != nil {
		t.Fatal(err)
	}

	gaps, err := s.ListCoverageGaps(ctx, taskID, expID)
	if err != nil {
		t.Fatal(err)
	}
	if want := (tools.CoverageGapTotals{UntargetedAssets: services + 1, UnresolvedIntents: tools.CoverageGapLimit, UnprovenGoals: 1, UnenrichedServices: services}); gaps.Totals != want {
		t.Errorf("totals = %+v, want %+v", gaps.Totals, want)
	}
	for name, n := range map[string][2]int{
		"untargeted assets":   {len(gaps.UntargetedAssets), tools.CoverageGapLimit},
		"unresolved intents":  {len(gaps.UnresolvedIntents), tools.CoverageGapLimit},
		"unproven goals":      {len(gaps.UnprovenGoals), 1},
		"unenriched services": {len(gaps.UnenrichedServices), tools.CoverageGapLimit},
	} {
		if n[0] != n[1] {
			t.Errorf("%d %s listed, want %d", n[0], name, n[1])
		}
	}

	raw, err := json.Marshal(gaps)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(`{"totals":{"untargeted_assets":%d,"unresolved_intents":%d,"unproven_goals":1,"unenriched_services":%d},"untargeted_assets":[`, services+1, tools.CoverageGapLimit, services); !strings.HasPrefix(string(raw), want) {
		t.Errorf("JSON starts %.200s, want %s", raw, want)
	}

	empty, emptyExp := testEngagement(t, s, "coverage-gaps-empty")
	gaps, err = s.ListCoverageGaps(ctx, empty, emptyExp)
	if err != nil {
		t.Fatal(err)
	}
	if gaps.Totals != (tools.CoverageGapTotals{}) || gaps.UntargetedAssets == nil || gaps.UnprovenGoals == nil {
		t.Errorf("gaps of an empty engagement = %+v, want zero totals and empty lists", gaps)
	}
}

// Which nodes take an entry off each list, and in what order the rest come.
func TestCoverageGapConditions(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "coverage-gap-conditions")
	otherTask, otherExp := testEngagement(t, s, "coverage-gap-conditions-other")
	other, err := s.InsertAsset(ctx, otherTask, tools.AssetInput{Type: "service", URL: fmt.Sprintf("https://free-%d.example/", taskID)})
	if err != nil {
		t.Fatal(err)
	}
	var assets []int64
	for _, name := range []string{"free", "intent", "fact", "finding"} {
		id, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "service", URL: fmt.Sprintf("https://%s-%d.example/", name, taskID)})
		if err != nil {
			t.Fatal(err)
		}
		assets = append(assets, id)
	}
	node := func(kind, state string, priority int, asset int64) int64 {
		t.Helper()
		var id int64
		if err := s.QueryRow(`INSERT INTO exploration_nodes (exploration_id, kind, state, priority) VALUES ($1, $2, $3, $4) RETURNING id`, expID, kind, state, priority).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if asset > 0 {
			if _, err := s.Exec(`INSERT INTO exploration_anchors (node_id, asset_id) VALUES ($1, $2)`, id, asset); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	edge := func(src, dst int64, rel string) {
		t.Helper()
		if _, err := s.Exec(`INSERT INTO exploration_edges (exploration_id, src_id, dst_id, rel) VALUES ($1, $2, $3, $4)`, expID, src, dst, rel); err != nil {
			t.Fatal(err)
		}
	}
	low := node("intent", "open", 1, assets[1])
	high := node("intent", "running", 9, 0)
	node("intent", "done", 5, 0)
	yielding := node("intent", "open", 5, 0)
	fact := node("fact", "confirmed", 0, assets[2])
	edge(yielding, fact, "yields")
	node("finding", "confirmed", 0, assets[3])
	unproven := node("goal", "open", 0, 0)
	edge(fact, node("goal", "met", 0, 0), "proves")
	reopened := node("goal", "open", 0, 0)
	edge(fact, reopened, "proves")

	gaps, err := s.ListCoverageGaps(ctx, taskID, expID)
	if err != nil {
		t.Fatal(err)
	}
	otherGaps, err := s.ListCoverageGaps(ctx, otherTask, otherExp)
	if err != nil {
		t.Fatal(err)
	}
	assetIDs := func(list []tools.Asset) (ids []int64) {
		for _, a := range list {
			ids = append(ids, a.ID)
		}
		return ids
	}
	nodeIDs := func(list []tools.Node) (ids []int64) {
		for _, n := range list {
			ids = append(ids, n.ID)
		}
		return ids
	}
	for name, ids := range map[string][2][]int64{
		"untargeted assets":                         {assetIDs(gaps.UntargetedAssets), {assets[0], assets[2], assets[3]}},
		"unresolved intents":                        {nodeIDs(gaps.UnresolvedIntents), {high, low}},
		"unproven goals":                            {nodeIDs(gaps.UnprovenGoals), {unproven, reopened}},
		"unenriched services":                       {assetIDs(gaps.UnenrichedServices), {assets[0], assets[1], assets[3]}},
		"untargeted assets of another engagement":   {assetIDs(otherGaps.UntargetedAssets), {other}},
		"unenriched services of another engagement": {assetIDs(otherGaps.UnenrichedServices), {other}},
	} {
		if !slices.Equal(ids[0], ids[1]) {
			t.Errorf("%s = %v, want %v", name, ids[0], ids[1])
		}
	}
}

func TestAssetTypeVariants(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-type-variants")

	p := 22
	assets := []tools.AssetInput{
		{Type: "root_domain", Domain: fmt.Sprintf("variant-%d.com", os.Getpid())},
		{Type: "ip", IP: "198.51.100.42"},
		{Type: "subdomain", Domain: fmt.Sprintf("sub.variant-%d.com", os.Getpid()), IP: "198.51.100.42"},
		{Type: "service", URL: fmt.Sprintf("https://variant-%d.com/app", os.Getpid()), Domain: fmt.Sprintf("variant-%d.com", os.Getpid())},
		{Type: "service", ServiceName: "ssh", IP: "198.51.100.42", Port: p},
		{Type: "endpoint", URL: fmt.Sprintf("https://variant-%d.com/api/v1", os.Getpid()), Method: "POST"},
		{Type: "app", BundleID: fmt.Sprintf("com.test.variant%d", os.Getpid())},
		{Type: "app", AppName: fmt.Sprintf("Test Variant App %d", os.Getpid())},
	}
	for i, a := range assets {
		id, err := s.InsertAsset(ctx, taskID, a)
		if err != nil {
			t.Fatalf("InsertAsset[%d] (%s): %v", i, a.Type, err)
		}
		if id <= 0 {
			t.Errorf("InsertAsset[%d] id = %d", i, id)
		}
	}
}

func TestInsertHTTPServiceTwiceWithoutTechnologies(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "http-service-twice")

	svc := tools.AssetInput{Type: "service", URL: fmt.Sprintf("https://twice-%d.example/", os.Getpid())}
	first, err := s.InsertAsset(ctx, taskID, svc)
	if err != nil {
		t.Fatalf("first InsertAsset: %v", err)
	}
	second, err := s.InsertAsset(ctx, taskID, svc)
	if err != nil {
		t.Fatalf("second InsertAsset: %v", err)
	}
	if second != first {
		t.Errorf("second insert id = %d, want %d", second, first)
	}
}

func TestInsertAssetUnknownType(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-unknown-type")

	_, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "unknown_type"})
	if err == nil {
		t.Error("expected error for unknown asset type")
	}
}

func TestInsertAssetValidation(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-validation")

	_, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "root_domain", Domain: ""})
	if err == nil {
		t.Error("expected error for root_domain with empty domain")
	}

	_, err = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "ip", IP: ""})
	if err == nil {
		t.Error("expected error for ip with empty IP")
	}

	_, err = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "endpoint", URL: "", Method: ""})
	if err == nil {
		t.Error("expected error for endpoint with empty url/method")
	}

	_, err = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "app"})
	if err == nil {
		t.Error("expected error for app with no bundle_id or app_name")
	}

	_, err = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "service", ServiceName: ""})
	if err == nil {
		t.Error("expected error for other service with empty service_name")
	}
}

func TestListAssetsFilter(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "list-assets-filter")

	domain := fmt.Sprintf("filter-test-%d.com", os.Getpid())
	id, _ := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: "root_domain", Domain: domain})

	byID, total, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, ID: id})
	if err != nil {
		t.Fatalf("ListAssets by ID: %v", err)
	}
	if total != 1 || len(byID) != 1 {
		t.Errorf("by ID: total=%d len=%d", total, len(byID))
	}

	byIDs, _, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, IDs: []int64{id}})
	if err != nil {
		t.Fatalf("ListAssets by IDs: %v", err)
	}
	if len(byIDs) != 1 {
		t.Errorf("by IDs: len=%d", len(byIDs))
	}

	byType, _, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, Type: "root_domain", Limit: 50})
	if err != nil {
		t.Fatalf("ListAssets by type: %v", err)
	}
	if len(byType) < 1 {
		t.Error("ListAssets by type returned 0")
	}
}

func TestListAssetsNonExistentID(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	assets, total, err := s.ListAssets(ctx, tools.AssetFilter{ID: 999999})
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if total != 0 || len(assets) != 0 {
		t.Errorf("expected 0 results, got total=%d len=%d", total, len(assets))
	}
}

func TestInterceptRules(t *testing.T) {
	t.Parallel()
	s := testDB(t)

	rule := &InterceptRule{
		Name:        fmt.Sprintf("test-rule-%d", os.Getpid()),
		Enabled:     true,
		Priority:    10,
		MatchTarget: "tool_name",
		MatchType:   "string",
		Pattern:     "dangerous",
		Action:      "ask",
		Message:     "are you sure?",
	}
	if err := s.AddInterceptRule(rule); err != nil {
		t.Fatalf("AddInterceptRule: %v", err)
	}
	if rule.ID <= 0 {
		t.Errorf("rule.ID = %d, want > 0", rule.ID)
	}

	rules, err := s.ListInterceptRules()
	if err != nil {
		t.Fatalf("ListInterceptRules: %v", err)
	}
	found := false
	for _, r := range rules {
		if r.ID == rule.ID {
			found = true
			break
		}
	}
	if !found {
		t.Error("rule not found in ListInterceptRules")
	}

	if err := s.DeleteInterceptRule(rule.ID); err != nil {
		t.Fatalf("DeleteInterceptRule: %v", err)
	}
}

func TestCountAssetsByTypeIsNotCapped(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	task, err := s.CreateTask(ctx, "asset counts", "", "", nil)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	other, err := s.CreateTask(ctx, "asset counts other", "", "", nil)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := s.ExecContext(ctx, `
		INSERT INTO assets (type, domain, root_domain, task_id)
		SELECT 'subdomain', 'h' || g || '.count-' || $1::bigint || '.example', 'count-' || $1::bigint || '.example', $1::bigint
		FROM generate_series(1, 1205) g`, task.ID); err != nil {
		t.Fatalf("insert subdomains: %v", err)
	}
	if _, err := s.InsertAsset(ctx, task.ID, tools.AssetInput{Type: "root_domain", Domain: fmt.Sprintf("count-%d.example", task.ID)}); err != nil {
		t.Fatalf("InsertAsset: %v", err)
	}
	if _, err := s.InsertAsset(ctx, other.ID, tools.AssetInput{Type: "root_domain", Domain: fmt.Sprintf("count-%d.example", other.ID)}); err != nil {
		t.Fatalf("InsertAsset: %v", err)
	}

	counts, err := s.CountAssetsByType(ctx, task.ID)
	if err != nil {
		t.Fatalf("CountAssetsByType: %v", err)
	}
	if len(counts) != 2 || counts["subdomain"] != 1205 || counts["root_domain"] != 1 {
		t.Errorf("counts = %v, want subdomain 1205 and root_domain 1", counts)
	}
}

func TestListUntestedAssetsSkipsTooBroadScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	task, err := s.CreateTask(ctx, "broad scope", "", "", nil)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	// Rows written directly, as an engagement import or an older version would.
	for _, q := range []string{
		`INSERT INTO task_scope (task_id, kind, net, source) VALUES ($1, 'cidr', '0.0.0.0/0', 'manual')`,
		`INSERT INTO task_scope (task_id, kind, net, source) VALUES ($1, 'cidr', '::ffff:0.0.0.0/96', 'manual')`,
		`INSERT INTO task_scope (task_id, kind, net, source) VALUES ($1, 'cidr', '10.20.0.0/16', 'manual')`,
	} {
		if _, err := s.ExecContext(ctx, q, task.ID); err != nil {
			t.Fatalf("insert scope: %v", err)
		}
	}
	for _, ip := range []string{"8.8.8.8", "10.20.0.5"} {
		if _, err := s.InsertAsset(ctx, task.ID, tools.AssetInput{Type: "ip", IP: ip}); err != nil {
			t.Fatalf("InsertAsset(%s): %v", ip, err)
		}
	}

	assets, total, err := s.ListUntestedAssets(ctx, task.ID, "", 50, 0)
	if err != nil {
		t.Fatalf("ListUntestedAssets: %v", err)
	}
	if total != 1 || len(assets) != 1 || assets[0].Label != "10.20.0.5" {
		t.Errorf("got total=%d assets=%+v, want only 10.20.0.5", total, assets)
	}
}
