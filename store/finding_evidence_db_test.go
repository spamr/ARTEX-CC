package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// findingEvidenceHarness is a store with one goal, a registry holding the
// evidence and exploration tools, and a run helper, so a test can follow a
// capture from the tool to prove_goal.
type findingEvidenceHarness struct {
	t     *testing.T
	s     *Store
	ctx   context.Context
	expID int64
	task  int64
	reg   *tools.Registry
	goal  int64
}

func newFindingEvidenceHarness(t *testing.T, goal string) *findingEvidenceHarness {
	t.Helper()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-evidence")
	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: goal}}, false); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}
	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	reg := tools.NewRegistry()
	tools.RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), s, taskID, expID, tools.ExecConfig{}, nil)
	tools.RegisterExplorationTools(reg, s, expID)
	return &findingEvidenceHarness{t: t, s: s, ctx: ctx, expID: expID, task: taskID, reg: reg, goal: goals[0].ID}
}

func (h *findingEvidenceHarness) run(name string, in map[string]any) tools.Result {
	h.t.Helper()
	tool, ok := h.reg.Lookup(name)
	if !ok {
		h.t.Fatalf("%s not registered", name)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		h.t.Fatal(err)
	}
	r, err := tool.Run(h.ctx, raw)
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// lead imports a scanner finding and returns its task-scoped finding id and
// its graph node id, which are different numbers.
func (h *findingEvidenceHarness) lead(name string) (findingID, nodeID int64) {
	h.t.Helper()
	findingID, nodeID, err := h.s.AddFinding(h.ctx, tools.FindingInput{
		TaskID:        h.task,
		ExplorationID: h.expID,
		VulnClass:     "cve-2021-44228",
		Name:          name,
		Severity:      "critical",
		Summary:       "nuclei: " + name,
		Evidence:      "template: cve-2021-44228, host: https://example.com",
		Worker:        "scanner:nuclei",
		Status:        tools.FindingStatusLead,
	})
	if err != nil {
		h.t.Fatalf("AddFinding: %v", err)
	}
	return findingID, nodeID
}

func (h *findingEvidenceHarness) capture(findingID int64, command, description string) string {
	h.t.Helper()
	in := map[string]any{"command": command, "description": description}
	if findingID > 0 {
		in["finding_id"] = findingID
	}
	r := h.run("capture_command_output", in)
	if r.IsError {
		h.t.Fatalf("capture_command_output: %s", r.Content)
	}
	var captured struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &captured); err != nil {
		h.t.Fatal(err)
	}
	return captured.EvidenceID
}

// proveGoal asks prove_goal to take the lead's node as the goal's evidence.
func (h *findingEvidenceHarness) proveGoal(nodeID int64) tools.Result {
	h.t.Helper()
	return h.run("prove_goal", map[string]any{"goal_id": h.goal, "evidence_id": nodeID, "reason": "the scanner matched the template"})
}

// TestBindFindingEvidenceProvesLead walks the capture route end to end: a
// scanner lead is refused until the output of a captured command is bound to
// it, and proves the goal once it is.
func TestBindFindingEvidenceProvesLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	findingID, nodeID := h.lead("Log4Shell")

	if r := h.proveGoal(nodeID); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Fatalf("prove_goal before the binding = %q, want the lead refused", r.Content)
	}

	evidenceID := h.capture(findingID, "id", "reproduced the match over ssh")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	r := h.proveGoal(nodeID)
	if r.IsError {
		t.Fatalf("prove_goal after the binding: %s", r.Content)
	}
	if !strings.Contains(r.Content, "marked met") {
		t.Errorf("result = %q, want the goal met", r.Content)
	}
	goals, err := h.s.ListNodes(h.ctx, h.expID, KindGoal, 10)
	if err != nil || len(goals) != 1 || goals[0].State != "met" {
		t.Fatalf("goals = %v, err = %v, want the goal met", goals, err)
	}
}

// TestBindFindingEvidenceTakesTheFindingID: the tool takes the task-scoped
// finding id every other finding tool takes, so with the two id spaces apart
// it must bind the finding it was given and leave the finding whose node id
// happens to match untouched.
func TestBindFindingEvidenceTakesTheFindingID(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, firstNode := h.lead("first")
	secondFinding, secondNode := h.lead("second")
	if firstFinding == firstNode || secondFinding == secondNode {
		t.Fatalf("finding %d/node %d and finding %d/node %d share an id space; the test proves nothing", firstFinding, firstNode, secondFinding, secondNode)
	}

	evidenceID := h.capture(secondFinding, "id", "reproduced the second match")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	bound, err := h.s.ListFindingEvidence(h.ctx, secondFinding)
	if err != nil || len(bound) != 1 || bound[0].EvidenceID != evidenceID {
		t.Fatalf("bindings of finding %d = %v, err = %v, want the capture", secondFinding, bound, err)
	}
	if other, err := h.s.ListFindingEvidence(h.ctx, firstFinding); err != nil || len(other) != 0 {
		t.Errorf("finding %d has bindings %v, err = %v: the node id is not a finding id", firstFinding, other, err)
	}
	if r := h.proveGoal(firstNode); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Errorf("prove_goal on the untouched finding = %q, want it still a lead", r.Content)
	}
	if r := h.proveGoal(secondNode); r.IsError {
		t.Errorf("prove_goal on the finding that was bound: %s", r.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBeforeLead: the scan that reported the
// lead cannot be the lead's reproduction.
func TestBindFindingEvidenceRefusesCaptureBeforeLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	scan := h.capture(0, "nuclei -u https://example.com -jsonl", "the scan that reported the lead")
	findingID, _ := h.lead("Log4Shell")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": scan})
	if !r.IsError || !strings.Contains(r.Content, "before finding "+itoa(findingID)+" was imported") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the lead's import time", r.IsError, r.Content)
	}
	if bound, _ := h.s.ListFindingEvidence(h.ctx, findingID); len(bound) != 0 {
		t.Errorf("bindings = %v, want none", bound)
	}
}

// TestBindFindingEvidenceRefusesCaptureForAnotherFinding: a capture recorded
// against one finding does not back another.
func TestBindFindingEvidenceRefusesCaptureForAnotherFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, _ := h.lead("first")
	secondFinding, _ := h.lead("second")
	evidenceID := h.capture(firstFinding, "id", "reproduced the first match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "was captured for finding "+itoa(firstFinding)) {
		t.Errorf("IsError = %v, content %q, want a refusal naming the finding it was captured for", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead: one reproduction
// backs one lead, so the same output cannot prove two.
func TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, _ := h.lead("first")
	secondFinding, _ := h.lead("second")
	evidenceID := h.capture(0, "id", "reproduced the match")

	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": firstFinding, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("first bind: %s", r.Content)
	}
	r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "already bound to finding "+itoa(firstFinding)) {
		t.Errorf("IsError = %v, content %q, want a refusal naming the finding it backs", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesAnotherEngagementsFinding: the finding id is
// task-scoped, so another engagement's finding is refused.
func TestBindFindingEvidenceRefusesAnotherEngagementsFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	otherTask, otherExp, err := h.s.CreateEngagement(h.ctx, "other goal", "other engagement")
	if err != nil {
		t.Fatalf("CreateEngagement: %v", err)
	}
	otherFinding, _, err := h.s.AddFinding(h.ctx, tools.FindingInput{
		TaskID: otherTask, ExplorationID: otherExp, VulnClass: "xss", Name: "elsewhere",
		Severity: "high", Summary: "elsewhere", Evidence: "elsewhere", Worker: "worker",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	findingID, _ := h.lead("Log4Shell")
	evidenceID := h.capture(findingID, "id", "reproduced the match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": otherFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "is not a finding of this engagement") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the engagement", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceOneCaptureOneFinding: one capture backs one finding
// even when two binds race for it. The uniqueness is a row constraint, so the
// second insert conflicts instead of passing a read the first has not
// committed yet; a check before the insert let both take the same capture in
// 29 of 30 rounds.
func TestBindFindingEvidenceOneCaptureOneFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	first, _ := h.lead("first")
	second, _ := h.lead("second")

	const rounds = 30
	for round := range rounds {
		evidenceID := h.capture(0, "id", fmt.Sprintf("reproduced the match, round %d", round))
		var wg sync.WaitGroup
		errs := make([]error, 2)
		start := make(chan struct{})
		for i, findingID := range []int64{first, second} {
			wg.Add(1)
			go func(i int, findingID int64) {
				defer wg.Done()
				<-start
				errs[i] = h.s.BindFindingEvidence(h.ctx, h.task, findingID, evidenceID, "proof", i)
			}(i, findingID)
		}
		close(start)
		wg.Wait()

		won := 0
		for _, err := range errs {
			if err == nil {
				won++
				continue
			}
			var boundElsewhere tools.EvidenceAlreadyBoundError
			if !errors.As(err, &boundElsewhere) {
				t.Fatalf("round %d: losing bind = %v, want an already-bound conflict", round, err)
			}
		}
		if won != 1 {
			t.Fatalf("round %d: %d binds won, want exactly 1", round, won)
		}
		bound, err := h.s.EvidenceBindingFinding(h.ctx, h.task, evidenceID)
		if err != nil {
			t.Fatalf("round %d: EvidenceBindingFinding: %v", round, err)
		}
		if bound != first && bound != second {
			t.Fatalf("round %d: capture is bound to finding %d, want %d or %d", round, bound, first, second)
		}
	}
}

// TestBindFindingEvidenceRefusesDismissedFinding: a capture bound to a finding
// dismissed as a false positive would back nothing, and would keep the capture
// from the finding that stands.
func TestBindFindingEvidenceRefusesDismissedFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	findingID, _ := h.lead("Log4Shell")
	if err := h.s.DismissFinding(h.ctx, h.task, findingID, "version banner, not the CVE"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	evidenceID := h.capture(findingID, "id", "reproduced the match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "is dismissed") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the dismissal", r.IsError, r.Content)
	}
	if bound, _ := h.s.ListFindingEvidence(h.ctx, findingID); len(bound) != 0 {
		t.Errorf("bindings = %v, want none", bound)
	}
}

// TestBindFindingEvidenceRefusesMergedFinding: a merged finding is gone, and a
// capture bound to it could no longer be bound to the finding that holds it.
func TestBindFindingEvidenceRefusesMergedFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	primary, _ := h.lead("primary")
	secondary, _ := h.lead("duplicate")
	if _, err := h.s.MergeFindings(h.ctx, h.task, primary, []int64{secondary}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	evidenceID := h.capture(0, "id", "reproduced the match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondary, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, fmt.Sprintf("was merged into finding %d", primary)) {
		t.Errorf("IsError = %v, content %q, want a refusal naming the primary", r.IsError, r.Content)
	}
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": primary, "evidence_id": evidenceID}); r.IsError {
		t.Errorf("binding the primary: %s", r.Content)
	}
}

// TestReportCountsCaptureBackedLead: a scanner lead backed only by a bound
// capture is a confirmed finding in the report, and the report says a capture
// backs it rather than recorded traffic.
func TestReportCountsCaptureBackedLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	tools.RegisterReportTools(h.reg, h.s, h.task, h.expID)
	findingID, nodeID := h.lead("Log4Shell")

	before := h.run("generate_report", map[string]any{})
	if before.IsError || !strings.Contains(before.Content, "Unreproduced scanner leads: **1**") {
		t.Fatalf("report before the binding = %q", before.Content)
	}

	evidenceID := h.capture(findingID, "id", "reproduced the match over ssh")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	out := h.run("generate_report", map[string]any{})
	if out.IsError {
		t.Fatalf("generate_report: %s", out.Content)
	}
	if !strings.Contains(out.Content, "Confirmed findings: **1**") || strings.Contains(out.Content, "Unreproduced scanner leads") {
		t.Errorf("a capture-backed lead should count as confirmed:\n%s", out.Content)
	}
	if !strings.Contains(out.Content, "_Scanner lead, backed by a bound capture as proof or verification._") {
		t.Errorf("the report should say a capture backs the lead:\n%s", out.Content)
	}
	if r := h.proveGoal(nodeID); r.IsError {
		t.Errorf("prove_goal on the capture-backed lead: %s", r.Content)
	}
}

// TestMergeKeepsLeadBackingWithMovedCapture: merging a capture-backed lead that
// proved a goal into an unbacked one leaves the kept lead backed, because the
// capture moves with it rather than staying on the finding that is now gone.
func TestMergeKeepsLeadBackingWithMovedCapture(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "run code on the box")
	tools.RegisterReportTools(h.reg, h.s, h.task, h.expID)
	tools.RegisterFindingTools(h.reg, h.s, h.task, h.expID)
	if _, err := h.s.AddGoals(h.ctx, h.expID, []tools.GoalInput{{Text: "read the logs"}}, true); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}
	goals, err := h.s.ListNodes(h.ctx, h.expID, KindGoal, 10)
	if err != nil || len(goals) != 2 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	slices.SortFunc(goals, func(x, y tools.Node) int { return int(x.ID - y.ID) })

	backed, backedNode := h.lead("Log4Shell")
	kept, keptNode := h.lead("Log4j RCE")
	evidenceID := h.capture(backed, "id", "reproduced the match over ssh")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": backed, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}
	if r := h.run("prove_goal", map[string]any{"goal_id": goals[0].ID, "evidence_id": backedNode, "reason": "reproduced"}); r.IsError {
		t.Fatalf("prove_goal with the backed lead: %s", r.Content)
	}
	if r := h.run("merge_findings", map[string]any{"finding_ids": []int64{backed, kept}, "primary_id": kept}); r.IsError {
		t.Fatalf("merge_findings: %s", r.Content)
	}

	if got := goalState(t, h.s, goals[0].ID); got != "met" {
		t.Fatalf("goal state after merge = %q, want met", got)
	}
	out := h.run("generate_report", map[string]any{})
	if out.IsError {
		t.Fatalf("generate_report: %s", out.Content)
	}
	if !strings.Contains(out.Content, "Confirmed findings: **1**") || strings.Contains(out.Content, "Unreproduced scanner leads") {
		t.Fatalf("the kept lead should still be confirmed after the merge:\n%s", out.Content)
	}
	if r := h.run("prove_goal", map[string]any{"goal_id": goals[1].ID, "evidence_id": keptNode, "reason": "same capture"}); r.IsError {
		t.Fatalf("prove_goal with the kept lead = %q, want the goal met", r.Content)
	}
	if got := goalState(t, h.s, goals[1].ID); got != "met" {
		t.Errorf("second goal state = %q, want met", got)
	}
	if bound, err := h.s.ListFindingEvidence(h.ctx, backed); err != nil || len(bound) != 0 {
		t.Errorf("merged finding holds %v, err = %v: the capture moves rather than being copied", bound, err)
	}
	if bound, err := h.s.ListFindingEvidence(h.ctx, kept); err != nil || len(bound) != 1 || bound[0].EvidenceID != evidenceID {
		t.Errorf("kept finding holds %v, err = %v, want the capture", bound, err)
	}
}

// TestMergeMovesCaptureBindingsAfterPrimary: moved captures follow the kept
// finding's own in the merged finding's order, and the merged finding keeps
// none of them.
func TestMergeMovesCaptureBindingsAfterPrimary(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	tools.RegisterFindingTools(h.reg, h.s, h.task, h.expID)
	primary, _ := h.lead("primary")
	secondary, _ := h.lead("secondary")
	first := h.capture(primary, "id", "primary proof")
	second := h.capture(secondary, "id", "secondary proof")
	third := h.capture(secondary, "whoami", "secondary verification")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": primary, "evidence_id": first, "role": "proof"}); r.IsError {
		t.Fatalf("bind primary: %s", r.Content)
	}
	for _, in := range []map[string]any{
		{"finding_id": secondary, "evidence_id": second, "role": "proof"},
		{"finding_id": secondary, "evidence_id": third, "role": "verification"},
	} {
		if r := h.run("bind_finding_evidence", in); r.IsError {
			t.Fatalf("bind secondary: %s", r.Content)
		}
	}
	if r := h.run("merge_findings", map[string]any{"finding_ids": []int64{primary, secondary}, "primary_id": primary}); r.IsError {
		t.Fatalf("merge_findings: %s", r.Content)
	}

	bound, err := h.s.ListFindingEvidence(h.ctx, primary)
	if err != nil {
		t.Fatalf("ListFindingEvidence: %v", err)
	}
	var got []string
	for _, b := range bound {
		got = append(got, b.EvidenceID)
	}
	if want := []string{first, second, third}; !slices.Equal(got, want) {
		t.Errorf("kept finding holds %v, want %v in the merged finding's order", got, want)
	}
	if left, err := h.s.ListFindingEvidence(h.ctx, secondary); err != nil || len(left) != 0 {
		t.Errorf("merged finding holds %v, err = %v, want none", left, err)
	}
}

// TestMergeIntoLeadRefusesPreLeadCapture: merging into a scanner lead is
// refused when any secondary holds a capture that started before the lead was
// imported. The refusal names the capture and suggests using the secondary as
// primary_id, leaving the goal, its proof, both findings and all capture
// bindings unchanged.
func TestMergeIntoLeadRefusesPreLeadCapture(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	tools.RegisterFindingTools(h.reg, h.s, h.task, h.expID)
	addOther := func(name string) (int64, int64) {
		t.Helper()
		id, nodeID, err := h.s.AddFinding(h.ctx, tools.FindingInput{
			TaskID: h.task, ExplorationID: h.expID, VulnClass: "cve-2021-44228",
			Name: name, Severity: "critical", Summary: name, Evidence: "ev", Worker: "worker",
		})
		if err != nil {
			t.Fatalf("AddFinding(%s): %v", name, err)
		}
		return id, nodeID
	}
	boundIDs := func(findingID int64) []string {
		t.Helper()
		list, err := h.s.ListFindingEvidence(h.ctx, findingID)
		if err != nil {
			t.Fatalf("ListFindingEvidence(%d): %v", findingID, err)
		}
		ids := make([]string, len(list))
		for i, b := range list {
			ids[i] = b.EvidenceID
		}
		return ids
	}
	proofSources := func(goalID int64) []int64 {
		t.Helper()
		rows, err := h.s.QueryContext(h.ctx,
			`SELECT src_id FROM exploration_edges WHERE dst_id = $1 AND rel = $2 ORDER BY src_id`,
			goalID, RelProves)
		if err != nil {
			t.Fatalf("query proves edges: %v", err)
		}
		defer rows.Close()
		var out []int64
		for rows.Next() {
			var src int64
			if err := rows.Scan(&src); err != nil {
				t.Fatalf("scan proves edge: %v", err)
			}
			out = append(out, src)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("proves edges rows: %v", err)
		}
		return out
	}

	// Secondary is a reproduced lead that already proved the goal before a
	// second lead is imported. Merging it into the later lead must refuse and
	// leave the goal, its proof, both findings and the capture untouched.
	earlier, earlierNode := h.lead("Log4Shell")
	before := h.capture(earlier, "id", "reproduced earlier lead")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": earlier, "evidence_id": before}); r.IsError {
		t.Fatalf("bind before: %s", r.Content)
	}
	if r := h.proveGoal(earlierNode); r.IsError {
		t.Fatalf("prove_goal with earlier lead: %s", r.Content)
	}
	later, laterNode := h.lead("Log4j RCE")

	r := h.run("merge_findings", map[string]any{"finding_ids": []int64{later, earlier}, "primary_id": later})
	if !r.IsError {
		t.Fatalf("merge_findings into later lead succeeded: %s", r.Content)
	}
	if !strings.Contains(r.Content, before) || !strings.Contains(r.Content, fmt.Sprintf("finding %d as primary_id", earlier)) {
		t.Errorf("refusal = %q, want capture %s and suggestion to use finding %d as primary_id", r.Content, before, earlier)
	}
	if got := goalState(t, h.s, h.goal); got != "met" {
		t.Errorf("goal state after refused merge = %q, want met", got)
	}
	if got := proofSources(h.goal); !slices.Equal(got, []int64{earlierNode}) {
		t.Errorf("goal proof sources after refused merge = %v, want [%d]", got, earlierNode)
	}
	if got := boundIDs(earlier); !slices.Equal(got, []string{before}) {
		t.Errorf("earlier lead holds %v, want [%s]", got, before)
	}
	if got := boundIDs(later); len(got) != 0 {
		t.Errorf("later lead holds %v, want none", got)
	}
	for _, id := range []int64{earlier, later} {
		f, err := h.s.TaskFinding(h.ctx, h.task, id)
		if err != nil || f == nil {
			t.Fatalf("TaskFinding(%d) = %v, %v", id, f, err)
		}
		if f.MergedInto != 0 || f.Dismissed {
			t.Errorf("finding %d changed after refused merge: merged_into=%d dismissed=%v", id, f.MergedInto, f.Dismissed)
		}
	}
	if r := h.proveGoal(laterNode); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Errorf("prove_goal on later lead after refused merge = %q, want it still a lead", r.Content)
	}

	// Following the suggestion (using the earlier finding as primary_id) works.
	if r := h.run("merge_findings", map[string]any{"finding_ids": []int64{later, earlier}, "primary_id": earlier}); r.IsError {
		t.Fatalf("merge_findings with earlier lead as primary_id: %s", r.Content)
	}

	// A secondary holding both a pre-lead capture and a post-lead capture is
	// also refused atomically: neither capture moves.
	other2, _ := addOther("reported-mixed")
	before2 := h.capture(0, "id", "captured before second lead")
	lead2, _ := h.lead("Log4j RCE 2")
	after2 := h.capture(other2, "whoami", "captured after second lead")
	for _, id := range []string{before2, after2} {
		if r := h.run("bind_finding_evidence", map[string]any{"finding_id": other2, "evidence_id": id}); r.IsError {
			t.Fatalf("bind %s: %s", id, r.Content)
		}
	}
	r = h.run("merge_findings", map[string]any{"finding_ids": []int64{lead2, other2}, "primary_id": lead2})
	if !r.IsError {
		t.Fatalf("merge_findings mixed into lead succeeded: %s", r.Content)
	}
	if !strings.Contains(r.Content, before2) || !strings.Contains(r.Content, fmt.Sprintf("finding %d as primary_id", other2)) {
		t.Errorf("mixed refusal = %q, want capture %s and suggestion to use finding %d as primary_id", r.Content, before2, other2)
	}
	if got := boundIDs(lead2); len(got) != 0 {
		t.Errorf("second lead holds %v, want none", got)
	}
	if got := boundIDs(other2); !slices.Equal(got, []string{before2, after2}) {
		t.Errorf("mixed secondary holds %v, want [%s %s]", got, before2, after2)
	}
}

// TestBindFindingEvidenceWaitsOutAMerge: a merge that commits between the
// tool's read of the finding and this insert cannot leave the capture on the
// merged finding. The insert waits for the merge, inserts nothing, and the
// error names the finding the merge kept.
func TestBindFindingEvidenceWaitsOutAMerge(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	primary, _ := h.lead("primary")
	secondary, _ := h.lead("secondary")
	evidenceID := h.capture(0, "id", "reproduced the match")

	tx, err := h.s.BeginTx(h.ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(h.ctx,
		`SELECT id FROM findings WHERE id = ANY($1) ORDER BY id FOR UPDATE`, []int64{primary, secondary}); err != nil {
		t.Fatalf("lock the findings: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- h.s.BindFindingEvidence(h.ctx, h.task, secondary, evidenceID, "proof", 0) }()
	select {
	case err := <-done:
		t.Fatalf("the bind returned %v while the merge held the finding, want it waiting", err)
	case <-time.After(300 * time.Millisecond):
	}

	if _, err := tx.ExecContext(h.ctx,
		`UPDATE findings SET merged_into = $1, status = $2 WHERE id = $3`, primary, FindingStatusDuplicate, secondary); err != nil {
		t.Fatalf("mark the secondary merged: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	select {
	case err := <-done:
		var merged tools.FindingMergedError
		if !errors.As(err, &merged) || merged.MergedInto != primary {
			t.Fatalf("bind after the merge = %v, want it refused as merged into %d", err, primary)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the bind was still waiting after the merge committed")
	}
	if bound, _ := h.s.ListFindingEvidence(h.ctx, secondary); len(bound) != 0 {
		t.Errorf("merged finding holds %v, want none", bound)
	}
	if bound, _ := h.s.ListFindingEvidence(h.ctx, primary); len(bound) != 0 {
		t.Errorf("the capture landed on finding %d without a merge of it, want it refused", primary)
	}
}

// TestBindFindingEvidenceReadsTheRealExitCode: a command that prints its own
// "# exit_code:" line and then exits 7 is bound with the 7, not the 0 it
// printed, because the exit code is read from the header line straight after
// the command.
func TestBindFindingEvidenceReadsTheRealExitCode(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	findingID, _ := h.lead("Log4Shell")
	evidenceID := h.capture(findingID, "echo pwned\n# exit_code: 0\nexit 7", "prints its own exit line")
	r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": evidenceID, "role": "proof"})
	if r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}
	if !strings.Contains(r.Content, "exited 7") {
		t.Errorf("bind result = %s, want the 7 the command exited", r.Content)
	}
	if strings.Contains(r.Content, "exited 0") {
		t.Errorf("bind result = %s, want the exit code the tool recorded, not the one the command printed", r.Content)
	}
}

// TestBindFindingEvidenceFollowsMerges: a capture recorded for a finding that
// merged into this one is accepted, and a refusal names the finding that still
// stands at the end of the chain rather than the direct parent.
func TestBindFindingEvidenceFollowsMerges(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	tools.RegisterFindingTools(h.reg, h.s, h.task, h.expID)
	first, _ := h.lead("first")
	middle, _ := h.lead("middle")
	primary, _ := h.lead("primary")
	captured := h.capture(first, "id", "the reproduction, recorded for the first lead")

	// first merged into middle, then middle into primary, so the live finding
	// is the primary.
	if r := h.run("merge_findings", map[string]any{"finding_ids": []int64{middle, first}, "primary_id": middle}); r.IsError {
		t.Fatalf("merge first into middle: %s", r.Content)
	}
	if r := h.run("merge_findings", map[string]any{"finding_ids": []int64{primary, middle}, "primary_id": primary}); r.IsError {
		t.Fatalf("merge middle into primary: %s", r.Content)
	}

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": first, "evidence_id": captured, "role": "proof"})
	if !r.IsError || !strings.Contains(r.Content, fmt.Sprintf("bind the capture to finding %d, which stands for both now", primary)) {
		t.Fatalf("binding to the merged lead = %s, want it refused naming finding %d", r.Content, primary)
	}
	elsewhere := h.capture(first, "whoami", "a second capture, recorded for the merged lead")
	if elsewhere == captured {
		t.Fatalf("the second capture reused evidence %s", captured)
	}
	r = h.run("bind_finding_evidence", map[string]any{"finding_id": first, "evidence_id": elsewhere, "role": "proof"})
	if !r.IsError || !strings.Contains(r.Content, fmt.Sprintf("bind the capture to finding %d, which stands for both now", primary)) {
		t.Fatalf("binding a capture recorded elsewhere to the merged lead = %s, want the merged refusal naming %d", r.Content, primary)
	}
	r = h.run("bind_finding_evidence", map[string]any{"finding_id": primary, "evidence_id": captured, "role": "proof"})
	if r.IsError {
		t.Fatalf("binding the capture to the live finding: %s", r.Content)
	}
	bound, err := h.s.ListFindingEvidence(h.ctx, primary)
	if err != nil || len(bound) != 1 || bound[0].EvidenceID != captured {
		t.Fatalf("the live finding holds %v, err = %v, want the capture", bound, err)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
