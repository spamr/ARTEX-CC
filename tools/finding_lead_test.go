package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// leadMockStore serves the traffic and capture bindings prove_goal checks for
// a lead finding.
type leadMockStore struct {
	*explorationMockStore
	traffic  []TrafficBinding
	evidence []EvidenceBinding
}

func (m *leadMockStore) ListFindingTrafficByFinding(_ context.Context, _ []int64) (map[int64][]TrafficBinding, error) {
	out := map[int64][]TrafficBinding{}
	for _, b := range m.traffic {
		out[b.FindingID] = append(out[b.FindingID], b)
	}
	return out, nil
}

func (m *leadMockStore) ListFindingEvidence(_ context.Context, _ int64) ([]EvidenceBinding, error) {
	return m.evidence, nil
}

func (m *leadMockStore) ListFindingEvidenceByFinding(_ context.Context, findingIDs []int64) (map[int64][]EvidenceBinding, error) {
	out := make(map[int64][]EvidenceBinding)
	for _, id := range findingIDs {
		for _, b := range m.evidence {
			if b.FindingID == id {
				out[id] = append(out[id], b)
			}
		}
	}
	return out, nil
}

// newLeadSetup returns a registry whose goal 1 is open and whose finding 2 is a
// scanner import standing for finding 42, with the given bindings.
func newLeadSetup(traffic []TrafficBinding, evidence []EvidenceBinding, findingPayload map[string]any) (*Registry, *leadMockStore) {
	ms := &leadMockStore{explorationMockStore: newExplorationMockStore(), traffic: traffic, evidence: evidence}
	ms.nodeMap[1] = &Node{ID: 1, Kind: KindGoal, State: "open"}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFinding, State: "confirmed", Payload: findingPayload}
	ms.listNodes = []Node{{ID: 1, Kind: KindGoal, State: "met"}}
	reg := NewRegistry()
	RegisterExplorationTools(reg, ms, 1)
	return reg, ms
}

func runProveGoal(t *testing.T, reg *Registry) Result {
	t.Helper()
	tool, ok := reg.Lookup("prove_goal")
	if !ok {
		t.Fatal("prove_goal not found")
	}
	r, err := tool.Run(context.Background(), json.RawMessage(`{"goal_id": 1, "evidence_id": 2, "reason": "the scanner found it"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return r
}

func leadPayload() map[string]any {
	return map[string]any{"finding_id": float64(42), "status": FindingStatusLead, "summary": "nuclei: Log4Shell"}
}

func TestProveGoalRefusesLeadFindingWithoutTraffic(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup(nil, nil, leadPayload())

	r := runProveGoal(t, reg)
	if !r.IsError {
		t.Fatalf("expected refusal, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "still a lead") || !strings.Contains(r.Content, "neither traffic nor captured output is bound to it") {
		t.Errorf("refusal = %q, want it to name the lead and the missing evidence", r.Content)
	}
	// bind_finding_traffic takes the finding id, so the refusal has to name it
	// alongside the node the agent was given.
	if !strings.Contains(r.Content, "finding 42 (node 2)") {
		t.Errorf("refusal = %q, want it to name finding 42 and node 2", r.Content)
	}
}

func TestProveGoalRefusesLeadFindingWithSupportingTrafficOnly(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup([]TrafficBinding{
		{ID: 1, FindingID: 42, SnapshotID: "snap-base", Role: "baseline"},
		{ID: 2, FindingID: 42, SnapshotID: "snap-ctx", Role: "supporting"},
	}, nil, leadPayload())

	r := runProveGoal(t, reg)
	if !r.IsError {
		t.Fatalf("expected refusal, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "only baseline or supporting") {
		t.Errorf("refusal = %q, want it to say the traffic does not demonstrate the issue", r.Content)
	}
}

func TestProveGoalAcceptsLeadFindingWithProof(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup([]TrafficBinding{
		{ID: 1, FindingID: 42, SnapshotID: "snap-proof", Role: "proof"},
	}, nil, leadPayload())

	r := runProveGoal(t, reg)
	if r.IsError {
		t.Fatalf("expected the proof to be accepted, got: %s", r.Content)
	}
	if !strings.Contains(r.Content, "goal 1 marked met") {
		t.Errorf("result = %q, want the goal met", r.Content)
	}
}

func TestProveGoalAcceptsLeadFindingWithVerification(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup([]TrafficBinding{
		{ID: 1, FindingID: 42, SnapshotID: "snap-verify", Role: "verification"},
	}, nil, leadPayload())

	r := runProveGoal(t, reg)
	if r.IsError {
		t.Fatalf("expected the verification to be accepted, got: %s", r.Content)
	}
}

func TestProveGoalRefusesLeadWeakenedMeanwhile(t *testing.T) {
	t.Parallel()
	reg, ms := newLeadSetup([]TrafficBinding{
		{ID: 1, FindingID: 42, SnapshotID: "snap-proof", Role: "proof"},
	}, nil, leadPayload())
	ms.proveErr = ErrUnbackedLead

	r := runProveGoal(t, reg)
	if !r.IsError || !strings.Contains(r.Content, "prove_goal refused: node 2 is a scanner lead") {
		t.Errorf("result = %q, want a refusal naming the lead", r.Content)
	}
}

// TestProveGoalLeavesReportedFindingsAlone: a finding an agent reported is not
// a lead, so the new rule does not touch it.
func TestProveGoalLeavesReportedFindingsAlone(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup(nil, nil, map[string]any{"finding_id": float64(42), "summary": "reported by the agent"})

	r := runProveGoal(t, reg)
	if r.IsError {
		t.Fatalf("expected a reported finding to prove the goal as before, got: %s", r.Content)
	}
}
