package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/report"
)

type mockStore struct{}

func (m *mockStore) InsertAsset(_ context.Context, _ int64, _ AssetInput) (int64, error) {
	return 1, nil
}

func (m *mockStore) ListAssets(_ context.Context, _ AssetFilter) ([]Asset, int, error) {
	return nil, 0, nil
}

func (m *mockStore) ListUntestedAssets(_ context.Context, _ int64, _ string, _, _ int) ([]Asset, int, error) {
	return nil, 0, nil
}

func (m *mockStore) CountAssetsByType(_ context.Context, _ int64) (map[string]int, error) {
	return nil, nil
}

func (m *mockStore) ListCompanies(_ context.Context, _ int64) ([]Company, error) {
	return nil, nil
}

func (m *mockStore) GetOrCreateCompany(_ context.Context, _ string, _ string) (int64, error) {
	return 1, nil
}

func (m *mockStore) AddCompanyScope(_ context.Context, _ int64, _ []string, _ string) (int, int, int, []string, error) {
	return 0, 0, 0, nil, nil
}

func (m *mockStore) AddFinding(_ context.Context, _ FindingInput) (int64, int64, error) {
	return 1, 0, nil
}

func (m *mockStore) ListFindings(_ context.Context, _ int64) ([]Finding, error) {
	return nil, nil
}

func (m *mockStore) FindingExists(_ context.Context, _, _ int64) (bool, error) {
	return true, nil
}

func (m *mockStore) GraphOverview(_ context.Context, _ int64) (*Overview, error) {
	return &Overview{
		Task:          map[string]any{"goal": "test", "status": "open"},
		FactsTotal:    3,
		FindingsTotal: 1,
		Coverage:      map[string]any{},
	}, nil
}

func (m *mockStore) AddNode(_ context.Context, _ int64, _ string, _ map[string]any, _ int, _, _ string, _ []int64) (int64, error) {
	return 10, nil
}

func (m *mockStore) AddFact(_ context.Context, _, _ int64, _ map[string]any, _ []int64) (int64, error) {
	return 10, nil
}

func (m *mockStore) UpdateNodeState(_ context.Context, _ int64, _ string) error {
	return nil
}

func (m *mockStore) ProveGoal(_ context.Context, _, _, _ int64) error {
	return nil
}

func (m *mockStore) ClaimIntent(_ context.Context, _, id int64, owner string, lease time.Duration) (*IntentClaim, error) {
	return &IntentClaim{NodeID: id, Owner: owner, ExpiresAt: time.Now().Add(lease)}, nil
}

func (m *mockStore) RenewIntentClaims(_ context.Context, _ int64, _ []int64, _ string, _ time.Duration) error {
	return nil
}

func (m *mockStore) ListChanges(_ context.Context, _, _ int64, _ ChangeCursor, _ int) ([]Change, error) {
	return nil, nil
}

func (m *mockStore) ListClaims(_ context.Context, _ int64, _ string) ([]HeldClaim, error) {
	return nil, nil
}

func (m *mockStore) IntentLeases(_ context.Context, _ int64, _ []int64, _ string) ([]ClaimLease, error) {
	return nil, nil
}

func (m *mockStore) RecordTargetChange(_ context.Context, _ int64, _ TargetChangeInput) (*TargetChangeRecord, error) {
	return nil, nil
}

func (m *mockStore) RecordTargetRestore(_ context.Context, _ int64, _ []int64, _, _ string) ([]TargetRestoreOutcome, error) {
	return nil, nil
}

func (m *mockStore) ListTargetChanges(_ context.Context, _ int64, _ bool) ([]TargetChange, error) {
	return nil, nil
}

func (m *mockStore) AdoptTargetChanges(_ context.Context, _, _ int64, _ string, _ []int64) (*AdoptResult, error) {
	return &AdoptResult{}, nil
}

func (m *mockStore) ListNodes(_ context.Context, _ int64, _ string, _ int) ([]Node, error) {
	return nil, nil
}

func (m *mockStore) ListFacts(_ context.Context, _ int64, _, _ int) ([]Node, int, error) {
	return nil, 0, nil
}

func (m *mockStore) NodeDetail(_ context.Context, _ int64) (*Node, error) {
	return &Node{ID: 1, Kind: "fact", State: "confirmed"}, nil
}

func (m *mockStore) ExplorationNode(ctx context.Context, _, id int64) (*Node, error) {
	return m.NodeDetail(ctx, id)
}

func (m *mockStore) AddEdge(_ context.Context, _ int64, _ string, _ int64) error {
	return nil
}

func (m *mockStore) Frontier(_ context.Context, _ int64, _ int) ([]Node, error) {
	return nil, nil
}

func (m *mockStore) CountFinishedIntents(_ context.Context, _ int64) (int, error) {
	return 0, nil
}

func (m *mockStore) CountOpenIntents(_ context.Context, _ int64) (int, error) {
	return 0, nil
}

func (m *mockStore) OriginFactID(_ context.Context, _ int64) (int64, error) {
	return 1, nil
}

func (m *mockStore) AddGoals(_ context.Context, _ int64, goals []GoalInput, _ bool) (*GoalsResult, error) {
	res := &GoalsResult{Created: []GoalRef{}}
	for i, g := range goals {
		res.Created = append(res.Created, GoalRef{ID: int64(100 + i), Text: g.Text, State: "open"})
	}
	return res, nil
}

func (m *mockStore) AddIntents(_ context.Context, _ int64, intents []IntentInput) (*IntentsResult, error) {
	res := &IntentsResult{}
	for i := range intents {
		res.IDs = append(res.IDs, int64(10+i))
	}
	return res, nil
}

func (m *mockStore) Edges(_ context.Context, _ int64, _ int) ([]Edge, error) {
	return nil, nil
}

func (m *mockStore) Root(_ context.Context, _ int64) (string, string, error) {
	return "desc", "goal", nil
}

func (m *mockStore) AddConstraint(_ context.Context, _ int64, _, _, _ string) (int64, error) {
	return 1, nil
}

func (m *mockStore) ListConstraints(_ context.Context, _ int64) ([]Constraint, error) {
	return nil, nil
}

func (m *mockStore) ListScopeEntries(_ context.Context, _ int64) ([]ScopeEntry, error) {
	return nil, nil
}

func (m *mockStore) ApproveScopeEntry(_ context.Context, _ int64, _ string, _ int64) error {
	return nil
}

func (m *mockStore) DeleteScopeEntry(_ context.Context, _ int64, _ string, _ int64) error {
	return nil
}

func (m *mockStore) AddTaskScopes(_ context.Context, _ int64, entries []ScopeInput, _, _ string) ([]ScopeResult, error) {
	out := make([]ScopeResult, len(entries))
	for i, e := range entries {
		out[i].Rule = e.Value
	}
	return out, nil
}

func (m *mockStore) AddTaskScope(_ context.Context, _ int64, _, _, _, _ string) (bool, error) {
	return false, nil
}

func (m *mockStore) ListTaskScope(_ context.Context, _ int64) ([]int64, error) {
	return nil, nil
}

func (m *mockStore) ListScopeRules(_ context.Context, _ int64) ([]ScopeRule, error) {
	return nil, nil
}

func (m *mockStore) IsInScope(_ context.Context, _ int64, _ string) (bool, string, string, error) {
	return true, "mock: always in scope", "", nil
}
func (m *mockStore) CheckScope(_ context.Context, _ int64, targets []string) ([]ScopeCheck, error) {
	out := make([]ScopeCheck, len(targets))
	for i := range out {
		out[i] = ScopeCheck{InScope: true, Reason: "mock: always in scope"}
	}
	return out, nil
}

func (m *mockStore) UpdateNodeFields(_ context.Context, _, _ int64, _ string, _ map[string]any) error {
	return nil
}

func (m *mockStore) ReopenNode(_ context.Context, _, _ int64, _, _ string) (*ReopenResult, error) {
	return nil, nil
}

func (m *mockStore) ConsumeHint(_ context.Context, _, _ int64, _, _ string) error {
	return nil
}

func (m *mockStore) ReactivateHint(_ context.Context, _, _ int64, _, _ string) error {
	return nil
}

func (m *mockStore) ListHints(_ context.Context, _ int64) ([]Hint, error) {
	return nil, nil
}

func (m *mockStore) ReleaseIntent(_ context.Context, _, _ int64, _, _, _ string) error {
	return nil
}

func (m *mockStore) ReleaseHolderClaims(_ context.Context, _ string) (int64, error) {
	return 0, nil
}

func (m *mockStore) ExportEngagementData(_ context.Context, _ int64) (*EngagementExport, error) {
	return nil, nil
}

func (m *mockStore) ImportEngagementData(_ context.Context, _ *EngagementExport) (int64, int64, error) {
	return 1, 1, nil
}

func (m *mockStore) SaveCredential(_ context.Context, _ int64, _ CredentialInput) (int64, error) {
	return 1, nil
}

func (m *mockStore) ListCredentials(_ context.Context, _ int64) ([]Credential, error) {
	return nil, nil
}

func (m *mockStore) CredentialPasswords(context.Context, int64) ([]string, int, error) {
	return nil, 0, nil
}

func (m *mockStore) RecordCoverage(_ context.Context, _ int64, _ CoverageEntry) error {
	return nil
}

func (m *mockStore) CreateEngagement(_ context.Context, _, _ string) (int64, int64, error) {
	return 1, 1, nil
}

func (m *mockStore) ListEngagements(_ context.Context) ([]EngagementSummary, error) {
	return nil, nil
}

func (m *mockStore) GetEngagement(_ context.Context, _ int64) (*EngagementDetail, error) {
	return nil, nil
}

func (m *mockStore) ListFindingsForReport(_ context.Context, _ int64) ([]ReportFinding, error) {
	return nil, nil
}

func (m *mockStore) CoverageForReport(_ context.Context, _ int64) (*report.CoverageLedger, error) {
	return &report.CoverageLedger{}, nil
}

func (m *mockStore) BindFindingTraffic(_ context.Context, _, _ int64, _, _, _ string, _ int) error {
	return nil
}

func (m *mockStore) ListFindingTraffic(_ context.Context, _ int64) ([]TrafficBinding, error) {
	return nil, nil
}

func (m *mockStore) TaskFinding(_ context.Context, _, _ int64) (*TaskFinding, error) {
	return nil, nil
}

func (m *mockStore) BindFindingEvidence(_ context.Context, _, _ int64, _, _ string, _ int) error {
	return nil
}

func (m *mockStore) ListFindingEvidence(_ context.Context, _ int64) ([]EvidenceBinding, error) {
	return nil, nil
}

func (m *mockStore) ListFindingEvidenceByFinding(_ context.Context, _ []int64) (map[int64][]EvidenceBinding, error) {
	return nil, nil
}

func (m *mockStore) FindingEvidenceCount(_ context.Context, _ int64) (int, error) {
	return 0, nil
}

func (m *mockStore) EvidenceBindingFinding(_ context.Context, _ int64, _ string) (int64, error) {
	return 0, nil
}

func (m *mockStore) LiveFinding(_ context.Context, _, findingID int64) (int64, error) {
	return findingID, nil
}

func (m *mockStore) ListFindingTrafficByFinding(_ context.Context, _ []int64) (map[int64][]TrafficBinding, error) {
	return nil, nil
}
func (m *mockStore) DatabaseID(_ context.Context) (string, error) { return "", nil }

func (m *mockStore) CitedTraffic(_ context.Context) ([]string, error) {
	return nil, nil
}

func (m *mockStore) StartCommandCapture(_ context.Context, _ int64, _, _ string, _ []byte) (int64, error) {
	return 1, nil
}

func (m *mockStore) FinishCommandCapture(_ context.Context, _ int64, _, _ string, _ int64) error {
	return nil
}

func (m *mockStore) RecordAgentInput(_ context.Context, _ int64, _ []byte) error {
	return nil
}

func (m *mockStore) CommandCapture(_ context.Context, _ int64, _ string) (*CommandCapture, error) {
	return nil, nil
}

func (m *mockStore) EvidenceCaptureCommands(_ context.Context, _ []string) (map[string]string, error) {
	return nil, nil
}

func (m *mockStore) EachCaptureInput(_ context.Context, _ time.Time, _ func([]byte)) error {
	return nil
}

func (m *mockStore) CreateOOBToken(_ context.Context, taskID int64, subdomain, domain, label string, findingID int64) (*OOBToken, error) {
	return &OOBToken{ID: 1, TaskID: taskID, Subdomain: subdomain, Domain: domain, Label: label, FindingID: findingID}, nil
}

func (m *mockStore) ListOOBInteractions(_ context.Context, _ int64, _ OOBInteractionFilter) ([]OOBInteraction, error) {
	return nil, nil
}

func (m *mockStore) GetOOBInteraction(_ context.Context, _, _ int64) (*OOBInteraction, error) {
	return nil, nil
}

func (m *mockStore) OldestOOBToken(context.Context, int64, string) (time.Time, error) {
	return time.Time{}, nil
}

func (m *mockStore) DroppedOOBInteractions(context.Context, int64, string) ([]OOBDropped, error) {
	return nil, nil
}

func (m *mockStore) OOBHostMinted(_ context.Context, _ int64, _ string) (bool, error) {
	return false, nil
}

func (m *mockStore) BindFindingOOB(context.Context, int64, int64, int64, string, string) error {
	return nil
}
func (m *mockStore) FindingOOBCount(context.Context, int64) (int, error) { return 0, nil }
func (m *mockStore) ListFindingOOB(context.Context, int64, int64) ([]OOBBinding, error) {
	return nil, nil
}
func (m *mockStore) FindingTrafficCount(_ context.Context, _ int64) (int, error) {
	return 0, nil
}

func (m *mockStore) CompleteEngagement(_ context.Context, _ int64, _ string) error {
	return nil
}

func (m *mockStore) UpdateEngagement(_ context.Context, _ int64, _, _ *string) error {
	return nil
}

func (m *mockStore) DeleteEngagement(_ context.Context, _ int64) error {
	return nil
}

func (m *mockStore) EngagementActivity(_ context.Context, _ int64, _ int) ([]TimelineEntry, error) {
	return nil, nil
}

func (m *mockStore) LogActivity(_ context.Context, _ int64, _ ActivityEntry) (int64, error) {
	return 1, nil
}

func (m *mockStore) ListActivity(_ context.Context, _ int64, _ ActivityFilter) ([]Activity, error) {
	return nil, nil
}

func (m *mockStore) FindPotentialDuplicates(_ context.Context, _ int64, _, _ string, _ []int64) ([]Finding, error) {
	return nil, nil
}

func (m *mockStore) MergeFindings(_ context.Context, _, _ int64, _ []int64) (*MergedFinding, error) {
	return nil, nil
}

func (m *mockStore) DismissFinding(_ context.Context, _, _ int64, _ string) error {
	return nil
}

func (m *mockStore) ListCoverageGaps(_ context.Context, _ int64, _ int64) (*CoverageGaps, error) {
	return nil, nil
}

var _ Store = (*mockStore)(nil)

func TestRegistryLookup(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	reg.Register(Tool{
		Name: "alpha",
		Run: func(_ context.Context, _ json.RawMessage) (Result, error) {
			return Result{Content: "a"}, nil
		},
	})
	reg.Register(Tool{
		Name: "beta",
		Run: func(_ context.Context, _ json.RawMessage) (Result, error) {
			return Result{Content: "b"}, nil
		},
	})

	t.Run("found_alpha", func(t *testing.T) {
		tool, ok := reg.Lookup("alpha")
		if !ok {
			t.Fatal("expected alpha to be found")
		}
		if tool.Name != "alpha" {
			t.Fatalf("expected name alpha, got %s", tool.Name)
		}
	})

	t.Run("found_beta", func(t *testing.T) {
		tool, ok := reg.Lookup("beta")
		if !ok {
			t.Fatal("expected beta to be found")
		}
		if tool.Name != "beta" {
			t.Fatalf("expected name beta, got %s", tool.Name)
		}
	})

	t.Run("not_found_gamma", func(t *testing.T) {
		_, ok := reg.Lookup("gamma")
		if ok {
			t.Fatal("expected gamma to not be found")
		}
	})
}

func TestInsertAssetsToolSchema(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)

	tool, ok := reg.Lookup("insert_assets")
	if !ok {
		t.Fatal("insert_assets tool not found")
	}

	assets, ok := tool.Schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("schema properties missing or wrong type")
	}
	assetsProp, ok := assets["assets"].(map[string]any)
	if !ok {
		t.Fatal("assets property missing or wrong type")
	}
	if assetsProp["type"] != "array" {
		t.Fatalf("expected assets type=array, got %v", assetsProp["type"])
	}
}

func TestGraphOverviewToolCallsMock(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)

	tool, ok := reg.Lookup("graph_overview")
	if !ok {
		t.Fatal("graph_overview tool not found")
	}

	result, err := tool.Run(context.Background(), json.RawMessage("{}"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %s", result.Content)
	}
	if !strings.Contains(result.Content, `"facts"`) {
		t.Fatalf("expected content to contain facts, got: %s", result.Content)
	}
	if !strings.Contains(result.Content, `"findings_total"`) {
		t.Fatalf("expected content to contain findings_total, got: %s", result.Content)
	}
	if !strings.Contains(result.Content, `"data_note":"`+overviewDataNote+`"`) {
		t.Fatalf("expected content to carry the data note, got: %s", result.Content)
	}
	if !strings.Contains(overviewDataNote, "unrestored_target_changes") {
		t.Errorf("the note does not name unrestored_target_changes: %s", overviewDataNote)
	}
	if strings.Contains(result.Content, `"operating_mode"`) {
		t.Fatalf("expected no operating mode without Autonomous, got: %s", result.Content)
	}
}

// Not parallel: it sets the package-level Autonomous.
func TestGraphOverviewOperatingModeAutonomous(t *testing.T) {
	Autonomous = true
	t.Cleanup(func() { Autonomous = false })
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)
	tool, _ := reg.Lookup("graph_overview")
	result, err := tool.Run(context.Background(), json.RawMessage("{}"))
	if err != nil || result.IsError {
		t.Fatalf("graph_overview: %v %s", err, result.Content)
	}
	if !strings.HasPrefix(result.Content, `{"operating_mode":"`+overviewOperatingMode+`"`) {
		t.Fatalf("expected content to lead with the operating mode, got: %s", result.Content)
	}
}

func TestGraphOverviewSOWWarningApproaching(t *testing.T) {
	future := time.Now().Add(2 * time.Hour)
	EndTime = &future
	t.Cleanup(func() { EndTime = nil })
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)
	tool, _ := reg.Lookup("graph_overview")
	result, err := tool.Run(context.Background(), json.RawMessage("{}"))
	if err != nil || result.IsError {
		t.Fatalf("graph_overview: %v %s", err, result.Content)
	}
	if !strings.Contains(result.Content, `"time_remaining":"`) {
		t.Errorf("expected time_remaining in result: %s", result.Content)
	}
	if !strings.Contains(result.Content, `"end_time":"`) {
		t.Errorf("expected end_time in result: %s", result.Content)
	}
}

func TestGraphOverviewSOWWarningExpired(t *testing.T) {
	past := time.Now().Add(-1 * time.Hour)
	EndTime = &past
	t.Cleanup(func() { EndTime = nil })
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)
	tool, _ := reg.Lookup("graph_overview")
	result, err := tool.Run(context.Background(), json.RawMessage("{}"))
	if err != nil || result.IsError {
		t.Fatalf("graph_overview: %v %s", err, result.Content)
	}
	if !strings.Contains(result.Content, "SOW window has ended") {
		t.Errorf("expected SOW expired warning: %s", result.Content)
	}
}

func TestGraphOverviewNoSOWWarningWhenNotSet(t *testing.T) {
	EndTime = nil
	reg := NewRegistry()
	RegisterAll(reg, &mockStore{}, 1, 1)
	tool, _ := reg.Lookup("graph_overview")
	result, err := tool.Run(context.Background(), json.RawMessage("{}"))
	if err != nil || result.IsError {
		t.Fatalf("graph_overview: %v %s", err, result.Content)
	}
	if strings.Contains(result.Content, "end_time") {
		t.Errorf("unexpected end_time in result without EndTime set: %s", result.Content)
	}
	if strings.Contains(result.Content, "sow_warning") {
		t.Errorf("unexpected sow_warning in result without EndTime set: %s", result.Content)
	}
}

func (m *mockStore) GetWrapup(_ context.Context, _ int64) (*WrapupRows, error) {
	return &WrapupRows{Now: time.Now()}, nil
}

func (m *mockStore) SetWrapup(_ context.Context, _ int64, sig WrapupSignal) (*WrapupRows, error) {
	now := time.Now()
	rows, err := PlanWrapup(nil, sig, now)
	return &WrapupRows{Rows: rows, Now: now}, err
}
