package tools

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/report"
)

// Store is the interface tools use to access the data layer.
// Implemented by store.Store.
type Store interface {
	// Assets
	InsertAsset(ctx context.Context, taskID int64, item AssetInput) (int64, error)
	ListAssets(ctx context.Context, filter AssetFilter) ([]Asset, int, error)
	ListUntestedAssets(ctx context.Context, taskID int64, assetType string, limit, offset int) ([]Asset, int, error)
	CountAssetsByType(ctx context.Context, taskID int64) (map[string]int, error)

	// Companies
	ListCompanies(ctx context.Context, taskID int64) ([]Company, error)
	GetOrCreateCompany(ctx context.Context, name, logo string) (int64, error)
	AddCompanyScope(ctx context.Context, companyID int64, lines []string, reason string) (added, pending, invalid int, errors []string, err error)

	// Findings
	AddFinding(ctx context.Context, f FindingInput) (findingID, nodeID int64, err error)
	ListFindings(ctx context.Context, explorationID int64) ([]Finding, error)
	FindingExists(ctx context.Context, taskID, findingID int64) (bool, error)
	FindPotentialDuplicates(ctx context.Context, explorationID int64, vulnclass, severity string, assetIDs []int64) ([]Finding, error)
	MergeFindings(ctx context.Context, taskID, primaryID int64, secondaryIDs []int64) (*MergedFinding, error)
	DismissFinding(ctx context.Context, taskID, findingID int64, reason string) error

	// Exploration graph
	GraphOverview(ctx context.Context, explorationID int64) (*Overview, error)
	AddNode(ctx context.Context, explorationID int64, kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error)
	AddFact(ctx context.Context, explorationID, intentID int64, payload map[string]any, anchors []int64) (int64, error)
	UpdateNodeState(ctx context.Context, nodeID int64, state string) error
	ClaimIntent(ctx context.Context, explorationID, nodeID int64, owner string, lease time.Duration) (*IntentClaim, error)
	RenewIntentClaims(ctx context.Context, explorationID int64, nodeIDs []int64, holder string, lease time.Duration) error
	ListNodes(ctx context.Context, explorationID int64, kind string, limit int) ([]Node, error)
	ListFacts(ctx context.Context, explorationID int64, limit, offset int) ([]Node, int, error)
	NodeDetail(ctx context.Context, nodeID int64) (*Node, error)
	ExplorationNode(ctx context.Context, explorationID, nodeID int64) (*Node, error)
	AddEdge(ctx context.Context, from int64, rel string, to int64) error
	ProveGoal(ctx context.Context, explorationID, goalID, evidenceID int64) error
	Frontier(ctx context.Context, explorationID int64, limit int) ([]Node, error)
	CountFinishedIntents(ctx context.Context, explorationID int64) (int, error)
	CountOpenIntents(ctx context.Context, explorationID int64) (int, error)
	OriginFactID(ctx context.Context, explorationID int64) (int64, error)
	AddGoals(ctx context.Context, explorationID int64, goals []GoalInput, appendGoals bool) (*GoalsResult, error)
	AddIntents(ctx context.Context, explorationID int64, intents []IntentInput) (*IntentsResult, error)
	Edges(ctx context.Context, explorationID int64, limit int) ([]Edge, error)
	ListChanges(ctx context.Context, explorationID, taskID int64, after ChangeCursor, limit int) ([]Change, error)
	ListClaims(ctx context.Context, explorationID int64, owner string) ([]HeldClaim, error)
	IntentLeases(ctx context.Context, explorationID int64, intentIDs []int64, host string) ([]ClaimLease, error)
	Root(ctx context.Context, explorationID int64) (description, goal string, err error)
	AddConstraint(ctx context.Context, explorationID int64, kind, text, origin string) (int64, error)
	ListConstraints(ctx context.Context, explorationID int64) ([]Constraint, error)

	// Task scope
	AddTaskScope(ctx context.Context, taskID int64, kind, value, reason, source string) (pending bool, err error)
	// AddTaskScopes records the entries of one call, which take effect or wait
	// for approval together; the results are in the order of entries.
	AddTaskScopes(ctx context.Context, taskID int64, entries []ScopeInput, reason, source string) ([]ScopeResult, error)
	ListTaskScope(ctx context.Context, taskID int64) ([]int64, error)
	ListScopeRules(ctx context.Context, taskID int64) ([]ScopeRule, error)
	IsInScope(ctx context.Context, taskID int64, target string) (bool, string, string, error)
	CheckScope(ctx context.Context, taskID int64, targets []string) ([]ScopeCheck, error)
	ListScopeEntries(ctx context.Context, taskID int64) ([]ScopeEntry, error)
	ApproveScopeEntry(ctx context.Context, taskID int64, table string, id int64) error
	DeleteScopeEntry(ctx context.Context, taskID int64, table string, id int64) error

	// Credentials
	SaveCredential(ctx context.Context, taskID int64, cred CredentialInput) (int64, error)
	ListCredentials(ctx context.Context, taskID int64) ([]Credential, error)
	// CredentialPasswords returns the task's non-empty stored passwords that
	// read back as plaintext, and how many could not be decrypted.
	CredentialPasswords(ctx context.Context, taskID int64) (passwords []string, unreadable int, err error)

	// Coverage
	RecordCoverage(ctx context.Context, taskID int64, entry CoverageEntry) error
	ListCoverageGaps(ctx context.Context, taskID int64, explorationID int64) (*CoverageGaps, error)

	// Engagements
	CreateEngagement(ctx context.Context, goal, description string) (taskID int64, explorationID int64, err error)
	ListEngagements(ctx context.Context) ([]EngagementSummary, error)
	GetEngagement(ctx context.Context, id int64) (*EngagementDetail, error)

	// Finding-traffic bindings
	BindFindingTraffic(ctx context.Context, taskID, findingID int64, snapshotID, role, note string, position int) error
	ListFindingTraffic(ctx context.Context, findingID int64) ([]TrafficBinding, error)
	// ListFindingTrafficByFinding returns the bindings of each of findingIDs
	// in one query, keyed by finding id; a finding with none has no key.
	ListFindingTrafficByFinding(ctx context.Context, findingIDs []int64) (map[int64][]TrafficBinding, error)
	// CitedTraffic returns the id of every recorded exchange and raw TCP stream
	// that a finding, fact or other record in any engagement relies on. Whatever deletes
	// traffic must keep these.
	CitedTraffic(ctx context.Context) ([]string, error)
	// DatabaseID returns the random id of the database.
	DatabaseID(ctx context.Context) (string, error)
	FindingTrafficCount(ctx context.Context, findingID int64) (int, error)

	// Finding-evidence bindings: the output of a capture_command_output run
	// bound to a finding, so a session without the recording proxy can back
	// one. TaskFinding returns nil when taskID has no finding findingID, and
	// EvidenceBindingFinding returns the finding evidenceID is already bound
	// to in taskID, or 0.
	TaskFinding(ctx context.Context, taskID, findingID int64) (*TaskFinding, error)
	// LiveFinding returns the finding that holds findingID's evidence now,
	// following merged_into through a chain of merges, or 0 when taskID has
	// no finding findingID.
	LiveFinding(ctx context.Context, taskID, findingID int64) (int64, error)
	BindFindingEvidence(ctx context.Context, taskID, findingID int64, evidenceID, role string, position int) error
	ListFindingEvidence(ctx context.Context, findingID int64) ([]EvidenceBinding, error)
	// ListFindingEvidenceByFinding returns the bindings of each of findingIDs
	// in one query, keyed by finding id; a finding with none has no key.
	ListFindingEvidenceByFinding(ctx context.Context, findingIDs []int64) (map[int64][]EvidenceBinding, error)
	FindingEvidenceCount(ctx context.Context, findingID int64) (int, error)
	EvidenceBindingFinding(ctx context.Context, taskID int64, evidenceID string) (int64, error)

	// Agent inputs and command captures, so a fact can be verified against
	// what capture_command_output saved. StartCommandCapture records a
	// command before it runs and FinishCommandCapture the evidence it saved;
	// RecordAgentInput records other text the agent wrote (save_evidence
	// files, traffic_replay overrides). windows is what inputWindows makes of
	// the text. CommandCapture returns nil when taskID has no finished
	// capture of evidenceID. EachCaptureInput calls fn with the windows of
	// every command started and every input recorded up to until, in any
	// engagement, deleted ones included.
	StartCommandCapture(ctx context.Context, taskID int64, command, description string, windows []byte) (int64, error)
	FinishCommandCapture(ctx context.Context, id int64, evidenceID, sha256 string, outputOffset int64) error
	RecordAgentInput(ctx context.Context, taskID int64, windows []byte) error
	CommandCapture(ctx context.Context, taskID int64, evidenceID string) (*CommandCapture, error)
	// EvidenceCaptureCommands returns the command each of evidenceIDs was
	// captured from, for the ids a capture_command_output run saved.
	EvidenceCaptureCommands(ctx context.Context, evidenceIDs []string) (map[string]string, error)
	EachCaptureInput(ctx context.Context, until time.Time, fn func(windows []byte)) error

	// Out-of-band interactions. CreateOOBToken records a correlation subdomain
	// oob_url handed out and the interactsh domain it was minted under; a
	// nonzero findingID must name a live finding of taskID. ListOOBInteractions
	// leaves out headers and body; GetOOBInteraction returns them, or nil when
	// taskID has no interaction id. OOBHostMinted reports whether host is a full
	// name taskID minted, or a name under one, which the scope checks on
	// commands allow though it is not in scope.
	CreateOOBToken(ctx context.Context, taskID int64, subdomain, domain, label string, findingID int64) (*OOBToken, error)
	ListOOBInteractions(ctx context.Context, taskID int64, f OOBInteractionFilter) ([]OOBInteraction, error)
	GetOOBInteraction(ctx context.Context, taskID, id int64) (*OOBInteraction, error)
	OOBHostMinted(ctx context.Context, taskID int64, host string) (bool, error)
	// OldestOOBToken is when taskID minted subdomain, or its first subdomain
	// when that is empty, by this process's clock; zero when there is none.
	OldestOOBToken(ctx context.Context, taskID int64, subdomain string) (time.Time, error)
	// DroppedOOBInteractions is what the per-engagement cap deleted of the
	// callbacks to taskID's subdomains, or to subdomain when that is set.
	DroppedOOBInteractions(ctx context.Context, taskID int64, subdomain string) ([]OOBDropped, error)
	// BindFindingOOB binds taskID's callback interactionID to a live finding, or
	// changes the role and note it is bound with. It returns
	// ErrOOBInteractionNotFound when there is no such callback. A bound callback
	// is not pruned.
	BindFindingOOB(ctx context.Context, taskID, findingID, interactionID int64, role, note string) error
	FindingOOBCount(ctx context.Context, findingID int64) (int, error)
	// ListFindingOOB returns the callbacks bound to a finding of taskID,
	// without their headers and bodies.
	ListFindingOOB(ctx context.Context, taskID, findingID int64) ([]OOBBinding, error)

	// Engagement management
	CompleteEngagement(ctx context.Context, taskID int64, summary string) error
	UpdateEngagement(ctx context.Context, taskID int64, goal, description *string) error
	DeleteEngagement(ctx context.Context, taskID int64) error
	EngagementActivity(ctx context.Context, explorationID int64, limit int) ([]TimelineEntry, error)

	// Activity log
	LogActivity(ctx context.Context, explorationID int64, entry ActivityEntry) (int64, error)
	ListActivity(ctx context.Context, explorationID int64, filter ActivityFilter) ([]Activity, error)

	// Report
	ListFindingsForReport(ctx context.Context, explorationID int64) ([]ReportFinding, error)
	CoverageForReport(ctx context.Context, taskID int64) (*report.CoverageLedger, error)

	// Intent lifecycle
	UpdateNodeFields(ctx context.Context, explorationID, nodeID int64, state string, payloadMerge map[string]any) error
	ReopenNode(ctx context.Context, explorationID, nodeID int64, by, reason string) (*ReopenResult, error)
	// WaiveGoal is for the operator: no tool may call it.
	WaiveGoal(ctx context.Context, explorationID, goalID int64, by, reason string) error
	ConsumeHint(ctx context.Context, explorationID, nodeID int64, by, note string) error
	ReactivateHint(ctx context.Context, explorationID, nodeID int64, by, reason string) error
	ListHints(ctx context.Context, explorationID int64) ([]Hint, error)
	ReleaseIntent(ctx context.Context, explorationID, nodeID int64, holder, by, note string) error
	ReleaseHolderClaims(ctx context.Context, holder string) (int64, error)

	// Target change journal
	RecordTargetChange(ctx context.Context, explorationID int64, in TargetChangeInput) (*TargetChangeRecord, error)
	RecordTargetRestore(ctx context.Context, explorationID int64, changeIDs []int64, observed, restoredBy string) ([]TargetRestoreOutcome, error)
	ListTargetChanges(ctx context.Context, explorationID int64, unrestoredOnly bool) ([]TargetChange, error)
	AdoptTargetChanges(ctx context.Context, explorationID, intentID int64, holder string, changeIDs []int64) (*AdoptResult, error)

	// Wrap-up state: one row per window, read with the database clock.
	// SetWrapup applies a validated signal with PlanWrapup under the
	// exploration lock; callers go through SignalWrapup.
	GetWrapup(ctx context.Context, explorationID int64) (*WrapupRows, error)
	SetWrapup(ctx context.Context, explorationID int64, sig WrapupSignal) (*WrapupRows, error)

	// Export/Import
	ExportEngagementData(ctx context.Context, taskID int64) (*EngagementExport, error)
	ImportEngagementData(ctx context.Context, data *EngagementExport) (taskID int64, explorationID int64, err error)
}

// AssetInput is one item for asset insertion.
type AssetInput struct {
	Type string `json:"type"`

	// root_domain / subdomain
	Domain      string   `json:"domain,omitempty"`
	ICP         string   `json:"icp,omitempty"`
	RecordType  string   `json:"record_type,omitempty"`
	RecordValue []string `json:"record_value,omitempty"`

	// ip
	IP           string        `json:"ip,omitempty"`
	BoundDomains []string      `json:"bound_domains,omitempty"`
	OpenPorts    []PortService `json:"open_ports,omitempty"`

	// app
	AppName     string `json:"app_name,omitempty"`
	BundleID    string `json:"bundle_id,omitempty"`
	Category    string `json:"category,omitempty"`
	Description string `json:"description,omitempty"`
	AppICP      string `json:"app_icp,omitempty"`
	CompanyID   *int64 `json:"company_id,omitempty"`

	// service (http)
	URL           string           `json:"url,omitempty"`
	Technologies  []string         `json:"technologies,omitempty"`
	StatusCode    *int             `json:"status_code,omitempty"`
	ContentLength *int64           `json:"content_length,omitempty"`
	PageTitle     string           `json:"page_title,omitempty"`
	FaviconMMH3   string           `json:"favicon_mmh3,omitempty"`
	Auth          []map[string]any `json:"auth,omitempty"`
	ServiceName   string           `json:"service_name,omitempty"`
	ServiceIP     string           `json:"service_ip,omitempty"`

	// service (either)
	Software *Software `json:"software,omitempty"`

	// service (other)
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`

	// endpoint
	Method string           `json:"method,omitempty"`
	Params []map[string]any `json:"params,omitempty"`
}

// Software is the software a service runs. It is stored and replaced as one
// value, so a version never outlives the product it was detected with.
type Software struct {
	Product   string   `json:"product,omitempty"`
	Version   string   `json:"version,omitempty"`
	ExtraInfo string   `json:"extra_info,omitempty"`
	CPE       []string `json:"cpe,omitempty"`
}

// Clean returns s without surrounding spaces and empty CPE names, or nil if
// nothing is left.
func (s *Software) Clean() *Software {
	if s == nil {
		return nil
	}
	out := Software{
		Product:   strings.TrimSpace(s.Product),
		Version:   strings.TrimSpace(s.Version),
		ExtraInfo: strings.TrimSpace(s.ExtraInfo),
	}
	for _, c := range s.CPE {
		if c = strings.TrimSpace(c); c != "" {
			out.CPE = append(out.CPE, c)
		}
	}
	if out.Product == "" && out.Version == "" && out.ExtraInfo == "" && len(out.CPE) == 0 {
		return nil
	}
	return &out
}

// PortService is a port number and optional service name for an IP asset.
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// AssetFilter holds query parameters for listing assets.
type AssetFilter struct {
	TaskID int64   `json:"task_id,omitempty"`
	DSL    string  `json:"dsl,omitempty"`
	Type   string  `json:"type,omitempty"`
	ID     int64   `json:"id,omitempty"`
	IDs    []int64 `json:"ids,omitempty"`
	Limit  int     `json:"limit,omitempty"`
	Offset int     `json:"offset,omitempty"`
}

// Asset is a stored asset with its denormalized label and type-specific data.
type Asset struct {
	ID    int64          `json:"id"`
	Type  string         `json:"type"`
	Label string         `json:"label"`
	Data  map[string]any `json:"data,omitempty"`
}

// Company is a company with its scope rules and how many assets of the current
// engagement are attributed to it.
type Company struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	AssetCount int      `json:"asset_count"`
	Scope      []string `json:"scope"`
}

// ScopeRule is one scope entry: a domain, IP, CIDR, company, ICP or keyword.
type ScopeRule struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason,omitempty"`
}

// ScopeCheck is IsInScope's answer for one target.
type ScopeCheck struct {
	InScope bool
	Reason  string
	Rule    string
}

// ScopeInput is an entry to add to a task's scope.
type ScopeInput struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// ScopeResult is what became of a ScopeInput: the rule stored and whether it
// waits for approval, or why it was not stored. HeldByPolicy is set when it
// waits although the call was the first to give the task a host scope, because
// the server blocks targets that are not in scope.
type ScopeResult struct {
	Rule         string
	Pending      bool
	HeldByPolicy bool
	Err          error
}

// ScopeEntry is one row of a task's scope or of the scope of a company the
// task covers, as the operator reviews it. Table is "task" or "company".
type ScopeEntry struct {
	ID      int64  `json:"id"`
	Table   string `json:"table"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Company string `json:"company,omitempty"`
	Source  string `json:"source,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Pending bool   `json:"pending"`
	// WithCompany marks a pending company line that approving the company's
	// own entry enforces.
	WithCompany bool `json:"with_company,omitempty"`
	// AutoApproved marks an agent entry the auto-approve opt-in enforced
	// without the operator's approval.
	AutoApproved bool `json:"auto_approved,omitempty"`
	// Ignored is why scope checks skip this entry as too broad, for example
	// one stored before the breadth checks existed or brought in by an import.
	Ignored   string    `json:"ignored,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// FindingInput holds the parameters for creating a finding.
type FindingInput struct {
	TaskID        int64           `json:"task_id"`
	ExplorationID int64           `json:"exploration_id"`
	IntentID      int64           `json:"intent_id,omitempty"`
	VulnClass     string          `json:"vulnclass"`
	Name          string          `json:"name,omitempty"`
	Severity      string          `json:"severity"`
	Summary       string          `json:"summary"`
	Evidence      string          `json:"evidence,omitempty"`
	AssetIDs      []int64         `json:"asset_ids,omitempty"`
	Worker        string          `json:"worker,omitempty"`
	Location      FindingLocation `json:"location,omitzero"`
	// Fingerprint, when set, is stored with the finding, and AddFinding
	// returns a *DuplicateFindingError instead when a live finding of the
	// engagement already holds it.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Status is the finding's lifecycle status. Empty means pending, which is
	// what a finding someone reported is. A scanner import passes
	// FindingStatusLead, which prove_goal will not take as proof until
	// recorded traffic or bound captured output backs it.
	Status string `json:"status,omitempty"`
}

// FindingStatusLead marks a finding a scanner import created, rather than one
// an agent reported after reproducing it. It matches store.FindingStatusLead.
const FindingStatusLead = "lead"

// DuplicateFindingError is AddFinding refusing a finding whose fingerprint a
// live finding of the engagement already holds. Existing is that finding,
// with its name and the start of its evidence.
type DuplicateFindingError struct {
	Existing Finding
	Name     string
	Evidence string
}

func (e *DuplicateFindingError) Error() string {
	return fmt.Sprintf("finding %d already reports this issue", e.Existing.ID)
}

// Finding is a stored vulnerability finding.
type Finding struct {
	ID                 int64  `json:"id"`
	NodeID             int64  `json:"node_id,omitempty"`
	VulnClass          string `json:"vulnclass,omitempty"`
	Severity           string `json:"severity,omitempty"`
	Summary            string `json:"summary"`
	State              string `json:"state,omitempty"`
	Status             string `json:"status,omitempty"`
	MergedInto         int64  `json:"merged_into,omitempty"`
	Dismissed          bool   `json:"dismissed,omitempty"`
	DismissReason      string `json:"dismiss_reason,omitempty"`
	SupersededByReopen int64  `json:"superseded_by_reopen,omitempty"`

	Location FindingLocation `json:"location,omitzero"`
}

// MergedFinding is the result of merging multiple findings into one.
type MergedFinding struct {
	ID        int64   `json:"id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	Evidence  string  `json:"evidence"`
	AssetIDs  []int64 `json:"asset_ids"`
	Status    string  `json:"status"`
	// RequestedPrimaryID is set when the requested primary was already merged
	// and ID is the live finding it resolved to.
	RequestedPrimaryID int64            `json:"requested_primary_id,omitempty"`
	Skipped            []SkippedFinding `json:"skipped,omitempty"`
}

// SkippedFinding is a secondary that a merge left untouched.
type SkippedFinding struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason"`
}

// Overview is aggregated exploration state returned by GraphOverview.
type Overview struct {
	OperatingMode     string           `json:"operating_mode,omitempty"`
	Task              map[string]any   `json:"task,omitempty"`
	Goals             []map[string]any `json:"goals,omitempty"`
	Hints             []map[string]any `json:"hints,omitempty"`
	HintsActive       int              `json:"hints_active"`
	AgentHints        []map[string]any `json:"agent_hints,omitempty"`
	AgentHintsActive  int              `json:"agent_hints_active,omitempty"`
	OpenIntents       []map[string]any `json:"open_intents,omitempty"`
	RunningIntents    []map[string]any `json:"running_intents,omitempty"`
	RecentDone        []map[string]any `json:"recent_done_intents,omitempty"`
	DoneIntentsTotal  int              `json:"done_intents_total"`
	FrontierOpen      int              `json:"frontier_open"`
	FindingsTotal     int              `json:"findings_total"`
	FindingsDismissed int              `json:"findings_dismissed"`
	FindingsMerged    int              `json:"findings_merged"`
	FactsTotal        int              `json:"facts"`
	FindingList       []map[string]any `json:"finding_list,omitempty"`
	RecentFacts       []map[string]any `json:"recent_facts,omitempty"`
	Coverage          map[string]any   `json:"coverage,omitempty"`
	Credentials       []map[string]any `json:"task_credentials,omitempty"`
	ChangesCursor     string           `json:"changes_cursor,omitempty"`

	Wrapup     *WrapupView `json:"wrapup,omitempty"`
	LastWrapup *LastWrapup `json:"last_wrapup,omitempty"`

	EndTime       *time.Time `json:"end_time,omitempty"`
	TimeRemaining string     `json:"time_remaining,omitempty"`
	SOWWarning    string     `json:"sow_warning,omitempty"`

	UnrestoredTargetChanges []map[string]any `json:"unrestored_target_changes,omitempty"`
	UnownedTargetChanges    *UnownedWarning  `json:"unowned_target_changes,omitempty"`

	DataNote string `json:"data_note,omitempty"`
}

// Node is a vertex in the exploration graph (goal, hint, intent, fact, or finding).
type Node struct {
	ID      int64          `json:"id"`
	Kind    string         `json:"kind"`
	State   string         `json:"state"`
	Payload map[string]any `json:"payload,omitempty"`
	Origin  string         `json:"origin,omitempty"`
}

// Hint is a hint node as the web UI lists it. Expired is set from the
// database clock for an active hint whose expires_at has passed.
type Hint struct {
	Node
	Expired bool `json:"expired,omitempty"`
}

// ReopenResult reports what reopening an intent or goal changed: the goals
// that lost their only live proof and the yielded facts and findings marked
// superseded.
type ReopenResult struct {
	ID            int64   `json:"id"`
	Kind          string  `json:"kind"`
	ReopenedGoals []int64 `json:"reopened_goals,omitempty"`
	Superseded    []int64 `json:"superseded,omitempty"`
}

// ErrNodeNotFound means the node does not exist in the engagement.
var ErrNodeNotFound = errors.New("node not found")

// ErrOOBInteractionNotFound means the engagement has no such callback, or no
// longer.
var ErrOOBInteractionNotFound = errors.New("out-of-band interaction not found")

// ErrScopeEntryNotFound means the scope entry is not part of the task's
// scope or of the scope of a company the task names.
var ErrScopeEntryNotFound = errors.New("scope entry not found")

// ErrNotReopenable means the node is not a done or stopped intent or a met or waived goal.
var ErrNotReopenable = errors.New("only done or stopped intents and met or waived goals can be reopened")

// ErrNotWaivable means the node is not an open goal.
var ErrNotWaivable = errors.New("only open goals can be waived")

// ErrGoalWaived means the operator waived the goal, so nothing proves it.
var ErrGoalWaived = errors.New("the operator waived this goal")

// MaxOverviewHints is how many active hints graph_overview lists, oldest
// first (a reactivated hint counts from its reactivation); hints_active
// counts them all.
const MaxOverviewHints = 10

// ErrNotHint means the node is not a hint.
var ErrNotHint = errors.New("node is not a hint")

// ErrHintConsumed means the hint was already consumed.
var ErrHintConsumed = errors.New("hint is already consumed")

// ErrHintActive means the hint is active and not expired, so there is
// nothing to reactivate.
var ErrHintActive = errors.New("hint is active")

// ErrNotClaimHolder means release_intent was called by someone other than
// the intent's claim holder.
var ErrNotClaimHolder = errors.New("only the intent's claim holder can release it; if you claimed with an owner argument, pass the same owner")

// NodeFilter holds query parameters for listing exploration nodes.
type NodeFilter struct {
	Kind  string `json:"kind,omitempty"`
	State string `json:"state,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

// Edge is a directed relationship between two exploration nodes.
type Edge struct {
	From int64  `json:"from"`
	Rel  string `json:"rel"`
	To   int64  `json:"to"`
}

// Constraint is an operator-imposed restriction on exploration behavior.
type GoalInput struct {
	Text      string
	VulnClass string
}

type GoalRef struct {
	ID    int64  `json:"id"`
	Text  string `json:"text"`
	State string `json:"state,omitempty"`
}

type SkippedGoal struct {
	Text       string `json:"text"`
	Reason     string `json:"reason"`
	ExistingID int64  `json:"existing_id,omitempty"`
}

// GoalsResult reports what AddGoals did. Existing is set only when goals
// already existed and appendGoals was false, so nothing was added.
type GoalsResult struct {
	Created  []GoalRef     `json:"created"`
	Skipped  []SkippedGoal `json:"skipped,omitempty"`
	Existing []GoalRef     `json:"existing_goals,omitempty"`
}

const (
	maxListedGoals    = 10
	maxListedGoalText = 80
)

// GoalList names goals by id and shortened text for a message, at most
// maxListedGoals of them, then how many more.
func GoalList(goals []GoalRef) string {
	parts := make([]string, 0, min(len(goals), maxListedGoals)+1)
	for _, g := range goals[:min(len(goals), maxListedGoals)] {
		parts = append(parts, fmt.Sprintf("#%d %q", g.ID, firstLine(g.Text, maxListedGoalText)))
	}
	if len(goals) > maxListedGoals {
		parts = append(parts, fmt.Sprintf("and %d more", len(goals)-maxListedGoals))
	}
	return strings.Join(parts, ", ")
}

const (
	GoalSkipDuplicate  = "duplicate"
	GoalSkipAlreadySet = "goals_already_set"
)

// NormalizeGoalText is the key goals are deduplicated on: case, surrounding
// whitespace, internal whitespace runs and trailing periods are ignored.
func NormalizeGoalText(s string) string {
	return strings.TrimRight(strings.Join(strings.Fields(strings.ToLower(s)), " "), ".")
}

type IntentInput struct {
	Summary   string
	Priority  int
	AssetIDs  []int64
	ParentIDs []int64
}

type IntentRef struct {
	ID       int64  `json:"id"`
	Summary  string `json:"summary"`
	Priority int    `json:"priority"`
}

type SkippedIntent struct {
	Index      int    `json:"index"`
	Summary    string `json:"summary"`
	ExistingID int64  `json:"existing_id"`
	State      string `json:"existing_state"`
}

// IntentsResult reports what AddIntents did. IDs has one entry per input,
// 0 where the intent was skipped as a duplicate or failed (Errors, keyed by
// input index). Open lists the claimable intents that existed before the call
// and were not duplicates of it.
type IntentsResult struct {
	IDs     []int64
	Skipped []SkippedIntent
	Errors  map[int]string
	Open    []IntentRef
}

// IntentKey is what add_intent deduplicates on: the summary's words ignoring
// case, punctuation and spacing, plus the set of asset ids.
func IntentKey(summary string, assetIDs []int64) string {
	words := strings.FieldsFunc(strings.ToLower(summary), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	ids := slices.Compact(slices.Sorted(slices.Values(assetIDs)))
	return strings.Join(words, " ") + "|" + fmt.Sprint(ids)
}

type Constraint struct {
	ID     int64  `json:"id"`
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
}

// CredentialInput holds the parameters for saving a discovered credential.
type CredentialInput struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Source   string `json:"source,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Credential is a stored credential discovered during testing.
type Credential struct {
	ID       int64  `json:"id"`
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	// PasswordError says why a stored password could not be decrypted.
	PasswordError string `json:"password_error,omitempty"`
	Source        string `json:"source,omitempty"`
	Note          string `json:"note,omitempty"`
}

// CoverageEntry records one test-coverage data point against an attack surface and risk area.
type CoverageEntry struct {
	Surface  string `json:"surface"`
	RiskArea string `json:"risk_area"`
	Outcome  string `json:"outcome"`
	Evidence string `json:"evidence,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Worker   string `json:"worker,omitempty"`
	IntentID int64  `json:"intent_id,omitempty"`
}

// CoverageGapLimit is how many entries each list of CoverageGaps holds at
// most. Its Totals count all of them.
const CoverageGapLimit = 100

// CoverageGapTotals counts the entries of each list of CoverageGaps, those
// past CoverageGapLimit included.
type CoverageGapTotals struct {
	UntargetedAssets   int `json:"untargeted_assets"`
	UnresolvedIntents  int `json:"unresolved_intents"`
	UnprovenGoals      int `json:"unproven_goals"`
	UnenrichedServices int `json:"unenriched_services"`
}

// CoverageGaps summarizes what hasn't been tested or recorded in the engagement.
type CoverageGaps struct {
	Totals             CoverageGapTotals `json:"totals"`
	UntargetedAssets   []Asset           `json:"untargeted_assets"`
	UnresolvedIntents  []Node            `json:"unresolved_intents"`
	UnprovenGoals      []Node            `json:"unproven_goals"`
	UnenrichedServices []Asset           `json:"unenriched_services"`
}

// EngagementSummary is a lightweight view of an engagement for list endpoints.
type EngagementSummary struct {
	ID            int64  `json:"id"`
	Goal          string `json:"goal"`
	Description   string `json:"description"`
	Status        string `json:"status"`
	ExplorationID int64  `json:"exploration_id"`
	CreatedAt     string `json:"created_at"`
	NodeCount     int    `json:"node_count"`
	FindingCount  int    `json:"finding_count"`
	AssetCount    int    `json:"asset_count"`
	GoalsMet      bool   `json:"goals_met"`
}

// EngagementDetail is a full engagement including its description.
type EngagementDetail struct {
	EngagementSummary
	Description string `json:"description"`
}

// ReportFinding is a finding formatted for report generation.
type ReportFinding struct {
	ID        int64  `json:"id"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Status    string `json:"status"`

	SupersededByReopen int64 `json:"superseded_by_reopen,omitempty"`

	Location FindingLocation `json:"location,omitzero"`
}

// TrafficBinding links a finding to a captured exchange or raw TCP stream used
// as evidence.
type TrafficBinding struct {
	ID         int64  `json:"id"`
	FindingID  int64  `json:"finding_id"`
	SnapshotID string `json:"snapshot_id"`
	Role       string `json:"role"`
	Note       string `json:"note"`
	Position   int    `json:"position"`
}

// CommandCapture is a finished capture_command_output run as the server
// recorded it: the evidence file's SHA-256 and the byte offset where the
// command's own output starts, after the header the server writes.
type CommandCapture struct {
	ID           int64     `json:"id"`
	EvidenceID   string    `json:"evidence_id"`
	Command      string    `json:"command"`
	Description  string    `json:"description"`
	SHA256       string    `json:"sha256"`
	OutputOffset int64     `json:"output_offset"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
}

// TaskFinding is a finding of the active engagement: the task-scoped id the
// finding tools take, and the graph node that carries its payload and state.
type TaskFinding struct {
	ID         int64     `json:"id"`
	NodeID     int64     `json:"node_id"`
	Status     string    `json:"status"`
	Worker     string    `json:"worker"`
	CreatedAt  time.Time `json:"created_at"`
	Dismissed  bool      `json:"dismissed"`
	MergedInto int64     `json:"merged_into,omitempty"`
}

// OOBToken is a correlation subdomain oob_url handed out. FindingID is the
// finding the agent named when it asked for one, a hint only.
type OOBToken struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Subdomain string    `json:"subdomain"`
	Domain    string    `json:"domain,omitempty"`
	Label     string    `json:"label,omitempty"`
	FindingID int64     `json:"finding_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// OOBHeader is one header line of an HTTP callback, in the order it arrived.
type OOBHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OOBInteraction is one callback fetched from the interactsh server. TokenID is
// 0 when UniqueID names no subdomain oob_url handed out; Subdomain and Label
// are then empty. Protocol is the server's; every other string, the headers and
// the body were written by whoever sent the callback. BodySize is the body's
// length before it was cut down. FindingIDs are the findings it is bound to
// with bind_finding_oob, merged and dismissed ones included. Shortened is set
// on a callback that oob_interactions lists with some of its text cut off.
type OOBInteraction struct {
	ID            int64       `json:"id"`
	TokenID       int64       `json:"token_id,omitempty"`
	Subdomain     string      `json:"subdomain,omitempty"`
	Label         string      `json:"label,omitempty"`
	Protocol      string      `json:"protocol"`
	UniqueID      string      `json:"unique_id,omitempty"`
	FullID        string      `json:"full_id,omitempty"`
	SourceIP      string      `json:"source_ip,omitempty"`
	QueryName     string      `json:"query_name,omitempty"`
	DNSQType      string      `json:"dns_qtype,omitempty"`
	HTTPMethod    string      `json:"http_method,omitempty"`
	HTTPPath      string      `json:"http_path,omitempty"`
	Headers       []OOBHeader `json:"headers,omitempty"`
	Body          []byte      `json:"body,omitempty"`
	BodySize      int64       `json:"body_size,omitempty"`
	InScopeSource *bool       `json:"in_scope_source,omitempty"`
	FindingIDs    []int64     `json:"finding_ids,omitempty"`
	Shortened     bool        `json:"shortened,omitempty"`
	ReceivedAt    time.Time   `json:"received_at"`
	RecordedAt    time.Time   `json:"recorded_at"`
}

// OOBBinding is a callback bound to a finding with bind_finding_oob.
type OOBBinding struct {
	ID          int64          `json:"id"`
	FindingID   int64          `json:"finding_id"`
	Role        string         `json:"role"`
	Note        string         `json:"note"`
	Position    int            `json:"position"`
	Interaction OOBInteraction `json:"interaction"`
}

// OOBDropped is how many callbacks to Subdomain the per-engagement cap deleted.
type OOBDropped struct {
	Subdomain string
	Count     int64
	LastAt    time.Time
}

// OOBInteractionFilter narrows ListOOBInteractions. SinceID keeps only
// interactions with a larger id, so the last id read is the cursor for the
// next call. Subdomain keeps one token's interactions. Unmatched keeps only
// those tied to no token; the on-demand listener never stores such a callback
// (an unmatched one is dropped and alerted instead), so this is a store-level
// filter the oob_interactions tool does not expose. Limit defaults to 50 and
// is capped at 500.
type OOBInteractionFilter struct {
	SinceID   int64
	Subdomain string
	Protocol  string
	Unmatched bool
	Limit     int
}

// EvidenceAlreadyBoundError is what BindFindingEvidence returns when another
// finding already holds the capture: evidence ids are unique, so the database
// decides which bind wins rather than the check before it.
type EvidenceAlreadyBoundError struct {
	FindingID int64
}

func (e EvidenceAlreadyBoundError) Error() string {
	return fmt.Sprintf("evidence is already bound to finding %d", e.FindingID)
}

// FindingDismissedError is what a write to a finding returns when the finding
// was dismissed: the row is still there, but nothing recorded against it backs
// anything.
type FindingDismissedError struct {
	FindingID int64
}

func (e FindingDismissedError) Error() string {
	return fmt.Sprintf("finding %d is dismissed", e.FindingID)
}

// FindingMergedError is what a write to a finding returns when the finding was
// merged into another, and names the finding that holds its evidence now.
type FindingMergedError struct {
	FindingID  int64
	MergedInto int64
}

func (e FindingMergedError) Error() string {
	return fmt.Sprintf("finding %d was merged into finding %d", e.FindingID, e.MergedInto)
}

// EvidenceBinding is a capture_command_output run's output bound to a finding
// as its proof or verification.
type EvidenceBinding struct {
	ID         int64  `json:"id"`
	FindingID  int64  `json:"finding_id"`
	EvidenceID string `json:"evidence_id"`
	Role       string `json:"role"`
	Position   int    `json:"position"`
}

// ActivityEntry holds the parameters for logging an exploration activity event.
type ActivityEntry struct {
	NodeID  int64  `json:"node_id,omitempty"`
	Worker  string `json:"worker,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Tool    string `json:"tool,omitempty"`
	IsError bool   `json:"is_error,omitempty"`
	Summary string `json:"summary,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Activity is a stored exploration activity log entry.
type Activity struct {
	ID            int64  `json:"id"`
	ExplorationID int64  `json:"exploration_id"`
	NodeID        int64  `json:"node_id,omitempty"`
	Worker        string `json:"worker,omitempty"`
	Kind          string `json:"kind,omitempty"`
	Tool          string `json:"tool,omitempty"`
	IsError       bool   `json:"is_error,omitempty"`
	Summary       string `json:"summary,omitempty"`
	Detail        string `json:"detail,omitempty"`
	CreatedAt     string `json:"created_at"`
}

// ActivityFilter holds query parameters for listing activity entries.
type ActivityFilter struct {
	NodeID int64  `json:"node_id,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Since  string `json:"since,omitempty"`
}

// EngagementExport is a serializable snapshot of an engagement for export and import.
type EngagementExport struct {
	Version     int              `json:"version"`
	ExportedAt  string           `json:"exported_at"`
	Goal        string           `json:"goal"`
	Description string           `json:"description"`
	Nodes       []map[string]any `json:"nodes"`
	Edges       []map[string]any `json:"edges"`
	Constraints []map[string]any `json:"constraints"`
	Assets      []map[string]any `json:"assets"`
	Findings    []map[string]any `json:"findings"`
	Credentials []map[string]any `json:"credentials"`
	Coverage    []map[string]any `json:"coverage"`
	Scope       []map[string]any `json:"scope"`

	CompanyID     int64            `json:"company_id,omitempty"`
	Companies     []map[string]any `json:"companies,omitempty"`
	TargetChanges []map[string]any `json:"target_changes,omitempty"`
	// CommandCaptures lists finished capture_command_output metadata so a
	// reviewer can trace a fact's verified_evidence_id back to its command and
	// evidence hash. Import ignores it rather than trusting bundle rows in the
	// server's command_captures store.
	CommandCaptures []map[string]any `json:"command_captures,omitempty"`
}

// TimelineEntry is one row in the engagement activity timeline.
type TimelineEntry struct {
	Timestamp string `json:"timestamp"`
	Kind      string `json:"kind"`
	Summary   string `json:"summary"`
}

const (
	KindGoal    = "goal"
	KindHint    = "hint"
	KindIntent  = "intent"
	KindFact    = "fact"
	KindFinding = "finding"

	// StateGoalWaived is the state of a goal the operator waived.
	StateGoalWaived = "abandoned"

	StateHintActive   = "active"
	StateHintConsumed = "consumed"

	// OriginWebUI marks hints the operator added through the web UI, the only
	// hints graph_overview presents as operator direction.
	OriginWebUI = "web-ui"
	OriginAgent = "agent"

	RelDerivedFrom = "derived_from"
	RelYields      = "yields"
	RelSpawns      = "spawns"
	RelProves      = "proves"
)
