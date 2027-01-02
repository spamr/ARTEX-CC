package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	interceptRulesPath = "intercept_rules.json"
	seedsPath          = "intercept_seeds.json"
	approvalsPath      = "approvals.json"
	approvalsTopic     = "approvals"
)

var interceptMu sync.Mutex

type InterceptRule struct {
	ID          string    `json:"id"`
	Pattern     string    `json:"pattern"`
	Scope       string    `json:"scope"`
	Action      string    `json:"action"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type ruleInput struct {
	Pattern     *string `json:"pattern"`
	Scope       *string `json:"scope"`
	Action      *string `json:"action"`
	Description *string `json:"description"`
	Enabled     *bool   `json:"enabled"`
}

type Approval struct {
	ID             string          `json:"id"`
	ConversationID string          `json:"conversation_id"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	RuleID         string          `json:"rule_id"`
	Risk           *RiskReport     `json:"risk,omitempty"`
	Dir            string          `json:"dir,omitempty"`
	Files          []ApprovalFile  `json:"files,omitempty"`
	Notes          []string        `json:"files_notes,omitempty"`
	Unread         []string        `json:"files_unread,omitempty"`
	SameName       bool            `json:"files_same_name,omitempty"`
	Status         string          `json:"status"`
	DecidedBy      string          `json:"decided_by"`
	DecidedAt      string          `json:"decided_at"`
	CreatedAt      time.Time       `json:"created_at"`
	ExpiresAt      time.Time       `json:"expires_at,omitzero"`
	// ExpiresInMS is the wait left when the list was read, on the monotonic
	// clock the wait's timer uses, so a client can count it down whatever
	// either side's wall clock says.
	ExpiresInMS *int64 `json:"expires_in_ms,omitempty"`
}

func (a *API) registerInterceptRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/intercept/rules", a.handleListRules)
	mux.HandleFunc("POST /api/intercept/rules", a.handleCreateRule)
	mux.HandleFunc("PATCH /api/intercept/rules/{id}", a.handleUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", a.handleDeleteRule)
	mux.HandleFunc("GET /api/approvals", a.handleListApprovals)
	mux.HandleFunc("GET /api/approvals/count", a.handleCountApprovals)
	mux.HandleFunc("GET /api/approvals/{id}/files", a.handleApprovalFiles)
	mux.HandleFunc("POST /api/approvals/{id}/decide", a.handleDecideApproval)
}

func newInterceptID(prefix string) string {
	b := make([]byte, 6)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

var highRiskSeed = InterceptRule{Pattern: riskHigh, Scope: "risk", Action: "ask", Description: "Require approval for high-risk shell commands"}

// untrustedCodeSeed asks before the signals that alone only reach medium
// risk but run code a target supplied: loading its data or its packages.
var untrustedCodeSeed = InterceptRule{
	Pattern:     "deserialization,unsafe-yaml,pip-index,npm-registry,pythonpath,sys-path,python-startup,nuclei-code,nuclei-remote-templates",
	Scope:       "signal",
	Action:      "ask",
	Description: "Require approval for shell commands that load untrusted code or data",
}

// seedMigrations names the seed rules added after the first seed, each
// added once to an existing rule file and recorded in seedsPath, so a rule
// the operator deletes stays deleted.
var seedMigrations = []struct {
	name string
	rule InterceptRule
}{
	{"untrusted-code-ask", untrustedCodeSeed},
}

type appliedSeeds struct {
	Applied []string `json:"applied"`
}

// isOldBashSeed matches the seed rule from before rules were enforced, which
// would have made every shell command wait for approval.
func isOldBashSeed(r InterceptRule) bool {
	return r.Pattern == "Bash" && r.Scope == "tool_name" && r.Action == "ask" && r.Description == "Require approval for shell commands"
}

func seedRules() []InterceptRule {
	now := time.Now().UTC()
	seeds := []InterceptRule{
		highRiskSeed,
		untrustedCodeSeed,
		{Pattern: "mcp__artex__dismiss_finding", Scope: "tool_name", Action: "deny", Description: "Block auto-dismissing findings"},
		{Pattern: "mcp__artex__*", Scope: "tool_name", Action: "allow", Description: "Allow all ARTEX tools by default"},
	}
	for i := range seeds {
		seeds[i].ID = newInterceptID("r")
		seeds[i].Enabled = true
		seeds[i].CreatedAt = now.Add(time.Duration(i) * time.Millisecond)
	}
	return seeds
}

func (a *API) loadRules() ([]InterceptRule, error) {
	var rules []InterceptRule
	err := a.files.ReadJSON(interceptRulesPath, &rules)
	if errors.Is(err, os.ErrNotExist) {
		rules = seedRules()
		if err := a.files.WriteJSON(interceptRulesPath, rules); err != nil {
			return nil, &stateFileError{interceptRulesPath, "write", err}
		}
		var seeds appliedSeeds
		for _, m := range seedMigrations {
			seeds.Applied = append(seeds.Applied, m.name)
		}
		a.writeSeeds(seeds)
		return rules, nil
	}
	if err != nil {
		return nil, &stateFileError{interceptRulesPath, "read", err}
	}
	if rules == nil {
		rules = []InterceptRule{}
	}
	migrated := false
	for i, r := range rules {
		if isOldBashSeed(r) {
			rules[i].Pattern, rules[i].Scope, rules[i].Description = highRiskSeed.Pattern, highRiskSeed.Scope, highRiskSeed.Description
			migrated = true
		}
	}
	var seeds appliedSeeds
	seeded, skip := false, false
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch err := a.files.ReadJSON(seedsPath, &seeds); {
	case err == nil || errors.Is(err, os.ErrNotExist):
		a.seedReadLog.clear()
	case errors.As(err, &syntaxErr) || errors.As(err, &typeErr):
		// Failing here would block every chat tool call, and starting from an
		// empty record could bring back a seed the operator deleted, so a
		// record that reads but does not parse counts as every seed applied.
		a.seedReadLog.error("intercept: corrupt seed record, treating every seed rule as applied and rewriting it", err)
		seeds.Applied = nil
		for _, m := range seedMigrations {
			seeds.Applied = append(seeds.Applied, m.name)
		}
		seeded = true
	default:
		// A read error may pass, so leave the record as it is and try again
		// on the next load.
		a.seedReadLog.error("intercept: cannot read the seed record; seed rules are not added until it can be read", err)
		skip = true
	}
	for _, m := range seedMigrations {
		if skip {
			break
		}
		if slices.Contains(seeds.Applied, m.name) {
			continue
		}
		seeds.Applied = append(seeds.Applied, m.name)
		seeded = true
		if slices.ContainsFunc(rules, func(r InterceptRule) bool {
			return r.Pattern == m.rule.Pattern && r.Scope == m.rule.Scope && r.Action == m.rule.Action
		}) {
			continue
		}
		r := m.rule
		r.ID, r.Enabled, r.CreatedAt = newInterceptID("r"), true, time.Now().UTC()
		rules = append(rules, r)
		migrated = true
	}
	if migrated {
		if err := a.files.WriteJSON(interceptRulesPath, rules); err != nil {
			return nil, &stateFileError{interceptRulesPath, "write", err}
		}
	}
	if seeded {
		a.writeSeeds(seeds)
	}
	return rules, nil
}

func (a *API) writeSeeds(seeds appliedSeeds) {
	if err := a.files.WriteJSON(seedsPath, seeds); err != nil {
		a.seedWriteLog.error("intercept: cannot record applied seed rules; a seed rule deleted later may come back", err)
		return
	}
	a.seedWriteLog.clear()
}

// seedLog logs a problem with the seed record once while it lasts: every
// load retries, and the same message and error again logs nothing, but a
// different one logs again, as does the same one after clear, which a
// clean read calls for the read log and only a successful write for the
// write log, so a load that writes nothing does not end a write problem.
type seedLog struct {
	mu   sync.Mutex
	last string
}

func (l *seedLog) error(msg string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if key := msg + "\x00" + err.Error(); key != l.last {
		l.last = key
		slog.Error(msg, "file", seedsPath, "err", err)
	}
}

func (l *seedLog) clear() {
	l.mu.Lock()
	l.last = ""
	l.mu.Unlock()
}

func (a *API) handleListRules(w http.ResponseWriter, r *http.Request) {
	interceptMu.Lock()
	defer interceptMu.Unlock()
	rules, err := a.loadRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func applyRuleInput(w http.ResponseWriter, rule *InterceptRule, in ruleInput) bool {
	if in.Pattern != nil {
		rule.Pattern = strings.TrimSpace(*in.Pattern)
		if rule.Pattern == "" {
			writeError(w, http.StatusBadRequest, "pattern must not be empty")
			return false
		}
	}
	if in.Scope != nil {
		if *in.Scope != "tool_name" && *in.Scope != "input" && *in.Scope != "risk" && *in.Scope != "signal" {
			writeError(w, http.StatusBadRequest, "scope must be tool_name, input, risk or signal")
			return false
		}
		rule.Scope = *in.Scope
	}
	if in.Action != nil {
		if *in.Action != "allow" && *in.Action != "ask" && *in.Action != "deny" {
			writeError(w, http.StatusBadRequest, "action must be allow, ask, or deny")
			return false
		}
		rule.Action = *in.Action
	}
	if in.Description != nil {
		rule.Description = *in.Description
	}
	if in.Enabled != nil {
		rule.Enabled = *in.Enabled
	}
	switch rule.Scope {
	case "risk":
		if rule.Pattern != "" && riskRank(rule.Pattern) == 0 && rule.Pattern != riskLow {
			writeError(w, http.StatusBadRequest, "a risk rule's pattern must be low, medium or high")
			return false
		}
	case "signal":
		for name := range strings.SplitSeq(rule.Pattern, ",") {
			if !isRiskSignal(strings.TrimSpace(name)) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown risk signal %q", strings.TrimSpace(name)))
				return false
			}
		}
	case "tool_name":
		if _, err := path.Match(rule.Pattern, ""); err != nil {
			writeError(w, http.StatusBadRequest, "invalid tool name pattern: "+err.Error())
			return false
		}
	}
	return true
}

func (a *API) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var in ruleInput
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rule := InterceptRule{ID: newInterceptID("r"), Scope: "tool_name", Enabled: true, CreatedAt: time.Now().UTC()}
	if !applyRuleInput(w, &rule, in) {
		return
	}
	if rule.Pattern == "" || rule.Action == "" {
		writeError(w, http.StatusBadRequest, "pattern and action are required")
		return
	}
	interceptMu.Lock()
	defer interceptMu.Unlock()
	rules, err := a.loadRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rules = append(rules, rule)
	if err := a.files.WriteJSON(interceptRulesPath, rules); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (a *API) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	var in ruleInput
	if err := decodeBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	interceptMu.Lock()
	defer interceptMu.Unlock()
	rules, err := a.loadRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range rules {
		if rules[i].ID != id {
			continue
		}
		if !applyRuleInput(w, &rules[i], in) {
			return
		}
		if err := a.files.WriteJSON(interceptRulesPath, rules); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rules[i])
		return
	}
	writeError(w, http.StatusNotFound, "rule not found")
}

func (a *API) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	interceptMu.Lock()
	defer interceptMu.Unlock()
	rules, err := a.loadRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range rules {
		if rules[i].ID != id {
			continue
		}
		rules = append(rules[:i], rules[i+1:]...)
		if err := a.files.WriteJSON(interceptRulesPath, rules); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeError(w, http.StatusNotFound, "rule not found")
}

func (a *API) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	interceptMu.Lock()
	defer interceptMu.Unlock()
	list, err := a.loadApprovals()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range list {
		if list[i].Status != "pending" {
			continue
		}
		deadline, waiting := a.approvals.deadline(list[i].ID)
		if !waiting {
			list[i].Status = "expired"
			continue
		}
		left := max(0, time.Until(deadline).Milliseconds())
		list[i].ExpiresInMS = &left
	}
	if status := r.URL.Query().Get("status"); status != "" {
		filtered := []Approval{}
		for _, ap := range list {
			if ap.Status == status {
				filtered = append(filtered, ap)
			}
		}
		list = filtered
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) handleCountApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]int{"pending": a.approvals.count()})
}

func (a *API) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var status string
	switch body.Action {
	case "approve":
		status = "approved"
	case "deny":
		status = "denied"
	default:
		writeError(w, http.StatusBadRequest, "action must be approve or deny")
		return
	}
	id := r.PathValue("id")
	interceptMu.Lock()
	defer interceptMu.Unlock()
	list, err := a.loadApprovals()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	byID := func(ap Approval) bool { return ap.ID == id }
	if i := slices.IndexFunc(list, byID); i >= 0 {
		if list[i].Status != "pending" {
			writeError(w, http.StatusConflict, "approval already decided")
			return
		}
		if !a.approvals.waiting(id) {
			writeError(w, http.StatusConflict, "the tool call is no longer waiting for this approval")
			return
		}
		list[i].Status = status
		list[i].DecidedBy = "web-ui"
		list[i].DecidedAt = time.Now().UTC().Format(time.RFC3339)
		if err := a.saveApprovals(list); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if payload, err := json.Marshal(list[i]); err == nil {
			a.hub.Publish(approvalsTopic, payload)
		}
		call := a.approvals.call(id)
		a.approvals.notify(id, status)
		if call != nil {
			// The call may still be refused, which it records before it ends.
			interceptMu.Unlock()
			<-call.ended
			interceptMu.Lock()
			if list, err = a.loadApprovals(); err == nil {
				i = slices.IndexFunc(list, byID)
			}
			if err != nil || i < 0 {
				writeError(w, http.StatusInternalServerError, "the decision was recorded, but its outcome could not be read")
				return
			}
		}
		writeJSON(w, http.StatusOK, list[i])
		return
	}
	writeError(w, http.StatusNotFound, "approval not found")
}
