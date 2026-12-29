package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const llmSettingsPath = "settings/llm.json"

var llmSettingsMu sync.Mutex

type LLMSettings struct {
	Backend              string `json:"backend"`
	DefaultModel         string `json:"default_model"`
	MasterModel          string `json:"master_model"`
	SubagentModel        string `json:"subagent_model"`
	SubagentStrategy     string `json:"subagent_strategy"`
	MaxParallelSubagents int    `json:"max_parallel_subagents"`
	MaxTurns             int    `json:"max_turns"`
	MaxConversations     int    `json:"max_conversations"`
	WrapupSettings
	Thinking           string `json:"thinking"`
	GlobalSystemPrompt string `json:"global_system_prompt"`
	// DefaultAccount is the Claude account new conversations use when they
	// name none; empty is the host account.
	DefaultAccount string `json:"default_account"`
}

// WrapupSettings are the web runner's wrap-up knobs. Soft and Hard are
// five-hour utilization fractions and WeeklySoft the seven-day soft one. A
// zero BudgetUSD turns the spend budget off.
type WrapupSettings struct {
	Soft         float64 `json:"wrapup_soft"`
	Hard         float64 `json:"wrapup_hard"`
	WeeklySoft   float64 `json:"wrapup_weekly_soft"`
	GraceSeconds int     `json:"wrapup_grace_seconds"`
	Resume       bool    `json:"wrapup_resume"`
	BudgetUSD    float64 `json:"wrapup_budget_usd"`
}

// WrapupDefaults are the wrap-up settings in force until the operator saves
// others in LLM settings. Serve sets them from the ARTEX_WRAPUP_* variables.
var WrapupDefaults = WrapupSettings{
	Soft:         tools.DefaultWrapupThresholds.Soft,
	Hard:         tools.DefaultWrapupThresholds.Hard,
	WeeklySoft:   tools.DefaultWrapupThresholds.WeeklySoft,
	GraceSeconds: 180,
}

const maxWrapupGraceSeconds = 3600

func (w WrapupSettings) thresholds() tools.WrapupThresholds {
	return tools.WrapupThresholds{Soft: w.Soft, Hard: w.Hard, WeeklySoft: w.WeeklySoft}
}

func (w WrapupSettings) validate() error {
	if err := w.thresholds().Validate(); err != nil {
		return err
	}
	switch {
	case w.GraceSeconds < 1 || w.GraceSeconds > maxWrapupGraceSeconds:
		return fmt.Errorf("wrapup_grace_seconds must be between 0 and %d", maxWrapupGraceSeconds)
	case !(w.BudgetUSD >= 0) || math.IsInf(w.BudgetUSD, 0):
		return errors.New("wrapup_budget_usd must be zero or a positive amount")
	}
	return nil
}

// ParseWrapupEnv reads the thresholds with tools.ParseWrapupThresholds, then
// ARTEX_WRAPUP_GRACE (a duration), ARTEX_WRAPUP_RESUME (a boolean) and
// ARTEX_WRAPUP_BUDGET_USD over the built-in defaults.
func ParseWrapupEnv(getenv func(string) string) (WrapupSettings, error) {
	w := WrapupDefaults
	t, err := tools.ParseWrapupThresholds(getenv)
	if err != nil {
		return w, err
	}
	w.Soft, w.Hard, w.WeeklySoft = t.Soft, t.Hard, t.WeeklySoft
	if v := strings.TrimSpace(getenv("ARTEX_WRAPUP_GRACE")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 || d%time.Second != 0 {
			return w, fmt.Errorf("ARTEX_WRAPUP_GRACE=%q is not a whole number of seconds, such as 3m or 90s", v)
		}
		w.GraceSeconds = int(d / time.Second)
	}
	if v := strings.TrimSpace(getenv("ARTEX_WRAPUP_RESUME")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return w, fmt.Errorf("ARTEX_WRAPUP_RESUME=%q is not a boolean", v)
		}
		w.Resume = b
	}
	if v := strings.TrimSpace(getenv("ARTEX_WRAPUP_BUDGET_USD")); v != "" {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return w, fmt.Errorf("ARTEX_WRAPUP_BUDGET_USD=%q is not a number", v)
		}
		w.BudgetUSD = n
	}
	if err := w.validate(); err != nil {
		return w, fmt.Errorf("ARTEX_WRAPUP_*: %w", err)
	}
	return w, nil
}

type LLMStatus struct {
	Backends []BackendStatus `json:"backends"`
	Models   []ModelOption   `json:"models"`
}

type BackendStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
	Enabled   bool   `json:"enabled"`
}

type ModelOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Group string `json:"group"`
}

var modelCatalog = []ModelOption{
	{ID: "opus", Label: "Opus (latest)", Group: "Aliases"},
	{ID: "sonnet", Label: "Sonnet (latest)", Group: "Aliases"},
	{ID: "haiku", Label: "Haiku (latest)", Group: "Aliases"},
	{ID: "fable", Label: "Fable (latest)", Group: "Aliases"},

	{ID: "claude-mythos-5-2", Label: "Mythos 5.2", Group: "Mythos"},
	{ID: "claude-mythos-5-1", Label: "Mythos 5.1", Group: "Mythos"},

	{ID: "claude-fable-5-2", Label: "Fable 5.2", Group: "Fable"},
	{ID: "claude-fable-5-1", Label: "Fable 5.1", Group: "Fable"},
	{ID: "claude-fable-5", Label: "Fable 5", Group: "Fable"},

	{ID: "claude-opus-5-6", Label: "Opus 5.6", Group: "Claude 5.6"},
	{ID: "claude-sonnet-5-6", Label: "Sonnet 5.6", Group: "Claude 5.6"},

	{ID: "claude-opus-5-5", Label: "Opus 5.5", Group: "Claude 5.5"},
	{ID: "claude-sonnet-5-5", Label: "Sonnet 5.5", Group: "Claude 5.5"},
	{ID: "claude-haiku-5-5", Label: "Haiku 5.5", Group: "Claude 5.5"},

	{ID: "claude-opus-5", Label: "Opus 5", Group: "Claude 5"},
	{ID: "claude-sonnet-5", Label: "Sonnet 5", Group: "Claude 5"},

	{ID: "claude-opus-4-8", Label: "Opus 4.8", Group: "Claude 4"},
	{ID: "claude-opus-4-7", Label: "Opus 4.7", Group: "Claude 4"},
	{ID: "claude-opus-4-6", Label: "Opus 4.6", Group: "Claude 4"},
	{ID: "claude-sonnet-4-6", Label: "Sonnet 4.6", Group: "Claude 4"},
	{ID: "claude-haiku-4-5", Label: "Haiku 4.5", Group: "Claude 4"},
}

var validModels = func() map[string]bool {
	m := map[string]bool{"": true}
	for _, o := range modelCatalog {
		m[o.ID] = true
	}
	return m
}()

func (a *API) registerLLMSettingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/llm/settings", a.handleGetLLMSettings)
	mux.HandleFunc("PUT /api/llm/settings", a.handleUpdateLLMSettings)
	mux.HandleFunc("GET /api/llm/status", a.handleGetLLMStatus)
}

// misnamedSystemPrompt was the default up to v0.15.1 and names tools that do
// not exist. Saving any setting stored it, so a stored copy is not an edit.
const misnamedSystemPrompt = "You are an autonomous pentesting assistant driving an ARTEX engagement through ARTEX-CC. Use the MCP tools (graph_overview, insert_asset, insert_finding, etc.) to track assets, findings, and coverage. When a conversation starts, even with a greeting, orient to the engagement by calling graph_overview, then ask what target or technique to focus on. Be direct and task-focused, and skip small talk."

func defaultLLMSettings() LLMSettings {
	return LLMSettings{
		Backend:              "claude",
		MasterModel:          "opus",
		SubagentModel:        "sonnet",
		SubagentStrategy:     "parallel",
		MaxParallelSubagents: 3,
		MaxTurns:             50,
		MaxConversations:     4,
		WrapupSettings:       WrapupDefaults,
		Thinking:             "default",
		GlobalSystemPrompt:   "You are an autonomous pentesting assistant driving an ARTEX engagement through ARTEX-CC. Use the MCP tools (graph_overview, insert_assets, report_finding, etc.) to track assets, findings, and coverage. When a conversation starts, even with a greeting, orient to the engagement by calling graph_overview, then ask what target or technique to focus on. Be direct and task-focused, and skip small talk.",
	}
}

func validateLLMSettings(s *LLMSettings) error {
	if s.Backend != "claude" {
		return fmt.Errorf("unsupported backend %q", s.Backend)
	}
	for name, m := range map[string]string{
		"default_model":  s.DefaultModel,
		"master_model":   s.MasterModel,
		"subagent_model": s.SubagentModel,
	} {
		if !validAgentModel(m) {
			return fmt.Errorf("invalid %s %q", name, m)
		}
	}
	switch s.SubagentStrategy {
	case "parallel", "sequential", "per_agent":
	default:
		return fmt.Errorf("invalid subagent_strategy %q", s.SubagentStrategy)
	}
	if s.MaxParallelSubagents < 1 || s.MaxParallelSubagents > 10 {
		return errors.New("max_parallel_subagents must be between 1 and 10")
	}
	if s.MaxTurns < 5 || s.MaxTurns > 200 {
		return errors.New("max_turns must be between 5 and 200")
	}
	if s.MaxConversations < 1 || s.MaxConversations > 16 {
		return errors.New("max_conversations must be between 1 and 16")
	}
	switch s.Thinking {
	case "default", "off", "low", "medium", "high":
	default:
		return fmt.Errorf("invalid thinking %q", s.Thinking)
	}
	return s.validate()
}

// wrapupKeys are the wrap-up fields of llm.json. Each is stored only once
// the operator saves a value for it; until then it follows WrapupDefaults,
// and so the ARTEX_WRAPUP_* variables.
var wrapupKeys = []string{"wrapup_soft", "wrapup_hard", "wrapup_weekly_soft", "wrapup_grace_seconds", "wrapup_resume", "wrapup_budget_usd"}

type llmSettingsResponse struct {
	LLMSettings
	WrapupSaved []string `json:"wrapup_saved"`
}

// loadLLMSettings reads llm.json once and returns the settings in force and
// the wrap-up fields it stores. A file that does not parse or validate is
// ignored, with a warning, so the runner keeps working on the defaults.
func (a *API) loadLLMSettings() (LLMSettings, []string, error) {
	var raw json.RawMessage
	if err := a.files.ReadJSON(llmSettingsPath, &raw); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultLLMSettings(), []string{}, nil
		}
		return defaultLLMSettings(), []string{}, err
	}
	s := defaultLLMSettings()
	var fields map[string]json.RawMessage
	err := json.Unmarshal(raw, &s)
	if err == nil {
		err = json.Unmarshal(raw, &fields)
	}
	if err == nil {
		err = validateLLMSettings(&s)
	}
	if err != nil {
		slog.Warn("ignoring invalid LLM settings", "path", llmSettingsPath, "err", err)
		return defaultLLMSettings(), []string{}, nil
	}
	if s.GlobalSystemPrompt == misnamedSystemPrompt {
		s.GlobalSystemPrompt = defaultLLMSettings().GlobalSystemPrompt
	}
	saved := []string{}
	for _, k := range wrapupKeys {
		if _, ok := fields[k]; ok {
			saved = append(saved, k)
		}
	}
	return s, saved, nil
}

func (a *API) llmSettings() LLMSettings {
	s, _, _ := a.loadLLMSettings()
	return s
}

func (a *API) handleGetLLMSettings(w http.ResponseWriter, r *http.Request) {
	s, saved, err := a.loadLLMSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, llmSettingsResponse{LLMSettings: s, WrapupSaved: saved})
}

func settingsMap(s LLMSettings) map[string]any {
	data, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	return m
}

// handleUpdateLLMSettings replaces the settings with the body over the
// defaults. A wrap-up field is stored when the body sets it to a value other
// than its default, or it was stored already; null unsets it, and leaving
// it out keeps what is stored. So saving another field does not pin the
// wrap-up fields to today's environment.
func (a *API) handleUpdateLLMSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	raw, _ := json.Marshal(body)
	s := defaultLLMSettings()
	if err := json.Unmarshal(raw, &s); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	llmSettingsMu.Lock()
	defer llmSettingsMu.Unlock()
	cur, curSaved, err := a.loadLLMSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	full, curMap, defMap := settingsMap(s), settingsMap(cur), settingsMap(defaultLLMSettings())
	saved := []string{}
	for _, k := range wrapupKeys {
		v, present := body[k]
		stored := slices.Contains(curSaved, k)
		switch {
		case !present && stored:
			full[k] = curMap[k]
		case !present || string(v) == "null":
			full[k] = defMap[k]
			continue
		case !stored && full[k] == defMap[k]:
			continue
		}
		saved = append(saved, k)
	}
	data, _ := json.Marshal(full)
	eff := defaultLLMSettings()
	if err := json.Unmarshal(data, &eff); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := validateLLMSettings(&eff); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if eff.DefaultAccount, err = a.resolveClaudeAccount(eff.DefaultAccount); err != nil {
		writeError(w, http.StatusBadRequest, "default_account: "+err.Error())
		return
	}
	full["default_account"] = eff.DefaultAccount
	for _, k := range wrapupKeys {
		if !slices.Contains(saved, k) {
			delete(full, k)
		}
	}
	if err := a.files.WriteJSON(llmSettingsPath, full); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, llmSettingsResponse{LLMSettings: eff, WrapupSaved: saved})
}
func (a *API) handleGetLLMStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, LLMStatus{
		Backends: []BackendStatus{a.claudeBackendStatus(r.Context())},
		Models:   modelCatalog,
	})
}

func (a *API) claudeBackendStatus(ctx context.Context) BackendStatus {
	st := a.claudeStatus(ctx)
	b := BackendStatus{ID: "claude", Name: "Claude Code", Enabled: true}
	b.Available, _ = st["available"].(bool)
	b.Path, _ = st["path"].(string)
	b.Version, _ = st["version"].(string)
	b.Error, _ = st["error"].(string)
	return b
}
