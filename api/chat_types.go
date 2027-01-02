package api

import (
	"encoding/json"
	"time"
)

const (
	ChatStatusIdle    = "idle"
	ChatStatusRunning = "running"
	ChatStatusLimited = "limited"
	// ChatStatusHeld is a conversation the runner paused at the start of a
	// session already over a wrap-up threshold, until the operator chooses.
	ChatStatusHeld = "held"
)

const (
	ChatKindUser       = "user"
	ChatKindText       = "text"
	ChatKindThinking   = "thinking"
	ChatKindToolUse    = "tool_use"
	ChatKindToolResult = "tool_result"
	ChatKindResult     = "result"
	ChatKindError      = "error"
	ChatKindRateLimit  = "rate_limit"
	ChatKindAPIRetry   = "api_retry"
	ChatKindWrapupHold = "wrapup_hold"
	ChatKindApproval   = "approval"
	ChatKindNotice     = "notice"
	// ChatKindModelFallback marks where Claude Code's safeguards moved the
	// session to another model.
	ChatKindModelFallback = "model_fallback"
	// ChatKindRefusal marks a request the model declined and no other model
	// answered.
	ChatKindRefusal = "refusal"
)

type Conversation struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Model        string `json:"model,omitempty"`
	Agent        string `json:"agent,omitempty"`
	SystemPrompt string `json:"system_prompt,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	// AccountID names the Claude account the conversation runs as; empty is
	// the host account, the server's own login and environment.
	AccountID string      `json:"account_id,omitempty"`
	Status    string      `json:"status"`
	Health    *ChatHealth `json:"health,omitempty"`
	// HeldMessage is what the operator sent while the conversation was
	// held over a wrap-up threshold, sent once they proceed.
	HeldMessage string `json:"held_message,omitempty"`
	// Hold is what a held conversation waits for. Ones held by a version
	// before it was recorded have it in their history only.
	Hold *ChatWrapupHold `json:"hold,omitempty"`
	// ProcessRunning says the conversation has a claude process, also between
	// turns. Only responses carry it.
	ProcessRunning bool   `json:"process_running,omitempty"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// ChatHealth holds the degraded-agent signals the runner reads from
// claude's stream-json output.
type ChatHealth struct {
	RequestedModel string         `json:"requested_model,omitempty"`
	Model          string         `json:"model,omitempty"`
	ModelMismatch  bool           `json:"model_mismatch,omitempty"`
	RateLimit      *ChatRateLimit `json:"rate_limit,omitempty"`
	// BackgroundTasks is how many background commands and subagents the
	// process still runs; they end with it.
	BackgroundTasks int    `json:"background_tasks,omitempty"`
	APIRetries      int    `json:"api_retries,omitempty"`
	LastRetryError  string `json:"last_retry_error,omitempty"`
	TerminalReason  string `json:"terminal_reason,omitempty"`
	APIError        string `json:"api_error,omitempty"`
	ErrorResults    int    `json:"error_results,omitempty"`
	// AuthFailed says the last turn failed because claude had no credential
	// or Anthropic rejected it.
	AuthFailed bool `json:"auth_failed,omitempty"`
	// Refusal is the category of the refusal in the current or last turn,
	// not of a subagent's.
	Refusal string `json:"refusal,omitempty"`
	// Fallback stays until a top-level message comes from a model other than
	// the fallback one, or the operator picks the fallback one: a clean result
	// does not end it, since the session keeps answering on the fallback model.
	Fallback *ChatModelFallback `json:"fallback,omitempty"`
}

// ChatModelFallback is a model_refusal_fallback event: Claude Code withdrew
// a response its safeguards flagged and moved to another model. Scope is
// "local" when only a subagent's or side request's answer came from it.
type ChatModelFallback struct {
	OriginalModel string `json:"original_model"`
	FallbackModel string `json:"fallback_model"`
	Category      string `json:"category,omitempty"`
	Scope         string `json:"scope,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ChatRefusal is a model_refusal_no_fallback event.
type ChatRefusal struct {
	Model    string `json:"model"`
	Category string `json:"category"`
}

type ChatRateLimit struct {
	Status        string                    `json:"status"`
	RateLimitType string                    `json:"rate_limit_type,omitempty"`
	Utilization   *float64                  `json:"utilization,omitempty"`
	ResetsAt      int64                     `json:"resets_at,omitempty"`
	Windows       map[string]ChatRateWindow `json:"windows,omitempty"`
}

type ChatRateWindow struct {
	Utilization float64 `json:"utilization"`
	ResetsAt    int64   `json:"resets_at,omitempty"`
	Status      string  `json:"status,omitempty"`
}

type CreateConversationRequest struct {
	Title        string `json:"title"`
	Model        string `json:"model"`
	Agent        string `json:"agent"`
	SystemPrompt string `json:"system_prompt"`
	AccountID    string `json:"account_id"`
}

type UpdateConversationRequest struct {
	Title     *string `json:"title"`
	Model     *string `json:"model"`
	Agent     *string `json:"agent"`
	AccountID *string `json:"account_id"`
}

type SendMessageRequest struct {
	Message string `json:"message"`
}

type ChatUsage struct {
	InputTokens         int     `json:"input_tokens"`
	OutputTokens        int     `json:"output_tokens"`
	CacheReadTokens     int     `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens int     `json:"cache_creation_tokens,omitempty"`
	CostUSD             float64 `json:"cost_usd,omitempty"`
	// TurnCostUSD is what this turn added to CostUSD, claude's running
	// total for its process. Events from before it was recorded lack it.
	TurnCostUSD *float64 `json:"turn_cost_usd,omitempty"`
	DurationMS  int64    `json:"duration_ms,omitempty"`
	NumTurns    int      `json:"num_turns,omitempty"`
}

// ChatWrapupHold describes the wrap-up a held conversation is waiting on.
type ChatWrapupHold struct {
	Level       string     `json:"level"`
	Window      string     `json:"window"`
	Reason      string     `json:"reason"`
	Utilization *float64   `json:"utilization,omitempty"`
	ResetsAt    *time.Time `json:"resets_at,omitempty"`
	// LastReset is when the last of the usage windows in force resets, unless
	// something else asked for the wrap-up too. Holds from before it was
	// recorded lack it.
	LastReset *time.Time `json:"last_reset,omitempty"`
}

// ChatApproval is a tool call waiting for the operator's approval.
type ChatApproval struct {
	ID       string          `json:"id"`
	ToolName string          `json:"tool_name"`
	Input    json.RawMessage `json:"input,omitempty"`
	Rule     string          `json:"rule"`
	Risk     *RiskReport     `json:"risk,omitempty"`
	Dir      string          `json:"dir,omitempty"`
	Files    []ApprovalFile  `json:"files,omitempty"`
	Notes    []string        `json:"files_notes,omitempty"`
	Unread   []string        `json:"files_unread,omitempty"`
	SameName bool            `json:"files_same_name,omitempty"`
}

type ChatEvent struct {
	Seq      int64           `json:"seq"`
	Kind     string          `json:"kind"`
	Text     string          `json:"text,omitempty"`
	ToolName string          `json:"tool_name,omitempty"`
	ToolID   string          `json:"tool_id,omitempty"`
	Input    json.RawMessage `json:"input,omitempty"`
	IsError  bool            `json:"is_error,omitempty"`
	Usage    *ChatUsage      `json:"usage,omitempty"`

	ParentToolUseID string `json:"parent_tool_use_id,omitempty"`
	// MessageID is Claude Code's id of the message the event comes from, and
	// Supersedes the ids of earlier messages that message replaces, as when
	// another model answers a refused request.
	MessageID  string   `json:"message_id,omitempty"`
	Supersedes []string `json:"supersedes,omitempty"`

	RateLimit      *ChatRateLimit `json:"rate_limit,omitempty"`
	StopReason     string         `json:"stop_reason,omitempty"`
	TerminalReason string         `json:"terminal_reason,omitempty"`
	APIError       string         `json:"api_error,omitempty"`
	APIErrorStatus int            `json:"api_error_status,omitempty"`
	APIErrorType   string         `json:"api_error_type,omitempty"`

	Wrapup   *ChatWrapupHold    `json:"wrapup,omitempty"`
	Approval *ChatApproval      `json:"approval,omitempty"`
	Fallback *ChatModelFallback `json:"fallback,omitempty"`
	Refusal  *ChatRefusal       `json:"refusal,omitempty"`

	Time string `json:"time"`
}
