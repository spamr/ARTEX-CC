package api

import (
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type API struct {
	seedReadLog   seedLog
	seedWriteLog  seedLog
	store         tools.Store
	traffic       *traffic.Traffic
	taskID        int64
	explorationID int64

	files     *FileStore
	workspace string
	dataDir   string
	claudeBin string
	hub       *Hub
	changes   changeBatcher
	unowned   unownedAlerts
	logs      *LogBuffer
	chat      *ChatStore
	runner    ChatRunner
	accounts  *ClaudeAccounts

	hostClaude hostClaudeCache

	logins           ClaudeLogins
	loginMode        string
	loginUnavailable string
	loginAudit       *claudeLoginAuditor

	claudeVersionMu sync.Mutex
	claudeVersion   map[string]any
	claudeVersionAt time.Time

	toolList  []ToolInfo
	gateTools map[string]bool

	captureExec tools.ExecConfig

	wrapupChanged   func()
	scopeChanged    func()
	activeEng       func() int64
	approvals       approvalWaiters
	archiveFailing  atomic.Bool
	stateFiles      stateFileNotices
	approvalTimeout time.Duration

	authRequired bool
	allowedHosts []string
	cookieSecure *bool
	authMu       sync.Mutex
	setupToken   string
	passwordFile bool
	authAttempts attemptLimiter
}

type Option func(*API)

func WithDataDir(dir string) Option {
	return func(a *API) {
		a.files = NewFileStore(dir)
		a.workspace = filepath.Join(dir, workspaceDir)
		a.dataDir = dir
	}
}

// WithClaudeAccounts sets the store of named Claude accounts. Without it
// the data directory's accounts are used, with API keys unencrypted.
func WithClaudeAccounts(s *ClaudeAccounts) Option {
	return func(a *API) { a.accounts = s }
}

// WithClaudeLogins sets where web UI sign-ins run: ClaudeLoginLocal for a
// runner in this process, ClaudeLoginSidecar for the claude-login service.
func WithClaudeLogins(l ClaudeLogins, mode string) Option {
	return func(a *API) { a.logins, a.loginMode = l, mode }
}

// WithClaudeLoginUnavailable says why the web UI cannot sign in, as one of
// the ClaudeLoginUnavailable reasons.
func WithClaudeLoginUnavailable(reason string) Option {
	return func(a *API) { a.loginUnavailable = reason }
}

// WithAudit sets the audit emitter for login and account events.
func WithAudit(a tools.AuditEmitter) Option {
	return func(api *API) {
		if a != nil {
			api.loginAudit = &claudeLoginAuditor{emit: a}
		}
	}
}

func WithRunner(r ChatRunner) Option {
	return func(a *API) { a.runner = r }
}

// WithCaptureExec tells the runner hook how capture_command_output runs its
// commands, so it gates them where they run.
func WithCaptureExec(ec tools.ExecConfig) Option {
	return func(a *API) { a.captureExec = ec }
}

func WithAllowedHosts(hosts []string) Option {
	return func(a *API) { a.allowedHosts = hosts }
}

func WithCookieSecure(secure bool) Option {
	return func(a *API) { a.cookieSecure = &secure }
}

// WithWrapupChanged installs a callback run after the web UI changes the
// wrap-up state, so the MCP server in the same process drops its cache.
// WithApprovalTimeout sets how long a tool call an intercept rule asks
// about waits for the operator before it is denied.
func WithApprovalTimeout(d time.Duration) Option {
	return func(a *API) { a.approvalTimeout = d }
}

func WithWrapupChanged(fn func()) Option {
	return func(a *API) { a.wrapupChanged = fn }
}

// WithScopeChanged installs a callback run after the web UI changes the
// scope, so the recording proxy in the same process checks against the new one.
func WithScopeChanged(fn func()) Option {
	return func(a *API) { a.scopeChanged = fn }
}

// WithActiveEngagement sets how the API learns the engagement tool calls work
// on, which switch_engagement can move off the one it serves.
func WithActiveEngagement(fn func() int64) Option {
	return func(a *API) { a.activeEng = fn }
}

func WithClaudeBin(path string) Option {
	return func(a *API) { a.claudeBin = path }
}

func New(s tools.Store, t *traffic.Traffic, taskID, explorationID int64, opts ...Option) *API {
	a := &API{
		store:         s,
		traffic:       t,
		taskID:        taskID,
		explorationID: explorationID,
		claudeBin:     "claude",
		hub:           NewHub(),
	}
	for _, opt := range opts {
		opt(a)
	}
	if a.loginAudit != nil && a.loginMode != "" {
		a.loginAudit.mode = a.loginMode
	}
	if a.files != nil {
		a.chat = NewChatStore(a.files)
		if a.accounts == nil {
			a.accounts = NewClaudeAccounts(a.files.root, store.CredentialKeys{})
		}
		if a.runner != nil {
			a.runner.Bind(a.chat, a.hub)
			if r, ok := a.runner.(*Runner); ok {
				r.SetClaudeAccounts(a.accounts)
				r.SetSettings(a.llmSettings)
				r.SetWrapup(a.store, a.explorationID, func(level string) {
					if a.wrapupChanged != nil {
						a.wrapupChanged()
					}
					a.Broadcast(eventWrapupChanged, map[string]any{"level": level})
				})
			}
		}
	}
	return a
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	a.registerEngagementRoutes(mux)
	a.registerFindingsRoutes(mux)
	a.registerAssetsRoutes(mux)
	a.registerTrafficRoutes(mux)
	a.registerActivityRoutes(mux)
	a.registerCoverageRoutes(mux)
	a.registerCredentialsRoutes(mux)
	a.registerConstraintsRoutes(mux)
	a.registerHintsRoutes(mux)
	a.registerWrapupRoutes(mux)
	a.registerScopeRoutes(mux)
	a.registerEventsRoutes(mux)
	a.registerLogsRoutes(mux)
	a.registerTasksRoutes(mux)
	if a.chat != nil {
		a.registerChatRoutes(mux)
		a.registerCommandsRoutes(mux)
		a.registerUsageRoutes(mux)
	}
	if a.files != nil {
		a.registerAgentsRoutes(mux)
		a.registerLLMSettingsRoutes(mux)
		a.registerInterceptRoutes(mux)
		a.registerMCPConfigRoutes(mux)
		a.registerSkillsRoutes(mux)
		a.registerWorkspaceRoutes(mux)
		a.registerClaudeAccountRoutes(mux)
	}
	a.registerToolsRoutes(mux)
	a.registerAuthRoutes(mux)
	return sameOriginOnly(a.allowedHosts, a.authMiddleware(mux))
}
