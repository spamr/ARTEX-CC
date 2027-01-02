package api

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	defaultMaxConversations = 5
	stopGracePeriod         = 5 * time.Second
	maxStderrBytes          = 8 << 10
)

var ErrRunnerAtCapacity = errors.New("too many running conversations")
var ErrNotRunning = errors.New("conversation is not running")
var ErrShuttingDown = errors.New("the server is shutting down")
var errSendStopped = errors.New("the conversation was stopped before Claude got the message")

type ChatRunner interface {
	Bind(store *ChatStore, hub *Hub)
	Available() bool
	Running(conversationID string) bool
	Start(ctx context.Context, conversationID, model, agent, systemPrompt string) error
	Send(conversationID, message string) error
	Stop(conversationID string) error
	Forget(conversationID string)
}

type Runner struct {
	claudeBin string
	mcpConfig string
	dataDir   string
	maxConvs  int
	settings  func() LLMSettings
	signer    *identity.Signer
	store     *ChatStore
	hub       *Hub
	mu        sync.Mutex
	processes map[string]*runningConv
	// restarting holds the conversations between their old process and the
	// next one, which keep their place under the limit.
	restarting map[string]bool
	gates      map[string]*sendGate
	afterExit  func(id string)
	release    func(ctx context.Context, holder string) (int64, error)
	onAlert    func(Alert)
	wrapup     *runnerWrapup
	accounts   *ClaudeAccounts

	shell      ShellConfig
	userConfig bool
	extraTools []string
	shellExe   string
	proxy      RunnerProxy
	instanceID string
	activeTask func() int64
	execMu     sync.Mutex
	execIDs    *execIDTable
	hookKey    []byte
	hookURL    string
	now        func() time.Time
	// passwordFile is denied to the file tools; see SetPasswordFile.
	passwordFile string
	// shuttingDown makes Start refuse once StopAll begins.
	shuttingDown atomic.Bool
}

type runningConv struct {
	cmd       *exec.Cmd
	mcpConfig string
	settings  string
	stdin     io.WriteCloser
	cancel    context.CancelFunc
	sessionID string
	model     string
	done      chan struct{}
	exited    atomic.Bool
	stopping  atomic.Bool
	stderr    *limitedBuffer
	started   time.Time
	lastCost  float64
	// pickedModel and pickedAgent are what Start was called with.
	pickedModel string
	pickedAgent string
	// keepClaims is set when the process is replaced at once, by one with
	// the same identity.
	keepClaims atomic.Bool
	// turnEnded is when the last turn ended, in Unix nanoseconds, and
	// overlapped whether a message was sent during a turn.
	turnEnded  atomic.Int64
	overlapped atomic.Bool
	// readUsage is set once the runner has acted on the process's first
	// rate limit reading.
	readUsage atomic.Bool
	// noReadings is set once the usage gate has waited for a reading in vain,
	// so later calls do not wait again. A reading that arrives after all is
	// still the first one, which can hold the conversation.
	noReadings atomic.Bool
	// toolResulted is set once the process has reported a tool result,
	// after which claude has sent its first usage reading if it sends any.
	toolResulted atomic.Bool
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxStderrBytes - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func NewRunner(claudeBin, mcpConfig, dataDir string, maxConversations int) *Runner {
	if claudeBin == "" {
		claudeBin = "claude"
	}
	if maxConversations <= 0 {
		maxConversations = defaultMaxConversations
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	return &Runner{
		claudeBin:  claudeBin,
		mcpConfig:  mcpConfig,
		dataDir:    dataDir,
		maxConvs:   maxConversations,
		processes:  make(map[string]*runningConv),
		restarting: make(map[string]bool),
		gates:      make(map[string]*sendGate),
		now:        time.Now,
	}
}

const chatWorkspacesDir = "chat-workspaces"

func (r *Runner) workspace(id string) (string, error) {
	dir := filepath.Join(r.dataDir, chatWorkspacesDir, id)
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return "", err
	}
	if err := r.chownWorkspace(id, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// workspaceDenySettings denies Claude Code's file tools everything in the
// data directory except the conversation's own workspace. Deny rules always
// beat allow rules, a rule matching a directory covers everything below it,
// and character classes cannot be negated, so the rules name every other
// entry instead of the whole tree: what ARTEX writes there, whatever else is
// there now, and every other UUID-named workspace. They also override an
// operator's own allow rules. Bash is only checked against them on a
// best-effort basis, so they are not a boundary against a shell.
//
// passwordFile, when set, is denied as well: claude runs as the server's user,
// and an allow rule of the operator's could otherwise reach it.
func workspaceDenySettings(dataDir, id, passwordFile string) (string, error) {
	owned := append(config.OwnedPaths(), "traffic")
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return "", err
	}
	var present []string
	for _, e := range entries {
		if e.Name() != chatWorkspacesDir {
			present = append(present, e.Name())
		}
	}
	dirs := []string{dataDir}
	if real, err := filepath.EvalSymlinks(dataDir); err == nil && real != dataDir {
		dirs = append(dirs, real)
	}
	var deny []string
	for _, d := range dirs {
		base := "/" + filepath.ToSlash(d)
		patterns := otherWorkspacePatterns(base+"/"+chatWorkspacesDir, id)
		for _, n := range owned {
			// The ?* form covers .tmp files and the temp file a key rotation writes.
			patterns = append(patterns, base+"/"+n, base+"/"+n+"?*")
		}
		for _, n := range present {
			patterns = append(patterns, base+"/"+n)
		}
		for _, p := range patterns {
			deny = append(deny, "Read("+p+")", "Edit("+p+")")
		}
	}
	if passwordFile != "" {
		paths := []string{passwordFile}
		if real, err := filepath.EvalSymlinks(passwordFile); err == nil && real != passwordFile {
			paths = append(paths, real)
		}
		for _, p := range paths {
			p = "/" + filepath.ToSlash(p)
			deny = append(deny, "Read("+p+")", "Edit("+p+")")
		}
	}
	data, err := json.Marshal(map[string]any{"permissions": map[string]any{"deny": deny}})
	return string(data), err
}

// writeWorkspaceSettings writes the deny rules to a file next to the
// conversation MCP configs, since for a crowded data directory they can
// outgrow the limit on a single command-line argument.
func (r *Runner) writeWorkspaceSettings(id string) (string, error) {
	data, err := workspaceDenySettings(r.dataDir, id, r.passwordFile)
	if err != nil {
		return "", err
	}
	if hooks := r.shellHooks(id); hooks != nil {
		if err := r.writeHookToken(id); err != nil {
			return "", err
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(data), &settings); err != nil {
			return "", err
		}
		settings["hooks"] = hooks
		settings["disableAllHooks"] = false
		b, err := json.Marshal(settings)
		if err != nil {
			return "", err
		}
		data = string(b)
	}
	dir := filepath.Join(r.dataDir, "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // dir is the data dir's chat-mcp
		return "", err
	}
	path := filepath.Join(dir, id+".settings.json")
	return path, os.WriteFile(path, []byte(data), 0o600) //nolint:gosec // id is a UUID-validated conversation id
}

// SetPasswordFile names the file ARTEX_WEB_PASSWORD_FILE does, which
// conversations' file tools must not read.
func (r *Runner) SetPasswordFile(path string) {
	if abs, err := filepath.Abs(path); err == nil && path != "" {
		path = abs
	}
	r.passwordFile = path
}

const uuidChars = "0123456789abcdef"

// otherWorkspacePatterns matches every UUID-named entry of dir except keep:
// names that first differ from keep at some position, its strict prefixes,
// and names extending it.
func otherWorkspacePatterns(dir, keep string) []string {
	var out []string
	for i := range len(keep) {
		class := strings.ReplaceAll(uuidChars+"-", keep[i:i+1], "")
		out = append(out, dir+"/"+keep[:i]+"["+class+"]*")
		if i > 0 {
			out = append(out, dir+"/"+keep[:i])
		}
	}
	return append(out, dir+"/"+keep+"?*")
}

type mcpConfigFile struct {
	MCPServers map[string]mcpHTTPServer `json:"mcpServers"`
}

type mcpHTTPServer struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

func writeMCPConfigFile(path string, cfg mcpConfigFile) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600) //nolint:gosec // path is the operator's data dir or a chat-mcp file named by a UUID-validated conversation id
}

func WriteMCPConfig(dataDir, listenAddr, token string) (string, error) {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dataDir, 0o711); err != nil {
		return "", err
	}
	path, err := filepath.Abs(filepath.Join(dataDir, "mcp-config.json"))
	if err != nil {
		return "", err
	}
	cfg := mcpConfigFile{MCPServers: map[string]mcpHTTPServer{
		builtinMCPName: {
			Type:    "http",
			URL:     "http://127.0.0.1:" + port + "/mcp",
			Headers: map[string]string{"Authorization": "Bearer " + token},
		},
	}}
	if err := writeMCPConfigFile(path, cfg); err != nil {
		return "", err
	}
	return path, nil
}

// conversationMCPConfig writes a copy of the runner's MCP config whose artex
// server also sends a freshly minted chat/<id> identity, so the conversation
// holds its own claims. They end when its process exits, including at
// shutdown through StopAll; resumed under the same identity, it can renew
// any that nobody took over in the meantime.
func (r *Runner) conversationMCPConfig(id string) (string, error) {
	token, err := r.signer.Issue(conversationIdentity(id), identity.DefaultTTL)
	if err != nil {
		return "", err
	}
	var cfg mcpConfigFile
	data, err := os.ReadFile(r.mcpConfig) //nolint:gosec // mcpConfig is the server's own generated config path
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("parse %s: %w", r.mcpConfig, err)
	}
	srv, ok := cfg.MCPServers[builtinMCPName]
	if !ok {
		return "", fmt.Errorf("%s has no %s server", r.mcpConfig, builtinMCPName)
	}
	headers := map[string]string{mcpserver.IdentityHeader: token}
	for k, v := range srv.Headers {
		headers[k] = v
	}
	srv.Headers = headers
	cfg.MCPServers[builtinMCPName] = srv
	dir := filepath.Join(filepath.Dir(r.mcpConfig), "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // dir sits next to the server's own generated MCP config
		return "", err
	}
	path := filepath.Join(dir, id+".json")
	if err := writeMCPConfigFile(path, cfg); err != nil {
		return "", err
	}
	return path, nil
}

func (r *Runner) Bind(store *ChatStore, hub *Hub) {
	r.store = store
	r.hub = hub
}

func (r *Runner) SetSettings(fn func() LLMSettings) {
	r.settings = fn
}

// SetIdentitySigner gives each conversation's claude process its own
// chat/<conversation id> identity on the artex MCP server.
func (r *Runner) SetIdentitySigner(s *identity.Signer) {
	r.signer = s
}

// SetClaimReleaser sets how the runner ends a conversation's intent claims
// once its claude process exits. Each conversation has its own identity, so
// the exit means that holder is gone and other agents need not wait out the
// lease to take its intents over.
func (r *Runner) SetClaimReleaser(fn func(ctx context.Context, holder string) (int64, error)) {
	r.release = fn
}

// SetAlertPublisher sets how the runner passes its alerts to other
// processes, besides broadcasting them to this one's SSE clients.
// SetClaudeAccounts gives the runner the named accounts conversations may
// choose instead of the server's own login.
func (r *Runner) SetClaudeAccounts(s *ClaudeAccounts) {
	r.accounts = s
}

func (r *Runner) SetAlertPublisher(fn func(Alert)) {
	r.onAlert = fn
}

func (r *Runner) releaseClaims(id, reason string) {
	if r.release == nil || r.signer == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	holder := tools.IdentityHolder(conversationIdentity(id))
	n, err := r.release(ctx, holder)
	switch {
	case err != nil:
		slog.Warn("releasing intent claims of a conversation", "conversation", id, "reason", reason, "err", err)
	case n > 0:
		slog.Info("released intent claims of a conversation", "conversation", id, "reason", reason, "claims", n)
		al := ClaimsReleased{Holder: tools.OwnerLabel(holder), Count: n, Reason: reason, ConversationID: id}.Alert()
		publishGlobal(r.hub, al.Type, al.Data)
		if r.onAlert != nil {
			r.onAlert(al)
		}
	}
}

func conversationIdentity(id string) string {
	return "chat/" + id
}

func (r *Runner) Available() bool {
	_, err := exec.LookPath(r.claudeBin)
	return err == nil
}

func (r *Runner) Running(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc, ok := r.processes[id]
	return ok && !rc.exited.Load()
}

// processDone is closed when the conversation's running process ends, and
// nil when none runs.
func (r *Runner) processDone(id string) <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rc := r.processes[id]; rc != nil {
		return rc.done
	}
	return nil
}

// stopping reports whether conversation id's process is being stopped or is
// gone.
func (r *Runner) stopping(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc := r.processes[id]
	return rc == nil || rc.stopping.Load()
}

// sendGate lets one send at a time through a conversation, from Start to the
// end of Send, so no other send restarts the process in between.
type sendGate struct {
	sync.Mutex
	// stopped ends at the operator's next stop, which calls off every send
	// that began before it. Runner.mu guards both fields.
	stopped context.Context
	stop    context.CancelFunc
}

// sendGate returns the conversation's gate and the context that ends when the
// operator stops it.
func (r *Runner) sendGate(id string) (*sendGate, context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.gates[id]
	if g == nil {
		g = &sendGate{}
		g.stopped, g.stop = context.WithCancel(context.Background())
		r.gates[id] = g
	}
	return g, g.stopped
}

// lockSend makes the caller the only one sending to the conversation until it
// calls unlock. stopped ends when the operator stops the conversation, also
// while the caller waits here.
func (r *Runner) lockSend(id string) (stopped context.Context, unlock func()) {
	g, stopped := r.sendGate(id)
	g.Lock()
	return stopped, g.Unlock
}

// callOffSends makes every send under way or waiting give up. One that has
// already started a process leaves it for the caller to stop.
func (r *Runner) callOffSends(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g := r.gates[id]; g != nil {
		g.stop()
		g.stopped, g.stop = context.WithCancel(context.Background())
	}
}

// queuedTurnGrace is how long after a turn's end claude may still be about to
// start one for a message sent during it.
const queuedTurnGrace = 3 * time.Second

// queuedTurnWait is how long to wait before the process counts as idle.
func (rc *runningConv) queuedTurnWait() time.Duration {
	if !rc.overlapped.Load() {
		return 0
	}
	return time.Until(time.Unix(0, rc.turnEnded.Load()).Add(queuedTurnGrace))
}

// Start makes sure the conversation has a process. One started with another
// model or agent is replaced by one that resumes the session, unless it is in
// a turn, which would be lost. It starts nothing once ctx has ended.
func (r *Runner) Start(ctx context.Context, id, model, agent, systemPrompt string) error {
	replaced, err := r.start(ctx, id, model, agent, systemPrompt)
	if err != nil && replaced {
		r.releaseClaims(id, ReleaseExited)
	}
	return err
}

func (r *Runner) start(ctx context.Context, id, model, agent, systemPrompt string) (replaced bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pickedModel, pickedAgent := model, agent
	notice := ""
	for old := r.processes[id]; old != nil && ctx.Err() == nil; old = r.processes[id] {
		if !old.exited.Load() && !old.stopping.Load() {
			if old.pickedModel == model && old.pickedAgent == agent {
				return false, nil
			}
			conv, err := r.store.Get(id)
			if err != nil {
				return false, err
			}
			if conv.Status == ChatStatusRunning {
				return false, nil
			}
			if wait := old.queuedTurnWait(); wait > 0 {
				r.mu.Unlock()
				select {
				case <-old.done:
				case <-time.After(min(wait, 100*time.Millisecond)):
				}
				r.mu.Lock()
				continue
			}
			replaced, notice = true, restartNotice(old, model, agent, conv.Health)
			r.restarting[id] = true
			defer delete(r.restarting, id)
			old.keepClaims.Store(true)
			r.mu.Unlock()
			r.stopProcess(id)
			r.mu.Lock()
			continue
		}
		// Wait out the old pump's final writes so they cannot overwrite the new process's status.
		r.mu.Unlock()
		<-old.done
		r.mu.Lock()
	}
	if ctx.Err() != nil {
		return replaced, errSendStopped
	}
	if r.shuttingDown.Load() {
		return replaced, ErrShuttingDown
	}
	var settings LLMSettings
	if r.settings != nil {
		settings = r.settings()
	}
	maxConvs := r.maxConvs
	if settings.MaxConversations > 0 {
		maxConvs = settings.MaxConversations
	}
	if !replaced && r.slotsTaken() >= maxConvs {
		return replaced, ErrRunnerAtCapacity
	}
	conv, err := r.store.Get(id)
	if err != nil {
		return replaced, err
	}
	baseEnv := os.Environ()
	if conv.AccountID != "" {
		if r.accounts == nil {
			return replaced, fmt.Errorf("claude account %s: %w", conv.AccountID, ErrClaudeAccountNotFound)
		}
		if baseEnv, err = r.accounts.Environ(baseEnv, conv.AccountID); err != nil {
			return replaced, fmt.Errorf("claude account %s: %w", conv.AccountID, err)
		}
	}

	maxTurns := 50
	if settings.MaxTurns > 0 {
		maxTurns = settings.MaxTurns
	}
	if model == "" && agent == "" {
		model = settings.MasterModel
	}
	if model == "" {
		model = settings.DefaultModel
	}
	workDir, err := r.workspace(id)
	if err != nil {
		return replaced, fmt.Errorf("create conversation workspace: %w", err)
	}
	if err := r.prepareShell(id); err != nil {
		return replaced, fmt.Errorf("write conversation shell: %w", err)
	}
	settingsFile, err := r.writeWorkspaceSettings(id)
	if err != nil {
		return replaced, fmt.Errorf("write conversation settings: %w", err)
	}
	mcpConfig := r.mcpConfig
	started := false
	defer func() {
		if !started {
			os.Remove(settingsFile) //nolint:gosec // settingsFile was just written by writeWorkspaceSettings
			if mcpConfig != r.mcpConfig {
				os.Remove(mcpConfig) //nolint:gosec // mcpConfig was just written by conversationMCPConfig
			}
		}
	}()
	if r.signer != nil {
		if mcpConfig, err = r.conversationMCPConfig(id); err != nil {
			return replaced, fmt.Errorf("write conversation mcp config: %w", err)
		}
	}

	args := []string{
		"-p",
		"--output-format", "stream-json",
		"--verbose",
		"--input-format", "stream-json",
		"--max-turns", strconv.Itoa(maxTurns),
		"--mcp-config", mcpConfig,
		"--strict-mcp-config",
		"--settings", settingsFile,
		"--disallowedTools", r.disallowedTools(),
		"--allowedTools", "mcp__artex__*",
	}
	args = append(args, r.shellArgs()...)
	args = append(args, r.extraTools...)
	args = append(args, r.configArgs()...)
	if model != "" {
		args = append(args, "--model", model)
	}
	if agent != "" {
		args = append(args, "--agent", agent)
	}
	if conv.SessionID != "" {
		args = append(args, "--resume", conv.SessionID)
	}
	env := append(r.shellEnv(id), r.configEnv()...)
	env = append(env, r.agentEnv(id)...)
	baseEnv = withoutEnv(baseEnv, func(name string) bool { return name == "OTEL_SERVICE_NAME" })
	if claudeTelemetryOn() {
		env = append(env, "OTEL_RESOURCE_ATTRIBUTES="+r.resourceAttributes(id, os.Getenv("OTEL_RESOURCE_ATTRIBUTES")))
	}
	if settings.SubagentModel != "" {
		env = append(env, "CLAUDE_CODE_SUBAGENT_MODEL="+settings.SubagentModel)
	}
	switch settings.Thinking {
	case "off":
		env = append(env, "MAX_THINKING_TOKENS=0")
	case "low", "medium", "high", "xhigh", "max":
		args = append(args, "--effort", settings.Thinking)
	}
	if settings.GlobalSystemPrompt != "" {
		args = append(args, "--system-prompt", settings.GlobalSystemPrompt)
	}
	var appendPrompts []string
	if systemPrompt != "" {
		appendPrompts = append(appendPrompts, systemPrompt)
	}
	if !r.shell.Capture {
		appendPrompts = append(appendPrompts, noCommandsNote)
	}
	switch settings.SubagentStrategy {
	case "parallel":
		appendPrompts = append(appendPrompts, "Dispatch independent subagent tasks in parallel when possible.")
		if settings.MaxParallelSubagents > 0 {
			appendPrompts = append(appendPrompts, fmt.Sprintf("Limit concurrent subagents to %d.", settings.MaxParallelSubagents))
		}
	case "sequential":
		appendPrompts = append(appendPrompts, "Run subagent tasks sequentially, one at a time.")
	case "per_agent":
		appendPrompts = append(appendPrompts, "Use each agent preset's configured model for subagents.")
	}
	// Claude Code keeps only the last --append-system-prompt, so they go in one.
	if len(appendPrompts) > 0 {
		args = append(args, "--append-system-prompt", strings.Join(appendPrompts, "\n\n"))
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(runCtx, r.claudeBin, args...) //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.Dir = workDir
	cmd.Env = append(baseEnv, env...)
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	cmd.WaitDelay = stopGracePeriod
	stderr := &limitedBuffer{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return replaced, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return replaced, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return replaced, fmt.Errorf("start claude: %w", err)
	}
	started = true
	if _, err := r.store.Update(id, func(c *Conversation) {
		if c.Health == nil {
			c.Health = &ChatHealth{}
		}
		c.Health.RequestedModel, c.Health.Model, c.Health.ModelMismatch = model, "", false
		if fb := c.Health.Fallback; fb != nil && modelID(model) == modelID(fb.FallbackModel) {
			c.Health.Fallback = nil
		}
		clearStaleHealth(c.Health, time.Now())
	}); err != nil {
		slog.Error("storing requested model", "conversation", id, "err", err)
	}

	rc := &runningConv{
		cmd:       cmd,
		mcpConfig: mcpConfig,
		settings:  settingsFile,
		stdin:     stdin,
		cancel:    cancel,
		sessionID: conv.SessionID,
		done:      make(chan struct{}),
		stderr:    stderr,
		started:   r.now(),

		pickedModel: pickedModel,
		pickedAgent: pickedAgent,
	}
	r.processes[id] = rc
	if replaced {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: notice})
	}
	go r.pump(id, rc, stdout)
	r.publishStatus(id, "started")
	return replaced, nil
}

// slotsTaken counts the conversations with a process and those being
// restarted. r.mu must be held.
func (r *Runner) slotsTaken() int {
	n := len(r.processes)
	for id := range r.restarting {
		if r.processes[id] == nil {
			n++
		}
	}
	return n
}

func restartNotice(old *runningConv, model, agent string, h *ChatHealth) string {
	describe := func(model, agent string) string {
		if model == "" {
			model = "the default model"
		}
		if agent != "" {
			model += " (agent " + agent + ")"
		}
		return model
	}
	text := fmt.Sprintf("Claude restarted on %s, as you picked. It ran on %s before.", describe(model, agent), describe(old.pickedModel, old.pickedAgent))
	if h != nil && h.BackgroundTasks > 0 {
		text += fmt.Sprintf(" Background tasks stopped with the earlier process: %d.", h.BackgroundTasks)
	}
	return text
}

func (r *Runner) Send(id, message string) error {
	line, err := json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role":    "user",
			"content": []map[string]string{{"type": "text", "text": message}},
		},
	})
	if err != nil {
		return err
	}
	rc, err := r.beginTurn(id)
	if err != nil {
		return err
	}
	if _, err := rc.stdin.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write to claude: %w", err)
	}
	return nil
}

// beginTurn returns the process to send to and marks the conversation running
// before anything is written: a fast result written back would otherwise have
// its idle or limited status overwritten. It holds r.mu, so a stop comes either
// before, and there is nothing to send to, or after, and leaves it idle.
func (r *Runner) beginTurn(id string) (*runningConv, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc := r.processes[id]
	if rc == nil || rc.exited.Load() || rc.stopping.Load() {
		return nil, ErrNotRunning
	}
	if c, err := r.store.Get(id); err == nil {
		rc.overlapped.Store(c.Status == ChatStatusRunning || rc.queuedTurnWait() > 0)
	}
	r.setStatus(id, ChatStatusRunning)
	return rc, nil
}

// undelivered says in the transcript that its last message did not reach
// claude.
func (r *Runner) undelivered(id string, err error) {
	text := fmt.Sprintf("Claude did not get the message above: %v.", err)
	if errors.Is(err, errSendStopped) {
		text = "The conversation was stopped before Claude got the message above."
	}
	r.emit(id, ChatEvent{Kind: ChatKindError, IsError: true, Text: text})
}

// Stop is an operator's stop: it also calls off sends that have not reached
// claude, cancels a scheduled resume and leaves the conversation idle, even
// one the runner marked limited.
func (r *Runner) Stop(id string) error {
	// Before the sends are called off: a resume reads the stop mark first and
	// this status second, so one that still saw the old status is called off.
	if c, err := r.store.Get(id); err == nil && (c.Status == ChatStatusHeld || c.Status == ChatStatusLimited) {
		r.forceIdle(id)
	}
	r.callOffSends(id)
	r.CancelResume(id)
	r.stopProcess(id)
	r.forceIdle(id)
	return nil
}

// stopProcess interrupts the conversation's process and waits for it to
// exit, killing it after stopGracePeriod. It leaves a limited status alone.
func (r *Runner) stopProcess(id string) {
	r.mu.Lock()
	rc := r.processes[id]
	if rc != nil {
		rc.stopping.Store(true)
	}
	r.mu.Unlock()
	if rc == nil {
		return
	}
	_ = interruptProcessGroup(rc.cmd)
	select {
	case <-rc.done:
	case <-time.After(stopGracePeriod):
		rc.cancel()
		<-rc.done
	}
}

// StopAll stops every conversation for shutdown and refuses new starts from
// then on. ctx's deadline bounds the wrap-up it first gives conversations in
// a turn; see shutdownWrapup. The processes are listed again after that
// wait, so none started in the meantime outlives serve.
func (r *Runner) StopAll(ctx context.Context) {
	r.shuttingDown.Store(true)
	if ids := r.runningIDs(); len(ids) > 0 {
		r.shutdownWrapup(ctx, ids)
	}
	r.mu.Lock()
	ids := make([]string, 0, len(r.processes))
	for id := range r.processes {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.stopProcess(id)
		}()
	}
	wg.Wait()
	r.endShutdownRow(ctx)
}

// KillAll kills every conversation's process group at once, without the
// wrap-up and interrupt grace StopAll gives, for when their commands must
// stop now, and refuses new starts from then on. A later StopAll still
// ends the shutdown.
func (r *Runner) KillAll() {
	r.shuttingDown.Store(true)
	r.mu.Lock()
	rcs := make([]*runningConv, 0, len(r.processes))
	for _, rc := range r.processes {
		rcs = append(rcs, rc)
	}
	r.mu.Unlock()
	for _, rc := range rcs {
		rc.stopping.Store(true)
		rc.cancel()
	}
	for _, rc := range rcs {
		<-rc.done
	}
}

func (r *Runner) pump(id string, rc *runningConv, stdout io.Reader) {
	sc := bufio.NewScanner(stdout)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		r.handleLine(id, rc, sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		slog.Error("reading claude output", "conversation", id, "err", err)
		rc.cancel()
	}
	err := rc.cmd.Wait()
	rc.exited.Store(true)
	if !rc.keepClaims.Load() {
		r.releaseClaims(id, ReleaseExited)
	}
	r.forgetActivity(id)
	if r.afterExit != nil {
		r.afterExit(id)
	}
	rc.cancel()
	os.Remove(rc.settings)
	if rc.mcpConfig != r.mcpConfig {
		os.Remove(rc.mcpConfig)
	}

	if err != nil && !rc.stopping.Load() {
		msg := rc.stderr.String()
		if msg == "" {
			msg = err.Error()
		}
		r.emit(id, ChatEvent{Kind: ChatKindError, Text: msg, IsError: true})
	}
	r.settle(id)

	r.mu.Lock()
	if r.processes[id] == rc {
		delete(r.processes, id)
	}
	r.mu.Unlock()
	r.publishStatus(id, "stopped")
	close(rc.done)
}

func (r *Runner) handleLine(id string, rc *runningConv, line []byte) {
	parsed, err := parseClaudeLine(line)
	if err != nil {
		slog.Debug("skipping unparseable claude line", "conversation", id, "err", err)
		return
	}
	if parsed.sessionID != "" && parsed.sessionID != rc.sessionID {
		rc.sessionID = parsed.sessionID
		sid := parsed.sessionID
		if _, err := r.store.Update(id, func(c *Conversation) { c.SessionID = sid }); err != nil {
			slog.Error("storing session id", "conversation", id, "err", err)
		}
	}
	switch {
	case parsed.model == "":
	case parsed.initModel:
		rc.model = ""
	case parsed.model == rc.model:
		parsed.model = ""
	default:
		rc.model = parsed.model
	}
	r.touch(id)
	if res := parsed.result; res != nil && res.Usage != nil {
		turn := costDelta(rc.lastCost, res.Usage.CostUSD)
		rc.lastCost = res.Usage.CostUSD
		res.Usage.TurnCostUSD = &turn
	}
	if parsed.result != nil {
		rc.turnEnded.Store(time.Now().UnixNano())
	}
	rateLimitChanged, release := r.observe(id, parsed)
	if rateLimitChanged {
		r.emit(id, ChatEvent{Kind: ChatKindRateLimit, RateLimit: parsed.rateLimit})
	}
	for _, ev := range parsed.events {
		r.emit(id, ev)
	}
	if slices.ContainsFunc(parsed.events, func(ev ChatEvent) bool { return ev.Kind == ChatKindToolResult }) {
		r.madeProgress(id)
		defer rc.toolResulted.Store(true)
	}
	if release != "" {
		r.releaseClaims(id, release)
	}
	if parsed.rateLimit != nil {
		hold := ""
		if !rc.readUsage.Load() {
			hold = id
		}
		r.wrapupRateLimit(hold, parsed.rateLimit)
		rc.readUsage.Store(true)
	}
	if parsed.result != nil {
		r.wrapupResult(id, parsed.result)
	}
}

// stuckErrorResults is how many error results in a row mark a conversation
// as stuck, so its intent claims are released before the process exits.
const stuckErrorResults = 3

// observe folds a line's degraded-agent signals into the conversation's
// health and, at the end of a turn, its status. It reports whether the rate
// limit status changed and, when the conversation will not go on with its
// intents by itself, why its claims are to be released.
func (r *Runner) observe(id string, p parsedLine) (rateLimitChanged bool, release string) {
	if p.model == "" && !p.initModel && p.rateLimit == nil && p.retry == nil && p.refusal == "" && p.fallback == nil && p.background == nil && p.result == nil {
		return false, ""
	}
	var status string
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		if c.Health == nil {
			c.Health = &ChatHealth{}
		}
		h := c.Health
		before, beforeStatus := *h, c.Status
		defer func() { changed = c.Status != beforeStatus || !reflect.DeepEqual(before, *h) }()
		if p.model != "" {
			h.Model = p.model
			h.ModelMismatch = modelMismatch(h.RequestedModel, p.model)
			// init names the requested model even while a fallback is in
			// effect, so only a message can show the session moved on.
			if h.Fallback != nil && !p.initModel && p.model != h.Fallback.FallbackModel {
				h.Fallback = nil
			}
		}
		if p.initModel && h.Refusal != "" {
			h.Refusal, h.TerminalReason, h.APIError = "", "", ""
		}
		if p.fallback != nil && p.fallback.Scope != localScope {
			// The other model answers the request this one refused.
			h.Fallback, h.Refusal = p.fallback, ""
		}
		if rl := p.rateLimit; rl != nil {
			rateLimitChanged = h.RateLimit == nil || h.RateLimit.Status != rl.Status || h.RateLimit.RateLimitType != rl.RateLimitType
			h.RateLimit = rl
		}
		if p.background != nil {
			if *p.background == 0 && h.BackgroundTasks > 0 && h.Refusal != "" && c.Status == ChatStatusIdle {
				release = ReleaseRefused
			}
			h.BackgroundTasks = *p.background
		}
		if p.retry != nil {
			h.APIRetries++
			h.LastRetryError = p.retry.APIError
		}
		if p.refusal != "" {
			h.Refusal = p.refusal
		}
		// Each turn opens with an init. A message sent during a turn gets one of
		// its own, after the result that set the conversation idle.
		if p.initModel && (c.Status == ChatStatusIdle || c.Status == ChatStatusLimited) {
			c.Status = ChatStatusRunning
		}
		res := p.result
		if res == nil {
			status = c.Status
			return
		}
		h.APIRetries, h.LastRetryError = 0, ""
		if res.StopReason != refusalStop {
			if !res.IsError {
				h.Refusal = ""
			}
		} else if h.Refusal == "" {
			h.Refusal = refusalCategory(nil)
		}
		if res.IsError {
			h.ErrorResults++
			h.TerminalReason, h.APIError = res.TerminalReason, res.APIError
			h.AuthFailed = authFailure(res)
		} else {
			h.ErrorResults = 0
			h.TerminalReason, h.APIError = "", ""
			h.AuthFailed = false
			if h.RateLimit != nil && h.RateLimit.Status == "rejected" {
				h.RateLimit = nil
			}
		}
		c.Status = ChatStatusIdle
		if res.APIError == "usage_limit_reached" {
			c.Status = ChatStatusLimited
		}
		switch {
		case (c.Status == ChatStatusLimited && beforeStatus != ChatStatusLimited) || h.ErrorResults == stuckErrorResults:
			release = ReleaseStuck
		// Background subagents share the claims and may still be working.
		case res.StopReason == refusalStop && h.BackgroundTasks == 0:
			release = ReleaseRefused
		}
		if beforeStatus == ChatStatusHeld {
			// A message sent during this turn waits for the operator's choice.
			c.Status = ChatStatusHeld
		}
		status = c.Status
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation health", "conversation", id, "err", err)
		}
		return false, ""
	}
	if changed {
		r.publishStatus(id, status)
	}
	return rateLimitChanged, release
}

// authFailure reports whether a failed result is about claude's credential:
// none found (no_credential), or one Anthropic turned down, as a 401 or a
// revoked token, which comes as a 403.
func authFailure(res *ChatEvent) bool {
	return res.APIError == "no_credential" || res.APIError == "token_revoked" ||
		res.APIErrorStatus == http.StatusUnauthorized || res.APIErrorType == "authentication_error"
}

// settle records that conversation id has no process.
func (r *Runner) settle(id string) {
	if _, err := r.store.Update(id, func(c *Conversation) {
		if c.Health != nil {
			clearStaleHealth(c.Health, time.Now())
		}
	}); err != nil && !errors.Is(err, ErrConversationNotFound) {
		slog.Error("clearing conversation health", "conversation", id, "err", err)
	}
	r.setStatus(id, ChatStatusIdle)
}

// SettleInterrupted settles the conversations a serve that crashed left
// running and says so in their transcripts. It also drops a held message left
// in a conversation that is not held, as earlier versions left it when the
// operator sent another one. Call it once this serve holds its
// listen address, so that one started by mistake does not touch those of the
// serve already there.
func (r *Runner) SettleInterrupted() {
	convs, err := r.store.List()
	if err != nil {
		slog.Error("listing interrupted conversations", "err", err)
		return
	}
	for _, c := range convs {
		if c.Status == ChatStatusRunning {
			r.settle(c.ID)
			r.emit(c.ID, ChatEvent{Kind: ChatKindNotice, Text: interruptedNotice})
		}
		// The schedule of resumes does not outlive the process.
		if c.Status == ChatStatusLimited && r.resumeAnnounced(c.ID) {
			r.withdrawResume(c.ID, "ARTEX was restarted")
		}
		if c.Status != ChatStatusHeld && c.HeldMessage != "" {
			if _, err := r.store.Update(c.ID, func(c *Conversation) { c.HeldMessage = "" }); err != nil {
				slog.Warn("dropping a stale held message", "conversation", c.ID, "err", err)
				continue
			}
			r.emit(c.ID, ChatEvent{Kind: ChatKindNotice, Text: heldDroppedNotice(c.HeldMessage)})
		}
	}
}

const interruptedNotice = "ARTEX stopped without a clean shutdown while Claude was working, and has restarted. The last tool call may not have run, or not to its end. Send a message to continue."

// clearStaleHealth drops signals that describe a process or limit window that
// is over: retries of a turn that no longer runs, background tasks, and a rate
// limit whose reset time has passed.
func clearStaleHealth(h *ChatHealth, now time.Time) {
	h.APIRetries, h.LastRetryError = 0, ""
	h.BackgroundTasks = 0
	if h.RateLimit != nil && h.RateLimit.ResetsAt > 0 && h.RateLimit.ResetsAt <= now.Unix() {
		h.RateLimit = nil
	}
}

func (r *Runner) emit(id string, ev ChatEvent) {
	emitChatEvent(r.store, r.hub, id, ev)
}

func (r *Runner) setStatus(id, status string) {
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		if status == ChatStatusIdle && (c.Status == ChatStatusLimited || c.Status == ChatStatusHeld) {
			return
		}
		changed = c.Status != status
		c.Status = status
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation status", "conversation", id, "err", err)
		}
		return
	}
	if changed {
		r.publishStatus(id, status)
	}
}

// forceIdle sets a stopped conversation idle, limited and held included,
// dropping a held message.
func (r *Runner) forceIdle(id string) {
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		changed = c.Status != ChatStatusIdle
		c.Status = ChatStatusIdle
		c.HeldMessage = ""
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation status", "conversation", id, "err", err)
		}
		return
	}
	if changed {
		r.publishStatus(id, ChatStatusIdle)
	}
}

func (r *Runner) publishStatus(id, status string) {
	publishGlobal(r.hub, "conversation_status", map[string]string{"id": id, "status": status})
}

func publishGlobal(hub *Hub, eventType string, data any) {
	payload, err := json.Marshal(map[string]any{"type": eventType, "data": data})
	if err != nil {
		return
	}
	hub.Publish(globalTopic, payload)
}

func chatTopic(id string) string {
	return "chat:" + id
}

func emitChatEvent(store *ChatStore, hub *Hub, id string, ev ChatEvent) {
	saved, err := store.AppendEvent(id, ev)
	if errors.Is(err, ErrConversationNotFound) {
		return
	}
	if err != nil {
		slog.Error("appending chat event", "conversation", id, "err", err)
		return
	}
	payload, err := json.Marshal(saved)
	if err != nil {
		return
	}
	hub.Publish(chatTopic(id), payload)
}

type parsedLine struct {
	sessionID string
	model     string
	initModel bool
	fallback  *ChatModelFallback
	rateLimit *ChatRateLimit
	retry     *ChatEvent
	refusal   string
	// background is how many background tasks claude reports running.
	background *int
	result     *ChatEvent
	events     []ChatEvent
}

type claudeLine struct {
	Type            string          `json:"type"`
	Subtype         string          `json:"subtype"`
	SessionID       string          `json:"session_id"`
	ParentToolUseID string          `json:"parent_tool_use_id"`
	UUID            json.RawMessage `json:"uuid"`
	Supersedes      json.RawMessage `json:"supersedes"`
	Message         struct {
		Content     json.RawMessage `json:"content"`
		Model       json.RawMessage `json:"model"`
		StopReason  json.RawMessage `json:"stop_reason"`
		StopDetails json.RawMessage `json:"stop_details"`
	} `json:"message"`
	RateLimitInfo  json.RawMessage `json:"rate_limit_info"`
	StopReason     json.RawMessage `json:"stop_reason"`
	TerminalReason json.RawMessage `json:"terminal_reason"`
	APIError       json.RawMessage `json:"api_error"`
	APIErrorStatus json.RawMessage `json:"api_error_status"`
	APIErrorType   json.RawMessage `json:"api_error_type"`
	IsError        bool            `json:"is_error"`
	Result         string          `json:"result"`
	DurationMS     int64           `json:"duration_ms"`
	NumTurns       int             `json:"num_turns"`
	TotalCostUSD   float64         `json:"total_cost_usd"`
	Usage          struct {
		InputTokens         int `json:"input_tokens"`
		OutputTokens        int `json:"output_tokens"`
		CacheReadTokens     int `json:"cache_read_input_tokens"`
		CacheCreationTokens int `json:"cache_creation_input_tokens"`
	} `json:"usage"`
}

type claudeBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

func parseClaudeLine(line []byte) (parsedLine, error) {
	var l claudeLine
	if err := json.Unmarshal(line, &l); err != nil {
		return parsedLine{}, err
	}
	var out parsedLine
	switch l.Type {
	case "system":
		switch l.Subtype {
		case "init":
			out.sessionID = l.SessionID
			var init struct {
				Model json.RawMessage `json:"model"`
			}
			if json.Unmarshal(line, &init) == nil {
				out.model = rawString(init.Model)
				out.initModel = true
			}
		case "api_retry":
			out.retry = parseAPIRetry(line)
			if out.retry != nil {
				out.events = append(out.events, *out.retry)
			}
		case "model_refusal_fallback":
			out.fallback = parseModelFallback(line)
			if out.fallback != nil {
				out.events = append(out.events, ChatEvent{Kind: ChatKindModelFallback, Text: out.fallback.Reason, Fallback: out.fallback})
			}
		case "model_refusal_no_fallback":
			ev := parseNoFallback(line)
			out.refusal = ev.Refusal.Category
			out.events = append(out.events, ev)
		case "background_tasks_changed":
			out.background = parseBackgroundTasks(line)
		case "informational":
			var n struct {
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(line, &n) == nil {
				if text := rawString(n.Content); text != "" {
					out.events = append(out.events, ChatEvent{Kind: ChatKindNotice, Text: text})
				}
			}
		}
	case "rate_limit_event":
		out.rateLimit = parseRateLimitInfo(l.RateLimitInfo)
	case "assistant", "user":
		if l.Type == "assistant" {
			// A subagent can run on another model than the conversation's.
			if m := rawString(l.Message.Model); m != syntheticModel && l.ParentToolUseID == "" {
				out.model = m
			}
			if rawString(l.Message.StopReason) == refusalStop && l.ParentToolUseID == "" {
				out.refusal = refusalCategory(l.Message.StopDetails)
			}
		}
		var blocks []claudeBlock
		if json.Unmarshal(l.Message.Content, &blocks) != nil {
			return out, nil
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				if l.Type == "assistant" {
					out.events = append(out.events, ChatEvent{Kind: ChatKindText, Text: b.Text})
				}
			case "thinking":
				out.events = append(out.events, ChatEvent{Kind: ChatKindThinking, Text: b.Thinking})
			case "tool_use":
				out.events = append(out.events, ChatEvent{Kind: ChatKindToolUse, ToolID: b.ID, ToolName: b.Name, Input: b.Input})
			case "tool_result":
				out.events = append(out.events, ChatEvent{Kind: ChatKindToolResult, ToolID: b.ToolUseID, Text: flattenContent(b.Content), IsError: b.IsError})
			}
		}
		var supersedes []string
		_ = json.Unmarshal(l.Supersedes, &supersedes)
		for i := range out.events {
			out.events[i].ParentToolUseID = l.ParentToolUseID
			out.events[i].MessageID = rawString(l.UUID)
			out.events[i].Supersedes = supersedes
		}
	case "result":
		out.sessionID = l.SessionID
		ev := ChatEvent{
			Kind:           ChatKindResult,
			Text:           l.Result,
			IsError:        l.IsError,
			StopReason:     rawString(l.StopReason),
			TerminalReason: rawString(l.TerminalReason),
			APIError:       rawString(l.APIError),
			APIErrorStatus: rawInt(l.APIErrorStatus),
			APIErrorType:   rawString(l.APIErrorType),
			Usage: &ChatUsage{
				InputTokens:         l.Usage.InputTokens,
				OutputTokens:        l.Usage.OutputTokens,
				CacheReadTokens:     l.Usage.CacheReadTokens,
				CacheCreationTokens: l.Usage.CacheCreationTokens,
				CostUSD:             l.TotalCostUSD,
				DurationMS:          l.DurationMS,
				NumTurns:            l.NumTurns,
			},
		}
		out.result = &ev
		out.events = append(out.events, ev)
	}
	return out, nil
}

// parseRateLimitInfo reads a rate_limit_event's rate_limit_info. Several of
// its fields are undocumented, so a field of an unexpected shape is dropped
// rather than failing the line.
func parseRateLimitInfo(raw json.RawMessage) *ChatRateLimit {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	var rl ChatRateLimit
	if json.Unmarshal(fields["status"], &rl.Status) != nil || rl.Status == "" {
		return nil
	}
	_ = json.Unmarshal(fields["rateLimitType"], &rl.RateLimitType)
	var util float64
	if json.Unmarshal(fields["utilization"], &util) == nil {
		rl.Utilization = &util
	}
	rl.ResetsAt = int64(rawInt(fields["resetsAt"]))
	var windows map[string]json.RawMessage
	if json.Unmarshal(fields["unifiedWindows"], &windows) == nil {
		for name, w := range windows {
			var wf map[string]json.RawMessage
			var cw ChatRateWindow
			if json.Unmarshal(w, &wf) != nil || json.Unmarshal(wf["utilization"], &cw.Utilization) != nil {
				continue
			}
			cw.ResetsAt = int64(rawInt(wf["resetsAt"]))
			_ = json.Unmarshal(wf["status"], &cw.Status)
			if rl.Windows == nil {
				rl.Windows = make(map[string]ChatRateWindow)
			}
			rl.Windows[name] = cw
		}
	}
	return &rl
}

func parseAPIRetry(line []byte) *ChatEvent {
	var r struct {
		Attempt      json.RawMessage `json:"attempt"`
		MaxRetries   json.RawMessage `json:"max_retries"`
		RetryDelayMS json.RawMessage `json:"retry_delay_ms"`
		ErrorStatus  json.RawMessage `json:"error_status"`
		Error        json.RawMessage `json:"error"`
	}
	if json.Unmarshal(line, &r) != nil {
		return nil
	}
	delay := time.Duration(rawInt(r.RetryDelayMS)) * time.Millisecond
	return &ChatEvent{
		Kind:           ChatKindAPIRetry,
		Text:           fmt.Sprintf("API retry %d/%d in %s", rawInt(r.Attempt), rawInt(r.MaxRetries), delay),
		APIError:       rawString(r.Error),
		APIErrorStatus: rawInt(r.ErrorStatus),
	}
}

// parseBackgroundTasks counts the tasks of a background_tasks_changed event,
// which lists every one still running. Ambient ones are claude's own.
func parseBackgroundTasks(line []byte) *int {
	var b struct {
		Tasks []struct {
			Ambient bool `json:"ambient"`
		} `json:"tasks"`
	}
	if json.Unmarshal(line, &b) != nil {
		return nil
	}
	n := 0
	for _, t := range b.Tasks {
		if !t.Ambient {
			n++
		}
	}
	return &n
}

// localScope is the scope of a fallback that answered only one subagent or
// side request. Any other, a missing one included, moved the session.
const localScope = "local"

func parseModelFallback(line []byte) *ChatModelFallback {
	var f struct {
		OriginalModel json.RawMessage `json:"original_model"`
		FallbackModel json.RawMessage `json:"fallback_model"`
		Scope         json.RawMessage `json:"scope"`
		Category      json.RawMessage `json:"api_refusal_category"`
		Content       json.RawMessage `json:"content"`
	}
	if json.Unmarshal(line, &f) != nil {
		return nil
	}
	fb := &ChatModelFallback{
		OriginalModel: rawString(f.OriginalModel),
		FallbackModel: rawString(f.FallbackModel),
		Category:      rawString(f.Category),
		Scope:         rawString(f.Scope),
		Reason:        rawString(f.Content),
	}
	if fb.FallbackModel == "" {
		return nil
	}
	return fb
}

// rawString and rawInt read optional stream-json fields leniently, so a field
// of an unexpected type reads as empty instead of failing the whole line.
func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func rawInt(raw json.RawMessage) int {
	var f float64
	if json.Unmarshal(raw, &f) != nil {
		return 0
	}
	return int(f)
}

// refusalStop is the stop_reason of a message or turn the model declined.
const refusalStop = "refusal"

func refusalCategory(raw json.RawMessage) string {
	var d struct {
		Category string `json:"category"`
	}
	if json.Unmarshal(raw, &d) == nil && d.Category != "" {
		return d.Category
	}
	return "unspecified"
}

// parseNoFallback reads a model_refusal_no_fallback event, which Claude Code
// sends only for the conversation's own requests. Its content can be empty.
func parseNoFallback(line []byte) ChatEvent {
	var e struct {
		OriginalModel json.RawMessage `json:"original_model"`
		Category      json.RawMessage `json:"api_refusal_category"`
		Explanation   json.RawMessage `json:"api_refusal_explanation"`
		Content       json.RawMessage `json:"content"`
	}
	_ = json.Unmarshal(line, &e)
	return ChatEvent{
		Kind: ChatKindRefusal,
		Text: cmp.Or(rawString(e.Content), rawString(e.Explanation)),
		Refusal: &ChatRefusal{
			Model:    rawString(e.OriginalModel),
			Category: cmp.Or(rawString(e.Category), refusalCategory(nil)),
		},
	}
}

// syntheticModel is the model claude puts on assistant messages it writes
// itself, such as an API error notice.
const syntheticModel = "<synthetic>"

var modelFamilies = map[string]bool{"opus": true, "sonnet": true, "haiku": true, "fable": true, "mythos": true}

// modelMismatch reports whether claude runs a model other than the one
// requested. An alias is compared by family and a full claude- ID by
// equality, ignoring a context suffix such as [1m]. A request it cannot
// resolve, or a model name that is not a claude- ID (as a gateway may
// report), is never flagged.
func modelMismatch(requested, actual string) bool {
	req, act := modelID(requested), modelID(actual)
	rest, ok := strings.CutPrefix(act, "claude-")
	if req == "" || !ok {
		return false
	}
	if modelFamilies[req] {
		family, _, _ := strings.Cut(rest, "-")
		return family != req
	}
	if strings.HasPrefix(req, "claude-") {
		return req != act
	}
	return false
}

// modelID is a model name without its context suffix, such as [1m].
func modelID(name string) string {
	id, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "[")
	return id
}

func flattenContent(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return string(raw)
	}
	var b bytes.Buffer
	for _, p := range parts {
		// Notes for the model, which would keep the page from showing a result
		// before them as JSON.
		if p.Text != tools.BlockDataNote && p.Text != tools.TimelineDataNote {
			b.WriteString(p.Text)
		}
	}
	return b.String()
}
