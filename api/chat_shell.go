package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"gopkg.in/yaml.v3"
)

// Values of ARTEX_CHAT_SHELL.
const (
	ShellAuto = "auto"
	ShellOn   = "on"
	ShellOff  = "off"
)

// DefaultExecID is where the uids and gids Bash commands run as start when
// the runner can drop privileges. They are numbers, not accounts: the kernel
// accepts any.
const DefaultExecID = 10001

// execIDRange is how many ids, counting from the base, conversations'
// executor ids are taken from. The default range, 10001 to 60000, stays
// below nobody (65534).
const execIDRange = 50000

// ShellConfig is how the runner gives conversations a Bash tool and
// capture_command_output.
type ShellConfig struct {
	Enabled bool
	// Capture offers conversations capture_command_output, which runs
	// commands as the server's own user unless the server runs as root on
	// Linux, where it drops to the base executor uid.
	Capture bool
	// Drop runs every Bash command as a uid and gid of the conversation's
	// own, taken from the range starting at UID and GID, instead of the
	// server's user, so a command cannot read the data directory's secrets,
	// the claude login or another conversation's workspace.
	Drop     bool
	UID, GID int
	// NoNewPrivs runs the dropped commands under tools.ConfineExecutor, so
	// no file-capability program such as nmap gives them CAP_NET_RAW and
	// with it packet sockets, which bypass the executor egress firewall, as
	// do the kinds of socket its filter refuses.
	NoNewPrivs bool
	// Accounts adds an /etc/passwd and /etc/group entry for each executor
	// id, so tools that look up the current user, such as ssh, work.
	Accounts bool
}

// ResolveShell reads ARTEX_CHAT_SHELL, ARTEX_EXEC_UID, ARTEX_EXEC_GID and
// ARTEX_EXEC_ACCOUNTS.
// auto, the default, turns the shell on only where the server runs as root
// on Linux, since only there can each command drop to the executor
// identity. on turns it on anyway, without the drop when not root, and
// returns a warning saying so. off turns the shell off. Without the drop,
// only on offers capture_command_output too, since its commands would run
// as the server's user.
func ResolveShell(getenv func(string) string, euid int) (ShellConfig, string, error) {
	cfg := ShellConfig{UID: DefaultExecID, GID: DefaultExecID}
	for _, v := range []struct {
		name string
		dst  *int
	}{{"ARTEX_EXEC_UID", &cfg.UID}, {"ARTEX_EXEC_GID", &cfg.GID}} {
		s := strings.TrimSpace(getenv(v.name))
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 || n > 1<<31-1-execIDRange {
			return ShellConfig{}, "", fmt.Errorf("%s=%q is not an unprivileged id (a number above 0) that leaves room for %d more", v.name, s, execIDRange)
		}
		*v.dst = n
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv("ARTEX_EXEC_ACCOUNTS"))); v {
	case "", "0", "false":
	case "1", "true":
		cfg.Accounts = true
	default:
		return ShellConfig{}, "", fmt.Errorf("ARTEX_EXEC_ACCOUNTS=%q must be 1 or 0", v)
	}
	canDrop := runtime.GOOS == "linux" && euid == 0
	switch mode := strings.ToLower(strings.TrimSpace(getenv("ARTEX_CHAT_SHELL"))); mode {
	case "", ShellAuto:
		cfg.Enabled, cfg.Drop, cfg.Capture = canDrop, canDrop, canDrop
	case ShellOn:
		cfg.Enabled, cfg.Drop, cfg.Capture = true, canDrop, true
		if !canDrop {
			return cfg, "ARTEX_CHAT_SHELL=on without root on Linux: chat agents' Bash and capture_command_output commands run as the server's own user and can read the data directory, including every conversation's identity token", nil
		}
	case ShellOff:
		cfg.Capture = canDrop
	default:
		return ShellConfig{}, "", fmt.Errorf("ARTEX_CHAT_SHELL=%q must be auto, on or off", mode)
	}
	return cfg, "", nil
}

const (
	hookTokenDir    = "runner-hooks"
	oldHookToken    = "runner-scope-token"
	execIDsFile     = "exec-ids.json"
	scopeTokenHdr   = "X-Artex-Runner-Token"
	maxScopeTargets = 64
)

// SetShell sets whether the runner's conversations get the Bash tool and
// capture_command_output. With Bash, each conversation gets its own wrapper
// for Claude Code to run every Bash command and hook through when it starts.
func (r *Runner) SetShell(cfg ShellConfig) error {
	if !cfg.Enabled {
		r.shell = ShellConfig{Capture: cfg.Capture}
		return nil
	}
	if r.hookURL == "" {
		return errors.New("the chat shell needs the runner hook: call SetHooks first")
	}
	dir := filepath.Join(r.dataDir, "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, legacy := range []string{"shell-env", "shell-prefix.sh"} {
		if err := os.Remove(filepath.Join(dir, legacy)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if cfg.Drop {
		if err := r.prepareDrop(); err != nil {
			return err
		}
	}
	r.shell = cfg
	return nil
}

// Shell is the configuration SetShell last set.
func (r *Runner) Shell() ShellConfig {
	return r.shell
}

// writeShellScript writes the wrapper conversation id's claude runs every
// Bash command through: artex-cc exec-shell, which keeps only an
// allowlisted environment, adds the conversation's shell env file, and
// applies drop, its --drop option or empty.
func (r *Runner) writeShellScript(id, drop string) error {
	script := fmt.Sprintf("#!/bin/sh\nexec %s exec-shell %s--env %s \"$1\"\n", shellQuote(r.shellExe), drop, shellQuote(r.shellEnvPath(id)))
	return os.WriteFile(r.shellScriptPath(id), []byte(script), 0o700) //nolint:gosec // the server's user runs it as Claude Code's shell prefix
}

func (r *Runner) shellScriptPath(id string) string {
	return filepath.Join(r.dataDir, "chat-mcp", id+".shell.sh")
}

func (r *Runner) shellEnvPath(id string) string {
	return filepath.Join(r.dataDir, "chat-mcp", id+".shell-env")
}

// Forget removes what the runner keeps for conversation id outside its
// workspace once the conversation is deleted: its shell wrapper, env file
// and hook token.
func (r *Runner) Forget(id string) {
	r.stopProcess(id) // One a send started while the conversation was being deleted.
	for _, p := range []string{r.shellScriptPath(id), r.shellEnvPath(id), r.hookTokenPath(id)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // id is a UUID-validated conversation id
			slog.Warn("removing a deleted conversation's shell file", "path", p, "err", err)
		}
	}
}

// prepareShell writes conversation id's shell env file, and its wrapper
// when commands keep the server's user; with Drop, chownWorkspace writes it.
func (r *Runner) prepareShell(id string) error {
	if !r.shell.Enabled {
		return nil
	}
	env := strings.Join(r.proxyEnv(id), "\n")
	if env != "" {
		env += "\n"
	}
	if err := os.WriteFile(r.shellEnvPath(id), []byte(env), 0o600); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return err
	}
	if r.shell.Drop {
		return nil
	}
	return r.writeShellScript(id, "")
}

// RunnerProxy routes conversations through the recording proxy.
type RunnerProxy struct {
	// Env is the proxy and CA variables from tools.ProxyEnv.
	Env []string
	// TaggedURL is the proxy URL carrying label's attribution tag.
	TaggedURL func(label string) (string, error)
	// Agent gives claude itself the variables, not only its Bash commands.
	Agent bool
	// Listeners are the addresses the recording proxy and the SOCKS5
	// listener listen on, which the scope gate does not count as targets.
	Listeners []string
}

// SetProxy routes conversations' traffic through the recording proxy, each
// tagged with its chat/<id> identity: Bash commands through the shell env
// file and, with p.Agent, claude itself and every process it starts, so its
// web tools are recorded and its Anthropic API traffic goes to the anthropic
// stream.
func (r *Runner) SetProxy(p RunnerProxy) {
	r.proxy = p
}

// proxyEnv is conversation id's proxy and CA variables, or nil without a
// proxy. Without a tag key the URL stays untagged.
func (r *Runner) proxyEnv(id string) []string {
	if len(r.proxy.Env) == 0 {
		return nil
	}
	if r.proxy.TaggedURL != nil {
		if u, err := r.proxy.TaggedURL(conversationIdentity(id)); err == nil {
			return tools.WithProxyURL(r.proxy.Env, u)
		}
	}
	return r.proxy.Env
}

// agentEnv is what Start adds to claude's own environment for the proxy.
// Claude Code's telemetry, error reporting and update checks are turned off,
// so they do not land in the target store under the conversation's tag with
// their API keys.
func (r *Runner) agentEnv(id string) []string {
	if !r.proxy.Agent {
		return nil
	}
	env := r.proxyEnv(id)
	if env == nil {
		return nil
	}
	return append(slices.Clone(env), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
}

var claudeVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// HookFailureBlocks reports claude's version and whether it blocks a tool
// call whose hook fails, as 2.1.295 and later do.
func (r *Runner) HookFailureBlocks(ctx context.Context) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.claudeBin, "--version") //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", false, err
	}
	m := claudeVersion.FindStringSubmatch(string(out))
	if m == nil {
		return "", false, fmt.Errorf("claude --version printed %.80q", out)
	}
	v := make([]int, 3)
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return m[0], slices.Compare(v, []int{2, 1, 295}) >= 0, nil
}

// SetHooks gives every conversation a PreToolUse hook on all tools that asks
// url, the server's /runner/pretooluse endpoint, whether a call may run.
// Claude Code starts the hook itself, not through the shell prefix, so it runs
// as the server's user, out of the executors' reach. Each conversation's hook
// sends a token of its own, which names the conversation the server answers
// for, in a file only the server's user can read.
func (r *Runner) SetHooks(url string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate the artex-cc binary: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	dir := filepath.Join(r.dataDir, hookTokenDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit
		return err
	}
	if err := os.Remove(filepath.Join(r.dataDir, oldHookToken)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	r.shellExe, r.hookKey, r.hookURL = exe, key, url
	return nil
}

// HookToken is the token conversation id's hook sends, empty without hooks.
func (r *Runner) HookToken(id string) string {
	if r.hookKey == nil {
		return ""
	}
	m := hmac.New(sha256.New, r.hookKey)
	m.Write([]byte(id))
	return id + "." + hex.EncodeToString(m.Sum(nil))
}

// hookConversation is the conversation token was issued to.
func (r *Runner) hookConversation(token string) (string, bool) {
	i := strings.LastIndexByte(token, '.')
	if r.hookKey == nil || i < 0 {
		return "", false
	}
	id := token[:i]
	return id, hmac.Equal([]byte(token), []byte(r.HookToken(id)))
}

func (r *Runner) hookTokenPath(id string) string {
	return filepath.Join(r.dataDir, hookTokenDir, id)
}

// writeHookToken writes conversation id's hook token where its hook reads
// it. It replaces the file, since earlier versions made it readable by the
// conversation's executor.
func (r *Runner) writeHookToken(id string) error {
	path := r.hookTokenPath(id)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // id is a UUID-validated conversation id
		return err
	}
	return os.WriteFile(path, []byte(r.HookToken(id)), 0o600) //nolint:gosec // id is a UUID-validated conversation id
}

func (r *Runner) prepareDrop() error {
	// The executor needs to reach its own workspace below chat-workspaces,
	// not list the others.
	ws := filepath.Join(r.dataDir, chatWorkspacesDir)
	if err := os.MkdirAll(ws, 0o711); err != nil { //nolint:gosec // traverse only
		return err
	}
	sweepPycacheAside(pycachePrefix, ws)
	return os.Chmod(ws, 0o711) //nolint:gosec // traverse only
}

// shellArgs and shellEnv are what Start adds for the Bash tool.
func (r *Runner) shellArgs() []string {
	if !r.shell.Enabled {
		return nil
	}
	return []string{"Bash"}
}

// disallowedTools is what Start turns off, comma-separated: Monitor and
// PowerShell, which run commands outside the scope gate and the privilege
// drop, Bash without the chat shell, since Claude Code runs commands it
// reads as read-only without permission, and capture_command_output unless
// the conversations may run commands.
func (r *Runner) disallowedTools() string {
	tools := []string{"Monitor", "PowerShell"}
	if !r.shell.Enabled {
		tools = append(tools, "Bash")
	}
	if !r.shell.Capture {
		tools = append(tools, captureTool)
	}
	return strings.Join(tools, ",")
}

// noCommandsNote tells a conversation without Bash or capture_command_output
// why, so it does not look for another way to run commands.
const noCommandsNote = "Command execution is not available in this setup: this ARTEX server cannot run commands as a separate unprivileged user, so it offers neither Bash nor capture_command_output. Do not try to run shell commands or look for another way to; use the other ARTEX tools, and if the work needs a command run, tell the operator."

func (r *Runner) shellEnv(id string) []string {
	if !r.shell.Enabled {
		return nil
	}
	return []string{"CLAUDE_CODE_SHELL_PREFIX=" + r.shellScriptPath(id)}
}

// A hook call waits for an approval when a rule asks for one. The server ends
// that wait first, then the hook gives up on the server, and Claude Code's own
// timeout comes last, since it lets the call run.
const (
	MaxApprovalTimeout = time.Hour
	HookDeadline       = MaxApprovalTimeout + time.Minute
	hookTimeout        = HookDeadline + time.Minute
)

// shellHooks is the settings' hooks block: a PreToolUse hook on every tool
// that the server answers; see RunnerHookHandler.
func (r *Runner) shellHooks(id string) map[string]any {
	if r.hookURL == "" {
		return nil
	}
	return map[string]any{
		"PreToolUse": []any{map[string]any{
			"matcher": "*",
			"hooks": []any{map[string]any{
				"type": "command", "command": r.shellExe,
				// With args, Claude Code starts the command without a shell or the shell prefix.
				"args":    []string{"hook", "pre-tool-use", "--url", r.hookURL, "--token-file", r.hookTokenPath(id)},
				"timeout": int(hookTimeout / time.Second),
				// Without it, Claude Code runs the call when the hook is killed or cannot start.
				"onFailure": "block",
			}},
		}},
	}
}

const (
	gateBeforeUsage = "Blocked: ARTEX checks this session's usage limits before it runs shell commands, web searches and fetches, or ARTEX tools that change state, and claude reports them only after the session's first tool result. Run the call again."
	gateHeld        = "Blocked: this session started over a wrap-up threshold and is paused until the operator chooses whether to proceed."
	// usageGrace is how long the gate waits, after the first tool result,
	// for the usage reading claude sends right after it, if it sends one.
	usageGrace = 2 * time.Second
)

// usageGate is why a conversation may not run a shell command, a web search
// or fetch, or a state-changing ARTEX tool yet, or empty. Before its process
// reports a tool result, claude has sent no usage reading, so a call could
// act in a session the runner would hold; one that is being held may not act
// at all. Without readings, as with an API key, only the first call waits for
// a tool result.
func (r *Runner) usageGate(ctx context.Context, id string) string {
	w := r.wrapup
	if w == nil || !tools.WrapupAutomatic {
		return ""
	}
	r.mu.Lock()
	rc := r.processes[id]
	r.mu.Unlock()
	if rc == nil {
		return ""
	}
	if !rc.readUsage.Load() && !rc.noReadings.Load() {
		if !rc.toolResulted.Load() {
			return gateBeforeUsage
		}
		t := time.NewTimer(usageGrace)
		defer t.Stop()
		for !rc.readUsage.Load() {
			select {
			case <-ctx.Done():
				return gateBeforeUsage
			case <-t.C:
				rc.noReadings.Store(true)
				return ""
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.holding[id] {
		return gateHeld
	}
	return ""
}

// chownWorkspace hands conversation id's workspace, dir, to the
// conversation's own executor ids, so its Bash commands can work there and
// no other conversation's can, and writes the wrapper that drops to them.
// What an earlier executor id in the range owned there, such as the single
// id every conversation shared before, moves to the new one.
func (r *Runner) chownWorkspace(id, dir string) error {
	if !r.shell.Drop {
		return nil
	}
	r.execMu.Lock()
	defer r.execMu.Unlock()
	off, err := r.execOffset(id)
	if err != nil {
		return err
	}
	uid, gid := r.shell.UID+off, r.shell.GID+off
	info, err := os.Lstat(dir) //nolint:gosec // dir is the workspace of a UUID-validated conversation id
	if err != nil {
		return err
	}
	if owner, ok := fileOwner(info); ok && owner != uid && owner >= r.shell.UID && owner < r.shell.UID+execIDRange {
		if err := migrateWorkspace(dir, owner, uid, gid); err != nil {
			return fmt.Errorf("move workspace %s from executor uid %d to %d: %w", id, owner, uid, err)
		}
	}
	if err := lchown(dir, uid, gid); err != nil {
		return err
	}
	if err := pycacheDir(pycachePrefix, dir, uid, gid, func(o int) bool { return o >= r.shell.UID && o < r.shell.UID+execIDRange }); err != nil {
		slog.Warn("no Python bytecode directory for the workspace; py_compile there will fail", "conversation", id, "err", err)
	}
	if r.shell.Accounts {
		if err := addExecAccount(passwdFile, groupFile, uid, gid, dir); err != nil {
			return fmt.Errorf("add the executor account: %w", err)
		}
	}
	drop := fmt.Sprintf("--drop %d %d ", uid, gid)
	if r.shell.NoNewPrivs {
		drop += "--no-new-privs "
	}
	return r.writeShellScript(id, drop)
}

// execIDTable records each conversation's offset from the executor base
// ids. Offsets are never reused, and 0, the id every conversation shared
// before, is never given out, so a workspace not yet moved off it stays out
// of every new conversation's reach.
type execIDTable struct {
	Next int            `json:"next"`
	IDs  map[string]int `json:"ids"`
}

// execOffset is conversation id's offset, allocating the next one on first
// use. The caller holds execMu.
func (r *Runner) execOffset(id string) (int, error) {
	if r.execIDs == nil {
		t, err := r.loadExecIDs()
		if err != nil {
			return 0, err
		}
		r.execIDs = t
	}
	t := r.execIDs
	if off, ok := t.IDs[id]; ok {
		return off, nil
	}
	if t.Next >= execIDRange {
		return 0, fmt.Errorf("all %d executor ids from ARTEX_EXEC_UID are taken", execIDRange-1)
	}
	t.IDs[id] = t.Next
	t.Next++
	data, err := json.Marshal(t)
	if err != nil {
		return 0, err
	}
	path := filepath.Join(r.dataDir, "chat-mcp", execIDsFile)
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil { //nolint:gosec // fixed name in the data dir
		return 0, err
	}
	if err := os.Rename(path+".tmp", path); err != nil { //nolint:gosec // fixed name in the data dir
		return 0, err
	}
	return t.IDs[id], nil
}

// execIDsOf is conversation id's executor uid and gid, or zeros when it has
// none.
func (r *Runner) execIDsOf(id string) (int, int) {
	r.execMu.Lock()
	defer r.execMu.Unlock()
	if r.execIDs == nil {
		t, err := r.loadExecIDs()
		if err != nil {
			return 0, 0
		}
		r.execIDs = t
	}
	off, ok := r.execIDs.IDs[id]
	if !ok {
		return 0, 0
	}
	return r.shell.UID + off, r.shell.GID + off
}

// loadExecIDs reads the table. A workspace it has no record of that an
// executor id in the range already owns keeps that id, so a lost or
// restored table neither hands a live workspace's id to a new conversation
// nor moves the workspace.
func (r *Runner) loadExecIDs() (*execIDTable, error) {
	t := &execIDTable{}
	b, err := os.ReadFile(filepath.Join(r.dataDir, "chat-mcp", execIDsFile)) //nolint:gosec // fixed name in the data dir
	switch {
	case err == nil:
		if err := json.Unmarshal(b, t); err != nil {
			return nil, fmt.Errorf("read %s: %w", execIDsFile, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	if t.IDs == nil {
		t.IDs = map[string]int{}
	}
	t.Next = max(t.Next, 1)
	used := map[int]bool{}
	for _, off := range t.IDs {
		used[off] = true
		t.Next = max(t.Next, off+1)
	}
	entries, err := os.ReadDir(filepath.Join(r.dataDir, chatWorkspacesDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if _, ok := t.IDs[e.Name()]; ok || !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		owner, ok := fileOwner(info)
		off := owner - r.shell.UID
		if !ok || off < 1 || off >= execIDRange || used[off] {
			continue
		}
		t.IDs[e.Name()], used[off] = off, true
		t.Next = max(t.Next, off+1)
	}
	return t, nil
}

var lchown = os.Lchown

var pycachePrefix = tools.PythonPycachePrefix

var removeOldPycache = func(path string) {
	go func() {
		if err := os.RemoveAll(path); err != nil { //nolint:gosec // a leaf pycacheDir renamed aside below the root-owned prefix
			slog.Warn("removing an old Python bytecode directory failed", "path", path, "err", err)
		}
	}()
}

// pycacheDir gives the executor uid and gid a fresh, empty directory where
// Python's pycache prefix mirrors workspace dir, so py_compile on a
// workspace file works while the rest of the prefix, the prebuilt system
// modules included, stays root's. It is outside the workspace, so nothing
// unpacked there lands in it, and it is replaced on each start, so bytecode
// does not outlive the conversation's process. Without the prefix it does
// nothing.
//
// It runs as root, so it refuses what could make it remove or chown the
// system cache: a workspace reached through a symlink, a mirror directory
// that already holds a file (the system cache does, the directories made
// here never do), and an existing leaf no executor owns. The old leaf is
// renamed aside and removed in the background, which can take seconds.
func pycacheDir(prefix, dir string, uid, gid int, executorOwned func(int) bool) error {
	if fi, err := os.Lstat(prefix); err != nil || !fi.IsDir() {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil {
		return err
	} else if real != abs {
		return fmt.Errorf("workspace %s is reached through a symlink", abs)
	}
	leaf := filepath.Join(prefix, abs)
	if err := checkPycacheMirror(prefix, filepath.Dir(leaf)); err != nil {
		return err
	}
	if fi, err := os.Lstat(leaf); err == nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
		owner, ok := fileOwner(fi)
		if !fi.IsDir() || !ok || !executorOwned(owner) {
			return fmt.Errorf("%s exists and no executor owns it", leaf)
		}
		var b [8]byte
		_, _ = rand.Read(b[:])
		old := filepath.Join(filepath.Dir(leaf), "."+filepath.Base(leaf)+".old-"+hex.EncodeToString(b[:]))
		if err := os.Rename(leaf, old); err != nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
			return err
		}
		removeOldPycache(old)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(leaf), 0o711); err != nil { //nolint:gosec // traverse only, as for the workspaces, so no executor lists conversation ids
		return err
	}
	if err := os.Mkdir(leaf, 0o700); err != nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
		return err
	}
	return lchown(leaf, uid, gid)
}

// checkPycacheMirror refuses a mirror directory, or one above it below
// prefix, that is not a plain directory or that holds files, since the
// system cache does and the directories pycacheDir makes never do.
func checkPycacheMirror(prefix, mirror string) error {
	rel, err := filepath.Rel(prefix, mirror)
	if err != nil {
		return err
	}
	p := prefix
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, part)
		entries, err := os.ReadDir(p) //nolint:gosec // a mirror directory below the root-owned prefix
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
		for _, e := range entries {
			if !e.IsDir() {
				return fmt.Errorf("%s holds files, so it is not one of the executors' directories", p)
			}
		}
	}
	return nil
}

// sweepPycacheAside removes the leaves pycacheDir renamed aside for any
// conversation below workspaces whose removal a crash or restart cut short.
func sweepPycacheAside(prefix, workspaces string) {
	if fi, err := os.Lstat(prefix); err != nil || !fi.IsDir() {
		return
	}
	abs, err := filepath.Abs(workspaces)
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil || real != abs {
		return
	}
	mirror := filepath.Join(prefix, abs)
	if err := checkPycacheMirror(prefix, mirror); err != nil {
		slog.Warn("not sweeping old Python bytecode directories", "err", err)
		return
	}
	entries, _ := os.ReadDir(mirror) //nolint:gosec // a mirror directory below the root-owned prefix
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), ".old-") {
			removeOldPycache(filepath.Join(mirror, e.Name()))
		}
	}
}

// migrateWorkspace gives everything below dir that uid from owns to uid and
// gid. It never follows a symlink, and leaves what anyone else owns, such as
// a hard link to a file outside, alone.
func migrateWorkspace(dir string, from, uid, gid int) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error { //nolint:gosec // dir is a conversation workspace
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if owner, ok := fileOwner(info); ok && owner == from {
			return lchown(path, uid, gid)
		}
		return nil
	})
}

var (
	passwdFile = "/etc/passwd"
	groupFile  = "/etc/group"
)

// addExecAccount adds a passwd entry for uid, with home as its home
// directory, and a group entry for gid, unless either id has one.
func addExecAccount(passwd, group string, uid, gid int, home string) error {
	line := fmt.Sprintf("artex-exec-%d:x:%d:%d:ARTEX chat executor:%s:/sbin/nologin", uid, uid, gid, home)
	if err := appendAccount(passwd, uid, line); err != nil {
		return err
	}
	return appendAccount(group, gid, fmt.Sprintf("artex-exec-%d:x:%d:", gid, gid))
}

func appendAccount(path string, id int, line string) error {
	b, err := os.ReadFile(path) //nolint:gosec // /etc/passwd or /etc/group
	if err != nil {
		return err
	}
	want := strconv.Itoa(id)
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[2] == want {
			return nil
		}
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // /etc/passwd or /etc/group
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var (
	urlTarget      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>|;&()]+`)
	ipv4Target     = regexp.MustCompile(`(?:^|[^\w.])((?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){3})(?:/(\d{1,2})|-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3}))?`)
	ipv4PortTarget = regexp.MustCompile(`(?:^|[^\w.:/\\-])((?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,2}):(\d{1,5})`)
	urlHostChars   = regexp.MustCompile(`^[A-Za-z0-9._%:\x{80}-\x{10ffff}-]+$`)
	hostPortTarget = regexp.MustCompile(`(?i)(?:^|[^\w.@/\x{80}-\x{10ffff}-])((?:[a-z0-9\x{80}-\x{10ffff}](?:[a-z0-9\x{80}-\x{10ffff}-]*[a-z0-9\x{80}-\x{10ffff}])?\.)+[a-z\x{80}-\x{10ffff}][a-z0-9\x{80}-\x{10ffff}-]*[a-z0-9\x{80}-\x{10ffff}]|localhost):(\d{1,5})\b`)
	portSuffix     = regexp.MustCompile(`^:(\d{1,5})(?:$|[^\w.:])`)
	socketConnect  = regexp.MustCompile(`\b(?:connect|connect_ex|create_connection)\(\s*\(\s*['"]([^'"\s]+)['"]\s*,`)
)

// bindFlags are the flags, and words, after which an address names one a
// server listens on: gunicorn -b, docker -p, mkdocs --dev-addr, ssh -L, -D
// and -R, php -S and Django's runserver among others.
var bindFlags = []string{"-b", "--bind", "--bind-address", "-l", "--listen", "--listen-address", "-p", "--publish", "-L", "-D", "-R", "-S", "--dev-addr", "runserver"}

// maxBindFlagLookBack bounds how far before an address unspecifiedConnect
// looks for a bind flag, so a long run of addresses stays linear.
const maxBindFlagLookBack = 64

// shellCommand is a Bash command the gate checks, with the command lines
// nested in it, the scripts it runs, the notes it feeds to a program that
// runs them, the targets of the config files it names and all the targets it
// names, found once for both the target and the risk check. reads counts the
// files the gate tried to read for it and readBytes the script text it scans,
// and tooManyReads is set when one more file was wanted past maxGateReads or
// the scripts hold more than maxGateBytes; wideGlob when a wildcard matches
// more files than maxGlobMatches or is longer than maxGlobPattern;
// hostsLimited is set when its ssh config, nested command lines, wrappers or
// brace expansions go past what the gate follows; unbalanced when a command line leaves a quote, substitution
// or heredoc open; manySegments when one holds more than maxSegments
// commands; stdinUnread when a shell, an interpreter or a list option such as
// nmap -iL reads input the gate cannot see; feedUnread what of an xargs
// command the gate does not read; usesParallel when it runs GNU parallel with
// more than a local program; substUnread when a shell or eval runs a command
// line built from a substitution; unknownHost when a network tool is given a
// host the gate cannot know before the command runs; unquoted, sshToken,
// unreadConfig, unreadHelper, unknownRun, unknownList and splitsOdd as
// hostScan sets them, each of these to what the gate could not read; and
// unreadScript names a script it runs that the gate cannot read, unreadPath
// where it looked first, and scriptTwice one that the command may write
// before it runs it; sourceOption is an option of source or ., and
// sourceUnsure a name they may look up in another PATH than the server's, with
// pathSets and linesPath what setsPath and linesSetPath found, and pathFiles the
// text of each file the command sources that may set PATH.
// changed and names keep what scriptChanged found.
// stdinCode is the text interpreters such as python3 read on standard input.
// cfg is the state of the config files and config command lines read for the
// whole command, shared with the command lines those run. outer are the
// command lines whose config files run this one, written what writes found,
// and record what the gate read for all of them. err is set when ctx ended
// before the check did.
type shellCommand struct {
	ctx        context.Context
	cmd        string
	ws         Workspace
	cache      *gateCache
	lines      []string
	stdinCode  []string
	scripts    []gateScript
	notes      []gateScript
	cfgTargets []string
	found      []string
	folded     map[string]foldedList
	reads      int
	readBytes  int
	system     map[string]bool
	around
	outer         []string
	written       map[string]bool
	record        gateRecord
	tooManyReads  bool
	wideGlob      bool
	hostsLimited  string
	unbalanced    bool
	unbalancedAt  string
	manySegments  bool
	stdinUnread   string
	substUnread   string
	unknownHost   string
	unquoted      string
	sshToken      string
	feedUnread    string
	usesParallel  bool
	sshLimited    bool
	listTwice     string
	unreadConfig  string
	unreadHelper  string
	unknownRun    string
	unknownList   string
	splitsOdd     bool
	unreadScript  string
	unreadNote    bool
	unreadPath    string
	scriptTwice   string
	sourceOption  string
	sourceUnsure  string
	pathSets      map[string]bool
	linesPath     *bool
	pathFiles     map[string]bool
	changed       map[string]bool
	names         map[string]int
	err           error
	cfgUnreadable string
	cfgLines      []string
	depth         int

	// tooManyConfigCommands is set when config files run more than
	// maxConfigCommands command lines.
	tooManyConfigCommands bool
	cfg                   *configState
}

// maxConfigCommands bounds how many command lines from config files, a
// repeat or a file named again included, one command's check visits; past
// it the gate blocks.
const maxConfigCommands = 256

// configState is what one command's check has read of config files, so
// that a config file named again, by itself or by another, is read and
// parsed once, and a config command line checked at one depth is not
// checked again: files holds each file's parse result by path and format,
// checked the command lines checked by depth, and commands counts the
// command lines visited, against maxConfigCommands.
type configState struct {
	files    map[configFileKey]configFile
	checked  map[configLineKey]bool
	commands int
}

type configFileKey struct {
	path   string
	format string
}

type configLineKey struct {
	line  string
	depth int
}

// configFile is a config file's parse result: ok is false when the gate
// could not read it.
type configFile struct {
	refs configRefs
	err  error
	ok   bool
}

// configFormat is a config file format and its parser, which costs time and
// memory in proportion to the file and stops once its context is done.
type configFormat struct {
	name  string
	parse func(context.Context, []byte) (configRefs, error)
}

var (
	kubeconfigFormat = configFormat{"kubeconfig", parseKubeconfig}
	helmReposFormat  = configFormat{"helm repositories", parseHelmRepositories}
	awsConfigFormat  = configFormat{"aws config", parseAWSConfig}
	awsAliasFormat   = configFormat{"aws alias", parseAWSAlias}
)

func newShellCommand(ctx context.Context, cmd string, ws Workspace) shellCommand {
	c := shellCommand{ctx: ctx, cmd: cmd, ws: ws, cache: newGateCache()}
	c.cache.ctx = ctx
	for _, step := range []func(){
		func() {
			c.lines, c.dirs, c.homes = c.commandLines(), []string{ws.Cwd}, []string{cmp.Or(ws.Home, ws.Cwd)}
			c.visitAll(c.lines, "")
		},
		func() { c.scripts = c.executedScripts() },
		func() { c.notes = c.fedNotes() },
		func() { c.cfgTargets = c.configFileTargets() },
		func() { c.found = c.findTargets() },
	} {
		if c.err = ctx.Err(); c.err != nil {
			return c
		}
		step()
	}
	c.err = ctx.Err()
	return c
}

// targets lists the distinct network targets a shell command names: the
// host of each URL, IPv4 addresses in any form inet_aton reads, IPv4 CIDR
// blocks and ranges (10.0.0.1-50), which the scope must cover whole, the
// host of host:port, an unspecified address a client connects to as
// loopback, the bare host names given to network tools such as nmap, dig
// and ssh, in nmap's target syntax, the remote operands of scp, sftp and
// rsync, and the hosts in the ssh config files they load, in the command
// and in the scripts it runs. A bare word elsewhere is not read as a
// target, since a file name such as x.py is a valid one. This sees only
// what the command and its scripts declare; a program can still connect to
// a host it was not given. It stops collecting past maxScopeTargets, so a
// longer list means more than the gate checks.
func (c shellCommand) targets() []string {
	return c.found
}

func (c *shellCommand) findTargets() []string {
	var out, varTargets []string
	seen := map[string]bool{}
	add := func(t string) {
		if notASCII(t) {
			// The text readers tell a bind address from one a client connects
			// to only when it is written plainly.
			t = connectHost(hostname.ASCII(t))
		}
		t = hostname.ASCII(t)
		if strings.Contains(t, "$") {
			varTargets = append(varTargets, t)
			return
		}
		if a, ok := parseIPv4(t); ok {
			t = a.String()
		}
		if t == "" || seen[t] || len(out) > maxScopeTargets {
			return
		}
		if a, err := netip.ParseAddr(t); err == nil && a.IsUnspecified() {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	read := func(path string) ([]byte, bool) {
		data, err := c.readFile(path)
		return data, err == nil
	}
	hosts := hostScan{ctx: c.ctx, cache: c.cache, ws: c.ws, gate: c, top: c.cmd, add: func(t string) { add(connectHost(t)) }, read: read, systemScript: func(p string) bool { return c.system[p] }, budget: c.countScript}
	// A host:port in the text naming an own proxy is held until hostScan has
	// read the command, and then counts unless it is written as the value
	// of an option or variable hostScan read as a proxy.
	var held []heldTarget
	hold := func(s string, at int, host string) {
		held = append(held, heldTarget{s, at, host})
	}
	for _, l := range c.lines {
		if c.ctx.Err() != nil {
			return out
		}
		extractTargets(l, c.ws, add, hold)
		if c.ctx.Err() != nil {
			return out
		}
		extractTargets(unquotedCommand(c.cache, l), c.ws, add, hold)
	}
	if c.ctx.Err() != nil {
		return out
	}
	hosts.fed = slices.ContainsFunc(c.lines, func(l string) bool {
		segs, _ := c.cache.parse(l, false)
		return pipedStdin(segs) || slices.ContainsFunc(segs, func(s segment) bool { return len(s.heredocs) > 0 })
	})
	hosts.command(c.cmd)
	hosts.inner = true
	for k, t := range c.cfgTargets {
		if k&255 == 255 && c.ctx.Err() != nil {
			return out
		}
		add(t)
	}
	hosts.where = " in a command line of a config file"
	for _, l := range c.cfgLines {
		if c.ctx.Err() != nil {
			return out
		}
		extractTargets(l, c.ws, add, hold)
		extractTargets(unquotedCommand(c.cache, l), c.ws, add, hold)
		hosts.command(l)
	}
	// The literal reading may take an own proxy given as a proxy for some
	// other operand; it counts only when the command gives none as one.
	var literalOwn []string
	literalTarget := func(t string) {
		if c.ws.proxyHost(t) {
			literalOwn = append(literalOwn, t)
			return
		}
		add(t)
	}
	literalAdd := func(t string) { literalTarget(connectHost(t)) }
	literal := hostScan{ctx: c.ctx, cache: c.cache, ws: c.ws, gate: c, top: c.cmd, add: literalAdd, quiet: true, literal: true, read: func(string) ([]byte, bool) { return nil, false }}
	scanLiteral := func(text string) {
		if c.ctx.Err() != nil {
			return
		}
		t := literalText(text)
		extractTargets(t, c.ws, literalTarget, hold)
		if c.ctx.Err() != nil {
			return
		}
		for _, m := range bareURLHost.FindAllStringSubmatch(t, -1) {
			if !c.ws.ownProxy(m[1], m[2]) {
				hostWord(m[1], literalAdd)
			}
		}
		literal.command(t)
	}
	scanLiteral(c.cmd)
	for _, s := range c.scripts {
		if c.ctx.Err() != nil {
			return out
		}
		extractTargets(s.text, c.ws, add, hold)
		parsed := s.text
		if s.shell {
			parsed = s.raw
			scanLiteral(s.text)
		} else {
			hosts.where = " in " + shownName(s.name)
			for _, m := range spawnLine.FindAllStringSubmatch(s.text, -1) {
				hosts.command(m[1])
			}
		}
		extractTargets(unquotedCommand(c.cache, parsed), c.ws, add, hold)
		hosts.quiet, hosts.sourced, hosts.where = !s.shell, s.sourced, " in "+shownName(s.name)
		if len(s.runs) == 0 {
			hosts.command(parsed)
		}
		for _, args := range s.runs {
			hosts.args = args
			hosts.command(parsed)
			hosts.args = nil
		}
	}
	for _, h := range held {
		if c.ctx.Err() != nil {
			return out
		}
		if !proxyAt(h.text, h.at, hosts.proxies) && !proxyAt(h.text, h.at, literal.proxies) {
			add(connectHost(h.host))
		}
	}
	if len(hosts.proxies) == 0 {
		for _, t := range literalOwn {
			add(t)
		}
	}
	hosts.where = ""
	hosts.sshTokenHosts()
	literal.sshTokenHosts()
	hosts.canonicalHosts()
	for _, t := range varTargets {
		if !hosts.varHosts[t] && !seen[t] && len(out) <= maxScopeTargets {
			seen[t] = true
			out = append(out, t)
		}
	}
	first(&c.hostsLimited, hosts.limited)
	c.manySegments = c.manySegments || hosts.many
	first(&c.stdinUnread, hosts.stdinUnread)
	first(&c.substUnread, hosts.substUnread)
	c.unknownHost, c.unquoted, c.sshToken = hosts.unknownHost, hosts.unquoted, hosts.sshToken
	c.feedUnread, c.sshLimited, c.listTwice, c.usesParallel = hosts.feedUnread, hosts.sshLimited, hosts.listTwice, hosts.usesParallel
	c.folded = hosts.folded
	c.unreadConfig, c.unreadHelper, c.unknownRun = hosts.unreadConfig, hosts.unreadHelper, hosts.unknownRun
	c.unknownList, c.splitsOdd = hosts.unknownList, hosts.splitsOdd
	return out
}

// bareURLHost matches the host and port after :// with or without a scheme
// before it, which the literal reading may have split off.
var bareURLHost = regexp.MustCompile(`://(?:[^\s/?#@]*@)?([^\s/?#:]+)(?::(\d+))?`)

// spawnLine matches a command an expect script runs with spawn, exec or
// system, or their exp_ and :: forms, at the start of a line, after a ; or
// inside [ ] or { }, past spawn's own options, up to the end of the Tcl
// command.
var spawnLine = regexp.MustCompile(`(?m)(?:^|[;\[{])[ \t]*(?:::)?(?:spawn|exec|system|exp_spawn|exp_system)[ \t]+(?:-(?:noecho|console|nottycopy|nottyinit|pty)[ \t]+)*([^\n;\]}]*)`)

// literalText is s read without the shell's grammar, so that what a shell
// command or script names counts even where the gate's parser reads it
// otherwise than the shell does: line continuations joined, quotes and
// backslashes removed, comment, redirection, expansion and backtick marks
// made spaces and parentheses made separators, so comments, heredoc bodies
// and substitutions read as plain command lines.
func literalText(s string) string {
	return literalMarks.Replace(strings.ReplaceAll(s, "\\\n", ""))
}

var literalMarks = strings.NewReplacer("'", "", `"`, "", `\`, "", "#", " ", "<", " ", ">", " ", "$", " ", "`", " ", "(", ";", ")", ";", "{", " ", "}", " ")

// heldTarget is a host in text, at its offset, that names an own proxy.
type heldTarget struct {
	text string
	at   int
	host string
}

// proxyUse is how a command gave hostScan an own proxy: the option or
// variable written before the value, as in --proxy= or HTTPS_PROXY=, and
// whether a blank separates them, as in -x 127.0.0.1:8788.
type proxyUse struct {
	prefix string
	sep    bool
}

// maxUserinfo bounds how far before an own proxy's @ proxyAt looks for the
// start of its user:password, so each mention costs a bounded scan.
const maxUserinfo = 256

// proxyAt reports whether the host:port at s[at:] is written as the value
// of one of uses: right after its option or variable, with a user:password@
// of at most maxUserinfo bytes before it allowed, the value quoted or not,
// and a separate option word only quoted whole, as in "-x" 127.0.0.1:8788.
func proxyAt(s string, at int, uses map[proxyUse]bool) bool {
	if at > 0 && s[at-1] == '@' {
		lo := max(0, at-1-maxUserinfo)
		i := strings.LastIndexAny(s[lo:at-1], " \t\n'\"=")
		if i < 0 && lo > 0 {
			return false
		}
		start := lo + i + 1
		if strings.ContainsAny(s[start:at-1], "/?#@") {
			return false
		}
		at = start
	}
	if at > 0 && (s[at-1] == '\'' || s[at-1] == '"') {
		at--
	}
	for u := range uses {
		end := at
		var quote byte
		if u.sep {
			for end > 0 && (s[end-1] == ' ' || s[end-1] == '\t') {
				end--
			}
			if end == at {
				continue
			}
			if end > 0 && (s[end-1] == '\'' || s[end-1] == '"') {
				quote = s[end-1]
				end--
			}
		}
		if !strings.HasSuffix(s[:end], u.prefix) {
			continue
		}
		k := end - len(u.prefix)
		if quote != 0 {
			if k == 0 || s[k-1] != quote {
				continue
			}
			k--
		}
		if k == 0 || strings.IndexByte(" \t\n;&|(`'\"", s[k-1]) >= 0 {
			return true
		}
	}
	return false
}

// extractTargets applies the URL, IPv4 and host:port regexes to s, calling
// add for each target found other than ws's own proxies as a URL's
// authority. A bare host:port naming one of them goes to hold instead, if
// it is set, with its offset, since only its place tells a proxy setting
// from an scp-style host:path such as git@127.0.0.1:8788/repo, which
// reaches port 22. An unspecified IPv4 address is skipped, since in text it
// is usually a bind address, as in --bind 0.0.0.0, but as a URL's host, or
// with a :port where unspecifiedConnect reads one a client connects to, it
// is loopback, where Linux connects it. An address with a leading-zero part
// is skipped too: in text it is more often a version or a padded number
// than an octal address, while hex and the hosts network tools are given
// are read as inet_aton does. A URL of a network scheme with one to three
// slashes after its colon is read as curl reads it, as in http:/evil.com.
// It does not inspect config files.
func extractTargets(s string, ws Workspace, add func(string), hold func(s string, at int, host string)) {
	s = urlForm(s)
	var ownURLs [][2]int
	for _, loc := range findIf(strings.Contains(s, "://"), urlTarget, s) {
		m := s[loc[0]:loc[1]]
		h, port, ok := urlHostPort(m)
		switch {
		case !ok:
		case ws.ownProxy(h, port):
			start := loc[0] + strings.Index(m, "://") + 3
			ownURLs = append(ownURLs, [2]int{start, start + len(authority(s[start:loc[1]]))})
		default:
			add(connectHost(h))
		}
	}
	held := func(host, port string, at int) bool {
		if hold == nil || !ws.ownProxy(host, port) {
			return false
		}
		hold(s, at, host)
		return true
	}
	inOwnURL := inSpans(ownURLs)
	// An expression runs only over text that can hold a match, which spares
	// long text without one its cost.
	dots, colons := strings.Contains(s, "."), strings.Contains(s, ":")
	for _, loc := range findIf(dots, ipv4Target, s) {
		if loc[2] > 0 && s[loc[2]-1] == '%' {
			continue
		}
		end := loc[1]
		if end < len(s) && (s[end] == '.' || s[end] == '_' || isAlnum(s[end])) {
			if loc[4] < 0 || loc[3] == len(s) || s[loc[3]] != '/' {
				continue
			}
			loc[1], loc[4], loc[5] = loc[3], -1, -1
			end = loc[1]
		}
		m := make([]string, 4)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		a, ok := parseIPv4(m[1])
		if !ok || octalPart(m[1]) || inOwnURL(loc[2]) {
			continue
		}
		// A /bits after an address in a path or URL, as in /dev/tcp/10.0.0.1/22
		// or http://10.0.0.1/1, is no prefix length.
		inPath := loc[2] > 0 && s[loc[2]-1] == '/' || loc[1] < len(s) && s[loc[1]] == '/'
		if dev := s[:loc[2]]; inPath && (strings.HasSuffix(dev, "/dev/tcp/") || strings.HasSuffix(dev, "/dev/udp/")) {
			port := strings.TrimPrefix(s[loc[1]:], "/")
			if ws.ownProxy(m[1], port[:len(port)-len(strings.TrimLeft(port, "0123456789"))]) {
				continue
			}
		}
		switch {
		case m[2] != "" && inPath:
			add(a.String())
		case m[2] != "":
			bits, _ := strconv.Atoi(m[2])
			p, err := a.Prefix(bits)
			if err != nil {
				add(a.String())
				continue
			}
			add(prefixTarget(p))
		case m[3] != "":
			hi, err := netip.ParseAddr(m[3])
			if last, aerr := strconv.Atoi(m[3]); err != nil && aerr == nil && last <= 255 {
				b := a.As4()
				b[3] = byte(last)
				hi, err = netip.AddrFrom4(b), nil
			}
			if err != nil {
				add(a.String())
				continue
			}
			add(rangeTarget(a, hi))
		case held(m[1], portPrefix(s[end:]), loc[2]):
		case a.IsUnspecified() && unspecifiedConnect(s, loc[2], end):
			add(connectHost(m[1]))
		default:
			add(a.String())
		}
	}
	inOwnURL = inSpans(ownURLs)
	for _, loc := range findIf(colons, ipv4PortTarget, s) {
		if end := loc[1]; end < len(s) && (s[end] == '.' || s[end] == ':' || s[end] == '_' || isAlnum(s[end])) {
			continue
		}
		h, p := s[loc[2]:loc[3]], s[loc[4]:loc[5]]
		a, ok := parseIPv4(h)
		port, _ := strconv.Atoi(p)
		if !ok || octalPart(h) || a.As4()[0] == 0 || port == 0 || port > 65535 || inOwnURL(loc[2]) || held(h, p, loc[2]) {
			continue
		}
		add(a.String())
	}
	inOwnURL = inSpans(ownURLs)
	for _, loc := range findIf(colons, hostPortTarget, s) {
		h, p := s[loc[2]:loc[3]], s[loc[4]:loc[5]]
		if port, err := strconv.Atoi(p); err == nil && port > 0 && port <= 65535 && !inOwnURL(loc[2]) && !held(h, p, loc[2]) {
			add(h)
		}
	}
	for _, m := range socketConnect.FindAllStringSubmatch(s, -1) {
		hostWord(m[1], func(h string) { add(connectHost(h)) })
	}
}

// findIf is the indexes of re's matches in s and their submatches, or
// none when has is false.
func findIf(has bool, re *regexp.Regexp, s string) [][]int {
	if !has {
		return nil
	}
	return re.FindAllStringSubmatchIndex(s, -1)
}

// unspecifiedConnect reports whether the unspecified address at
// s[start:end] is one a client connects to, so this host's loopback: one
// with a :port that ends it, as in 0.0.0.0:5432, rather than part of a
// longer spec such as docker's 0.0.0.0:8080:80 or curl's
// --resolve x:80:0.0.0.0, and not the value of one of bindFlags. A bare
// unspecified address elsewhere is taken as a bind address.
func unspecifiedConnect(s string, start, end int) bool {
	if start > 0 && s[start-1] == ':' {
		return false
	}
	m := portSuffix.FindStringSubmatch(s[end:])
	if m == nil {
		return false
	}
	if port, _ := strconv.Atoi(m[1]); port == 0 || port > 65535 {
		return false
	}
	lo := max(0, start-maxBindFlagLookBack)
	before := strings.TrimRight(s[lo:start], " \t'\"=")
	i := strings.LastIndexAny(before, " \t'\"")
	if i < 0 && lo > 0 {
		return true
	}
	return !slices.Contains(bindFlags, before[i+1:])
}

// inSpans reports whether each offset it is given, in increasing order,
// falls in one of spans, which are sorted and do not overlap.
func inSpans(spans [][2]int) func(int) bool {
	j := 0
	return func(i int) bool {
		for j < len(spans) && spans[j][1] <= i {
			j++
		}
		return j < len(spans) && spans[j][0] <= i
	}
}

// parseIPv4 reads s as inet_aton does: one to four parts, each decimal,
// octal after a leading 0 or hex after 0x, the last one filling the bytes
// the others leave, so 127.1, 2130706433, 0x7f.1 and 0177.0.0.1 are all
// 127.0.0.1.
func parseIPv4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, p := range parts {
		base := 10
		switch {
		case len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X"):
			p, base = p[2:], 16
		case len(p) > 1 && p[0] == '0':
			p, base = p[1:], 8
		}
		x, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		bits := 8
		if i == len(parts)-1 {
			bits = 8 * (5 - len(parts))
		}
		if x >= 1<<bits {
			return netip.Addr{}, false
		}
		v = v<<bits | x
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// hostAddr is the address host is: an IPv4 address in any inet_aton form,
// or an IPv6 one, brackets allowed.
func hostAddr(host string) (netip.Addr, bool) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if a, ok := parseIPv4(host); ok {
		return a, true
	}
	a, err := netip.ParseAddr(host)
	return a, err == nil
}

// connectHost is the host a client given h connects to: an unspecified
// address reaches this host, so it is checked as loopback.
func connectHost(h string) string {
	a, ok := parseIPv4(h)
	if !ok {
		p, err := netip.ParseAddr(h)
		if err != nil {
			return h
		}
		a = p.Unmap()
	}
	switch {
	case !a.IsUnspecified():
		return h
	case a.Is4():
		return "127.0.0.1"
	}
	return "::1"
}

// urlSlashes matches the scheme of a URL curl reaches over the network and
// the one to three slashes curl takes after its colon, as in http:/host or
// http:///host, and netScheme such a scheme alone.
var (
	urlSlashes = regexp.MustCompile(`(?i)\b(` + netSchemes + `):/{1,3}`)
	netScheme  = regexp.MustCompile(`(?i)^(` + netSchemes + `)$`)
)

const netSchemes = `dict|ftps?|gophers?|https?|imaps?|ldaps?|mqtts?|pop3s?|rtmp[est]?|rtmpt[es]|rtsp|scp|sftp|smbs?|smtps?|socks4a?|socks5h?|telnet|tftp|wss?`

// urlForm is s with each URL of a network scheme written with the two
// slashes the gate's readers split on, as curl reads one to three.
func urlForm(s string) string {
	if !strings.Contains(s, ":/") {
		return s
	}
	return urlSlashes.ReplaceAllString(s, "${1}://")
}

// schemeStart matches a value that starts with a URL scheme of two or more
// characters, a drive letter being none, and one to three slashes after its
// colon.
var schemeStart = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]+):/{1,3}`)

// urlValue is v, a value given as a URL or a proxy, in urlForm, and with
// whatever scheme it starts with written with two slashes, as curl reads
// one to three for any scheme; file:/ paths are left as they are.
func urlValue(v string) string {
	v = urlForm(v)
	if m := schemeStart.FindStringSubmatchIndex(v); m != nil && !strings.EqualFold(v[m[2]:m[3]], "file") {
		return v[:m[3]] + "://" + v[m[1]:]
	}
	return v
}

// noHost reports whether u, a URL in urlValue's form, has no host, which
// curl reads in place of one from what follows: with any, for every scheme
// but file, else for a network scheme.
func noHost(u string, any bool) bool {
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok || strings.EqualFold(scheme, "file") || !any && !netScheme.MatchString(scheme) {
		return false
	}
	a := authority(rest)
	return a[strings.LastIndexByte(a, '@')+1:] == ""
}

// urlHosts is the host of a URL as url.Parse reads it and as the text
// between :// and the first /, ? or #, past the last @, minus a port and
// percent-decoded, reads it, which is how a client such as curl may still connect when
// url.Parse rejects the URL, as for a bad escape in its path; both when
// they differ, when that text holds only characters a host name or address
// does, not shell syntax the unquoted command resolves. Without ://, the
// text is host[:port].
func urlHosts(m string) []string {
	var out []string
	if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
		out = append(out, u.Hostname())
	}
	rest := m
	if _, r, ok := strings.Cut(m, "://"); ok {
		rest = r
	}
	rest = authority(rest)
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if namedAddress(rest) {
		return append(out, rest)
	}
	if v6, ok := strings.CutPrefix(rest, "["); ok {
		rest, _, _ = strings.Cut(v6, "]")
	} else {
		rest, _, _ = strings.Cut(rest, ":")
	}
	if !urlHostChars.MatchString(rest) {
		return out
	}
	// One that does not decode stays as it is, which no scope rule matches.
	if d, err := url.PathUnescape(rest); err == nil {
		rest = d
	}
	if !slices.Contains(out, rest) {
		out = append(out, rest)
	}
	return out
}

// addressPort matches a port after a bracketed address, or an expansion.
var addressPort = regexp.MustCompile(`^:(?:[0-9]*$|.*\$)`)

// namedAddress reports whether w is a bracketed address with more after it
// than a port, as in [::1].evil.com, which some resolvers look up as a name.
func namedAddress(w string) bool {
	v6, rest, ok := strings.Cut(w, "]")
	if !ok || !strings.HasPrefix(v6, "[") || rest == "" || addressPort.MatchString(rest) {
		return false
	}
	_, err := netip.ParseAddr(v6[1:])
	return err == nil
}

// urlHostPort is the host and port of the URL m. When url.Parse refuses m,
// as it does a % escape in the host (http://%31%32%37.0.0.1/), a stray % in
// the path or a ^ or \ in the userinfo, all of which curl accepts, they are
// read from the authority, up to the first /, ? or # and past its last @,
// percent-decoded.
func urlHostPort(m string) (host, port string, ok bool) {
	if u, err := url.Parse(m); err == nil {
		return u.Hostname(), u.Port(), true
	}
	_, rest, ok := strings.Cut(m, "://")
	if !ok {
		return "", "", false
	}
	a := authority(rest)
	a = a[strings.LastIndexByte(a, '@')+1:]
	if d, err := url.PathUnescape(a); err == nil {
		a = d
	}
	if namedAddress(a) {
		return a, "", true
	}
	host = strings.TrimSuffix(strings.TrimPrefix(a, "["), "]")
	if h, p, err := net.SplitHostPort(a); err == nil {
		host, port = h, p
	}
	// A host with other ASCII punctuation is shell syntax or a curl glob,
	// left to the unquoted command's scan and to the curl reader.
	return host, port, host != "" && !strings.ContainsFunc(host, func(r rune) bool {
		return r < 0x80 && !isAlnum(byte(r)) && !strings.ContainsRune(".-_:%", r)
	})
}

// portPrefix is the port of a :port that s starts with, or empty.
func portPrefix(s string) string {
	if !strings.HasPrefix(s, ":") {
		return ""
	}
	j := 1
	for j < len(s) && j <= 5 && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	return s[1:j]
}

// ownProxy reports whether host:port reaches one of ws.Proxies, the
// addresses of the recording proxy and the SOCKS5 listener, which a command
// may name without them counting as targets. One listening on loopback is
// reached at localhost too, and one listening on every address at any
// loopback address.
func (ws Workspace) ownProxy(host, port string) bool {
	if port == "" || len(ws.Proxies) == 0 {
		return false
	}
	a, isAddr := hostAddr(connectHost(host))
	localhost := strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
	for _, p := range ws.Proxies {
		ph, pp, err := net.SplitHostPort(p)
		if err != nil || pp != port {
			continue
		}
		pa, err := netip.ParseAddr(ph)
		switch {
		case ph == "" || err == nil && pa.IsUnspecified():
			// 0.0.0.0 takes IPv4 only, :: and no host both.
			if localhost || isAddr && a.Unmap().IsLoopback() && (ph == "" || pa.Is6() || a.Unmap().Is4()) {
				return true
			}
		case err == nil:
			if isAddr && a.Unmap() == pa.Unmap() || localhost && pa.IsLoopback() {
				return true
			}
		case strings.EqualFold(ph, host) || strings.EqualFold(ph, "localhost") && isAddr && a.IsLoopback():
			return true
		}
	}
	return false
}

// proxyHost reports whether h is the host of one of ws.Proxies, as
// ownProxy reads it with that proxy's port.
func (ws Workspace) proxyHost(h string) bool {
	for _, p := range ws.Proxies {
		if _, port, err := net.SplitHostPort(p); err == nil && ws.ownProxy(h, port) {
			return true
		}
	}
	return false
}

// octalPart reports whether a part of the dotted address s is written with
// a leading zero and no 0x, which inet_aton reads as octal.
func octalPart(s string) bool {
	for p := range strings.SplitSeq(s, ".") {
		if len(p) > 1 && p[0] == '0' && p[1] != 'x' && p[1] != 'X' {
			return true
		}
	}
	return false
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

const maxConfigFileSize = 1 << 20

// configTools maps the names a word may give kubectl, helm and aws to the
// config files they load.
var configTools = map[string]string{"kubectl": "kube", "helm": "kube", "aws": "aws", "awscli": "aws"}

// configVars are the variables that name a config file or the HOME the
// default ones are below.
var configVars = []string{"KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "HELM_REPOSITORY_CONFIG", "HOME"}

// serverVars are the variables that name the server kubectl and helm use.
var serverVars = []string{"KUBERNETES_SERVICE_HOST", "HELM_KUBEAPISERVER"}

// configScan gathers, over all the command lines and scripts of a command,
// the config files a kubectl, helm or aws in any of them may load. It only
// ever adds: every word that assigns a config variable, every config flag
// in a segment that names a tool, and the defaults below every HOME the
// tool may see, since the gate cannot model which of them reach the tool.
type configScan struct {
	ctx    context.Context
	tools  map[string]bool
	values []configValue
	seen   map[configValue]bool
	depth  int
	// unexported holds the variables a segment of plain assignments sets,
	// and exported those an export, declare -x or set -a hands to commands:
	// the aws CLI expands only what its environment holds.
	unexported, exported map[string]bool
	exportAll            bool
	// text counts the raw word text the scan has read, which nested
	// substitutions repeat, and limited is set past maxConfigScanText.
	text    int
	limited bool
	// paths counts the text of the paths the values are read as, and limited
	// is also set past maxConfigPaths.
	paths int
}

// maxConfigPaths bounds the text of the paths, a directory joined with what
// a word names each, that one round of a config scan makes; past it the
// gate blocks.
const maxConfigPaths = 32 << 20

// room counts a path to p against maxConfigPaths, with what holding it
// takes, and reports whether there is room for it.
func (s *configScan) room(p string) bool {
	s.paths += len(p) + 32
	s.limited = s.limited || s.paths > maxConfigPaths || s.ctx.Err() != nil
	return !s.limited
}

// past is what the scan has more of than it reads, once limited is set.
func (s *configScan) past() string {
	if s.paths > maxConfigPaths {
		return fmt.Sprintf("the files it names, in each directory it may start a command in, make more than %d MiB of paths", maxConfigPaths>>20)
	}
	return fmt.Sprintf("the words around its kubectl, helm or aws commands hold more than %d MiB", maxConfigScanText>>20)
}

// maxConfigScanText bounds the raw word text one command's config scan
// reads; past it the gate blocks.
const maxConfigScanText = 4 << 20

// configValue is a word that gives the variable name a value: the word as
// written, and the text before the value in what it expands to, such as
// KUBECONFIG= or --kubeconfig=.
type configValue struct {
	name, word, prefix string
}

func (s *configScan) add(v configValue) {
	if !s.seen[v] {
		s.seen[v] = true
		s.values = append(s.values, v)
	}
}

// segment gathers what seg adds.
func (s *configScan) segment(seg segment) {
	for _, w := range seg.raw {
		s.text += len(w)
	}
	if s.limited = s.limited || s.text > maxConfigScanText; s.limited {
		return
	}
	kube, aws, helm := false, false, false
	cmds, _ := commands(seg.words)
	for _, cm := range cmds {
		for _, n := range commandNames(cm.prog) {
			kube = kube || configTools[n] == "kube"
			aws = aws || configTools[n] == "aws"
			helm = helm || n == "helm"
		}
	}
	for _, w := range seg.words {
		for _, t := range strings.FieldsFunc(w, func(r rune) bool {
			return r != '.' && r != '-' && r != '_' && (r >= 128 || !isAlnum(byte(r)))
		}) {
			if len(t) > 4 && strings.EqualFold(t[len(t)-4:], ".exe") {
				t = t[:len(t)-4]
			}
			kube = kube || configTools[t] == "kube"
			aws = aws || configTools[t] == "aws"
			helm = helm || t == "helm"
		}
	}
	s.tools["kube"] = s.tools["kube"] || kube
	s.tools["aws"] = s.tools["aws"] || aws
	s.tools["helm"] = s.tools["helm"] || helm
	flags := map[string]string{}
	if kube {
		flags["--kubeconfig"] = "--kubeconfig"
		flags["--server"] = "server"
		flags["-s"] = "server"
		flags["--kube-apiserver"] = "server"
	}
	if aws {
		flags["--config"] = "AWS_CONFIG_FILE"
	}
	if helm {
		flags["--repository-config"] = "HELM_REPOSITORY_CONFIG"
	}
	s.chdirs(seg)
	s.writes(seg)
	s.exports(seg)
	// A -- that is not an option's value ends the tool's own options, so
	// the flags of a command it runs, such as kubectl exec's, are not its.
	// A tool named after it starts reading them again.
	stop, prev := false, ""
	for i, w := range seg.raw {
		if i&255 == 255 && s.ctx.Err() != nil {
			return
		}
		plain, _ := wordValues(w, nil, nil)
		switch first := plain[0]; {
		case endsOptions(prev, first):
			stop = true
		case slices.ContainsFunc(commandNames(first), func(n string) bool { return configTools[n] != "" }):
			stop = false
		}
		prev = plain[0]
		if !strings.ContainsAny(w, "=-") {
			continue
		}
		for _, p := range plain {
			// A word with blanks in it may be a command line env -S, watch
			// or su -c runs, which the tokenizer does not split.
			if text := strings.TrimPrefix(strings.TrimPrefix(p, "--split-string="), "-S"); strings.ContainsAny(text, " \t\n") && s.depth < maxHostScanNesting {
				s.depth++
				inner, _ := shellPipeline(text)
				for _, inner := range inner {
					s.segment(inner)
				}
				s.depth--
			}
			if name, _, ok := strings.Cut(p, "="); ok && slices.Contains(configVars, strings.TrimSuffix(name, "+")) {
				s.add(configValue{strings.TrimSuffix(name, "+"), w, name + "="})
			} else if ok && assignWord.MatchString(p) {
				s.add(configValue{"$" + name, w, name + "="})
			}
			for _, v := range serverVars {
				if strings.HasPrefix(p, v+"=") {
					s.add(configValue{"server", w, v + "="})
				}
			}
			if stop {
				continue
			}
			// -s with its value attached, told from a bundle such as -sh
			// by a value that looks like a host.
			if kube && len(p) > 2 && strings.HasPrefix(p, "-s") && p[2] != '=' && p[2] != '-' && strings.ContainsAny(p[2:], ".:") {
				s.add(configValue{"server", w, "-s"})
			}
			for flag, name := range flags {
				if strings.HasPrefix(p, flag+"=") {
					s.add(configValue{name, w, flag + "="})
				} else if p == flag && i+1 < len(seg.raw) {
					// A flag is not the server, but -user@host is: the - is
					// userinfo kubectl sends.
					if next, _ := wordValues(seg.raw[i+1], nil, nil); name == "server" && strings.HasPrefix(next[0], "-") && !strings.Contains(next[0], "@") {
						continue
					}
					s.add(configValue{name, seg.raw[i+1], ""})
				}
			}
		}
	}
}

// kubeBoolFlags are kubectl exec, run and attach flags that take no
// value, so a -- after one ends kubectl's options.
var kubeBoolFlags = map[string]bool{"--stdin": true, "--tty": true, "--quiet": true, "--rm": true, "--attach": true, "--leave-stdin-open": true, "--privileged": true, "--all-namespaces": true}

// endsOptions reports whether w, after prev, is a -- that ends the options of
// kubectl, helm or aws rather than the value of one.
func endsOptions(prev, w string) bool {
	return w == "--" && (!strings.HasPrefix(prev, "-") || strings.Contains(prev, "=") || kubeBoolFlag(prev))
}

func kubeBoolFlag(w string) bool {
	if kubeBoolFlags[w] {
		return true
	}
	return len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.Trim(w[1:], "itqA") == ""
}

// exports notes the variables seg sets without handing them to a command,
// and those it exports.
func (s *configScan) exports(seg segment) {
	plain := make([]string, len(seg.raw))
	for i, w := range seg.raw {
		if i&255 == 255 && s.ctx.Err() != nil {
			return
		}
		vals, _ := wordValues(w, nil, nil)
		plain[i] = vals[0]
	}
	if len(plain) > 0 && !slices.ContainsFunc(plain, func(p string) bool { return !assignWord.MatchString(p) }) {
		for _, p := range plain {
			name, _, _ := strings.Cut(p, "=")
			s.unexported[strings.TrimSuffix(name, "+")] = true
		}
		return
	}
	if len(plain) == 0 {
		return
	}
	switch plain[0] {
	case "set":
		s.exportAll = s.exportAll || slices.ContainsFunc(plain[1:], func(p string) bool {
			return len(p) > 1 && p[0] == '-' && strings.Contains(p, "a")
		}) || slices.Contains(plain[1:], "allexport")
	case "export", "declare", "typeset":
		if plain[0] != "export" && !slices.ContainsFunc(plain[1:], func(p string) bool {
			return len(p) > 1 && p[0] == '-' && strings.Contains(p, "x")
		}) {
			return
		}
		for _, p := range plain[1:] {
			name, _, _ := strings.Cut(p, "=")
			s.exported[strings.TrimSuffix(name, "+")] = true
		}
	}
}

var writeRedirect = regexp.MustCompile(`^(?:[0-9]*|&)(?:>>?|>\|)`)

// writes gathers the files seg plainly writes, as write values: the target
// of a > or >> redirection, the files tee writes, the last operand of cp,
// mv, install or ln, and dd's of=.
func (s *configScan) writes(seg segment) {
	tee, copies, operand := false, false, false
	for i, w := range seg.raw {
		if i&255 == 255 && s.ctx.Err() != nil {
			return
		}
		if m := writeRedirect.FindString(w); m != "" && !strings.HasPrefix(w[len(m):], "&") {
			if m != w {
				s.add(configValue{"write", w[len(m):], ""})
			} else if i+1 < len(seg.raw) {
				s.add(configValue{"write", seg.raw[i+1], ""})
			}
			continue
		}
		plain, _ := wordValues(w, nil, nil)
		if copies {
			switch op := plain[0]; {
			case (op == "-t" || op == "--target-directory") && i+1 < len(seg.raw):
				s.add(configValue{"writedir", seg.raw[i+1], ""})
			case strings.HasPrefix(op, "--target-directory="):
				s.add(configValue{"writedir", w, "--target-directory="})
			case len(op) > 2 && strings.HasPrefix(op, "-t") && op[1] != '-':
				s.add(configValue{"writedir", w, "-t"})
			}
		}
		switch base := filepath.Base(plain[0]); {
		case base == "tee":
			tee = true
		case base == "cp" || base == "mv" || base == "install" || base == "ln":
			copies = true
			if last := seg.raw[len(seg.raw)-1]; !operand && last != w && !strings.HasPrefix(last, "-") {
				operand = true
				name := "write"
				if strings.HasSuffix(last, "/") {
					name = "writedir"
				}
				s.add(configValue{name, last, ""})
			}
		case strings.HasPrefix(plain[0], "of="):
			s.add(configValue{"write", w, "of="})
		case tee && !strings.HasPrefix(plain[0], "-"):
			s.add(configValue{"write", w, ""})
		}
	}
}

// written is the set of paths the write values name, each relative one
// below each of dirs, and the directories the writedir values name or a
// write value names that exists as one, any file below which the command
// may write.
func (s *configScan) written(homes, dirs []string, ws Workspace) (files map[string]bool, into []string) {
	files = map[string]bool{}
	for _, v := range s.values {
		if v.name != "write" && v.name != "writedir" {
			continue
		}
		paths, _ := s.expand(v, homes, dirs, nil)
		for _, p := range paths {
			p = filepath.Clean(p)
			files[p] = true
			if fi, err := statAs(ws, p, os.Stat); v.name == "writedir" || err == nil && fi.IsDir() {
				into = append(into, p)
			}
		}
	}
	return files, into
}

// writeOperator finds the redirections that write a file, read from the
// text, since the tokenizer may split >|, >&file, &> or &>> at its | or &,
// and may keep a > or >> that has no blank before it in the word.
var writeOperator = regexp.MustCompile(`(?:^|[^<>&|])[0-9]*(>\||>&|&>>?|<>|>>?)[ \t]*((?:'[^']*'|"[^"]*"|\\.|[^\s;&|<>()'"\\])+)`)

// textWrites gathers, as write values, the files text writes through the
// operators writeOperator finds, but not a >& onto a descriptor.
func (s *configScan) textWrites(text string) {
	if !strings.Contains(text, ">") {
		return
	}
	for _, m := range writeOperator.FindAllStringSubmatch(text, -1) {
		if m[1] == ">&" && strings.Trim(m[2], "0123456789") == "" || m[2] == "-" {
			continue
		}
		s.add(configValue{"write", m[2], ""})
	}
}

// chdirs gathers the directories env -C or --chdir, or sudo -D or --chdir,
// in seg starts its command in, as dir values: each such option anywhere
// after an env or sudo word counts.
func (s *configScan) chdirs(seg segment) {
	letter := byte(0)
	for i, w := range seg.raw {
		p := w
		if strings.ContainsAny(w, "'\"\\$`") {
			vals, _ := wordValues(w, nil, nil)
			p = vals[0]
		}
		switch base := filepath.Base(p); {
		case base == "env":
			letter = 'C'
		case base == "sudo":
			letter = 'D'
		case letter == 0:
		case p == "--chdir" && i+1 < len(seg.raw):
			s.add(configValue{"dir", seg.raw[i+1], ""})
		case strings.HasPrefix(p, "--chdir="):
			s.add(configValue{"dir", w, "--chdir="})
		case len(p) > 1 && p[0] == '-' && p[1] != '-':
			k := strings.IndexByte(p, letter)
			switch {
			case k < 0:
			case k < len(p)-1:
				s.add(configValue{"dir", w, p[:k+1]})
			case i+1 < len(seg.raw):
				s.add(configValue{"dir", seg.raw[i+1], ""})
			}
		}
	}
}

// expand is what v gives its variable, with homes and dirs as in
// wordValues, each relative path resolved against each of dirs. vars, when
// not nil, is the aws CLI's own expansion of a ~ and of variables in an AWS
// config path, applied after the shell's.
func (s *configScan) expand(v configValue, homes, dirs []string, vars func(string) ([]string, bool, bool)) ([]string, bool) {
	words, known := wordValues(cutRedirect(v.word), homes, dirs)
	var out []string
	seen := map[string]bool{}
	for _, w := range words {
		w = strings.TrimPrefix(w, v.prefix)
		parts := []string{w}
		if v.name == "KUBECONFIG" {
			parts = strings.Split(w, ":")
		}
		if vars != nil {
			var ok bool
			parts, ok = awsExpand(w, homes, vars)
			known = known && ok
		}
		for _, p := range parts {
			if p == "" {
				continue
			}
			for _, d := range dirs {
				path := p
				if !filepath.IsAbs(p) && d != "" {
					path = filepath.Join(d, p)
				}
				if !s.room(path) {
					return out, known
				}
				if !seen[path] {
					seen[path] = true
					out = append(out, path)
				}
			}
		}
	}
	return out, known
}

// cutRedirect is w up to an unquoted < or > that starts a redirection, as
// in --kubeconfig=kc>out, which the tokenizer may keep in one word.
func cutRedirect(w string) string {
	var q byte
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case q != 0:
			if c == q {
				q = 0
			} else if c == '\\' && q == '"' {
				i++
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			q = c
		case (c == '<' || c == '>') && (i+1 == len(w) || w[i+1] != '('):
			return w[:i]
		}
	}
	return w
}

var awsVarRe = regexp.MustCompile(`\$(\w+|\{[^}]*\})`)

// awsExpand is what the aws CLI makes of the config path p, as Python's
// expanduser then expandvars do: a leading ~ as each of homes, and each
// $name or ${name} as each value vars gives it, and also as written when
// vars says the aws process may not have it. ok is false for a ~user or
// a variable vars does not know, or past maxWordValues values.
func awsExpand(p string, homes []string, vars func(string) ([]string, bool, bool)) ([]string, bool) {
	vals := []string{p}
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		vals = nil
		for _, h := range homes {
			vals = append(vals, h+p[1:])
		}
	case strings.HasPrefix(p, "~"):
		return vals, false
	}
	known := true
	var out []string
	for _, v := range vals {
		parts := []string{""}
		last := 0
		for _, m := range awsVarRe.FindAllStringSubmatchIndex(v, -1) {
			name := strings.Trim(v[m[2]:m[3]], "{}")
			values, ok, unset := vars(name)
			if unset {
				values = append(values[:len(values):len(values)], v[m[0]:m[1]])
			}
			size := 0
			for _, p := range parts {
				size += len(p)
			}
			if !ok || len(parts)*len(values) > maxWordValues || size > maxExpandedText {
				known = false
				continue
			}
			var next []string
			for _, p := range parts {
				for _, x := range values {
					next = append(next, p+v[last:m[0]]+x)
				}
			}
			parts, last = next, m[1]
		}
		for _, p := range parts {
			out = append(out, p+v[last:])
		}
	}
	return out, known
}

// varValues is what the command may give the variable name, for awsExpand:
// homes for HOME, dirs for PWD, and each value a word assigns it otherwise.
// ok is false when no word assigns it or a value has an expansion the gate
// does not resolve. unset is true when a plain assignment the command never
// exports sets it, so the aws process may not see it and leaves the
// reference as written.
func (s *configScan) varValues(name string, homes, dirs []string) (values []string, ok, unset bool) {
	switch name {
	case "HOME":
		return homes, true, false
	case "PWD":
		return dirs, true, false
	}
	if s.ctx.Err() != nil {
		return nil, false, false
	}
	known, found, ref := true, false, "$"+name
	for _, v := range s.values {
		if v.name != ref {
			continue
		}
		if found = true; s.ctx.Err() != nil {
			return nil, false, false
		}
		words, ok := wordValues(v.word, homes, dirs)
		known = known && ok
		for _, w := range words {
			values = append(values, strings.TrimPrefix(w, v.prefix))
		}
	}
	return values, found && known, s.unexported[name] && !s.exported[name] && !s.exportAll
}

// maxWordValues bounds the values one word expands to for the gate.
const maxWordValues = 64

// wordValues is what word, as written, expands to as the gate reads it,
// by bash's rules: quotes and backslashes removed; a ~ at its start, or in
// an assignment after the = or an unquoted :, as each of homes; $HOME and
// ${HOME} as each of homes and $PWD, ${PWD}, $(pwd) and `pwd` as each of
// dirs, unquoted or in double quotes; an unquoted brace expansion as its
// words, besides the text as written. With no homes or dirs, those stay as
// written. known is false when word holds any other expansion, such as a
// <(...) process substitution, an unquoted glob, a brace expansion next to
// an expansion, or more than maxWordValues
// values, which the gate does not resolve; its text stays as written then.
func wordValues(word string, homes, dirs []string) ([]string, bool) {
	vals := []string{""}
	known, expanded, brace := true, false, false
	var pending strings.Builder
	lit := func(t string) {
		pending.WriteString(t)
	}
	flush := func() {
		for i := range vals {
			vals[i] += pending.String()
		}
		pending.Reset()
	}
	alt := func(text string, alts []string) {
		if len(alts) == 0 {
			lit(text)
			return
		}
		if len(vals)*len(alts) > maxWordValues || pending.Len()+len(slices.MaxFunc(alts, func(a, b string) int { return len(a) - len(b) })) > maxExpandedText {
			known = false
			lit(text)
			return
		}
		if len(alts) == 1 {
			lit(alts[0])
			expanded = true
			return
		}
		flush()
		expanded = true
		next := make([]string, 0, len(vals)*len(alts))
		for _, v := range vals {
			for _, a := range alts {
				next = append(next, v+a)
			}
		}
		vals = next
	}
	dollar := func(i int) int {
		for _, m := range []struct {
			text string
			alts []string
		}{{"${HOME}", homes}, {"$HOME", homes}, {"${PWD}", dirs}, {"$PWD", dirs}, {"$(pwd)", dirs}, {"`pwd`", dirs}} {
			rest, ok := strings.CutPrefix(word[i:], m.text)
			if ok && (rest == "" || !strings.HasPrefix(m.text, "$") || strings.ContainsAny(m.text, "})") || !isNameByte(rest[0])) {
				alt(m.text, m.alts)
				return i + len(m.text) - 1
			}
		}
		end := expansionEnd(word, i)
		if end == i+1 && word[i] == '$' {
			lit("$")
			return i
		}
		known = false
		lit(word[i:end])
		return end - 1
	}
	assign := assignWord.MatchString(word)
	eq := strings.IndexByte(word, '=')
	q, colon := byte(0), false
	for i := 0; i < len(word); i++ {
		c := word[i]
		tilde := q == 0 && (i == 0 || assign && (i == eq+1 || colon))
		colon = false
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			} else {
				lit(word[i : i+1])
			}
		case q == '"' && c == '"':
			q = 0
		case c == '\\' && i+1 < len(word) && (q == 0 || strings.IndexByte("$`\"\\\n", word[i+1]) >= 0):
			i++
			if word[i] != '\n' {
				lit(word[i : i+1])
			}
		case c == '$' || c == '`':
			if q == 0 && strings.HasPrefix(word[i:], "$'") {
				known = false
				end := strings.IndexByte(word[i+2:], '\'')
				if end < 0 {
					end = len(word) - i - 2
				}
				lit(word[i:min(i+3+end, len(word))])
				i += 2 + end
				continue
			}
			if q == 0 && strings.HasPrefix(word[i:], "$\"") {
				q = '"'
				i++
				continue
			}
			i = dollar(i)
		case q == '"':
			lit(word[i : i+1])
		case c == '\'' || c == '"':
			q = c
		case c == '~' && tilde:
			name := word[i+1:]
			if j := strings.IndexAny(name, "/:"); j >= 0 && (name[j] == '/' || assign) {
				name = name[:j]
			}
			switch name {
			case "":
				alt("~", homes)
			case "+":
				alt("~+", dirs)
			default:
				known = false
				lit("~" + name)
			}
			i += len(name)
		case strings.IndexByte("*?[()", c) >= 0:
			known = false
			lit(word[i : i+1])
		default:
			brace = brace || c == '{'
			colon = c == ':'
			lit(word[i : i+1])
		}
	}
	flush()
	if q != 0 {
		known = false
	}
	if brace && len(vals) == 1 {
		if expanded {
			return vals, false
		}
		more, ok := braceExpand(vals[0], maxWordValues)
		for _, m := range more {
			if !slices.Contains(vals, m) {
				vals = append(vals, m)
			}
		}
		known = known && ok
	}
	return vals, known
}

func isNameByte(c byte) bool {
	return c == '_' || isAlnum(c)
}

// expansionEnd is the end of the $ or ` expansion at word[i]: a $(...) or
// ${...} to its closing bracket, a backtick to the next, a $name to its last
// name character, and $ and one other character for a special parameter.
// A $ before anything else is a lone $, which ends at i+1.
func expansionEnd(word string, i int) int {
	if word[i] == '`' {
		if j := strings.IndexByte(word[i+1:], '`'); j >= 0 {
			return i + j + 2
		}
		return len(word)
	}
	if i+1 >= len(word) {
		return i + 1
	}
	switch c := word[i+1]; {
	case c == '(' || c == '{':
		closer := byte(')')
		if c == '{' {
			closer = '}'
		}
		depth := 0
		for j := i + 1; j < len(word); j++ {
			switch word[j] {
			case c:
				depth++
			case closer:
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return len(word)
	case isNameByte(c) && (c < '0' || c > '9'):
		j := i + 1
		for j < len(word) && isNameByte(word[j]) {
			j++
		}
		return j
	case strings.IndexByte("0123456789@*#?$!-", c) >= 0:
		return i + 2
	}
	return i + 1
}

// configFileTargets reads the config files a kubectl, helm or aws in the
// command, the command lines nested in it or the scripts it runs may load,
// and extracts their network targets: every file any word names with
// KUBECONFIG, AWS_CONFIG_FILE, AWS_SHARED_CREDENTIALS_FILE or
// HELM_REPOSITORY_CONFIG, or with --kubeconfig, aws --config or helm
// --repository-config next to a word that names the tool, wherever it
// sits, a relative path resolved against the workspace's Cwd,
// and always each tool's defaults below every directory that may be its
// HOME: each HOME any word assigns, the directory the command starts in,
// below both Cwd and Root, which the agent and whatever it unpacks there
// can write, and the server user's home when commands keep the server's
// user. A file that does not exist is skipped and does not count against
// the read cap. A file that exists but that the gate cannot read, as the
// conversation's executor when the runner drops privileges, or that is too
// large, not a regular file, or not a kubeconfig it can read, or a path
// the gate cannot expand, sets cfgUnreadable, which blocks the command.
func (c *shellCommand) configFileTargets() []string {
	if c.cfg == nil {
		c.cfg = &configState{files: map[configFileKey]configFile{}, checked: map[configLineKey]bool{}}
	}
	s := configScan{ctx: c.ctx, tools: map[string]bool{}, seen: map[configValue]bool{}, unexported: map[string]bool{}, exported: map[string]bool{}}
	texts := slices.Clone(c.lines)
	for _, sc := range c.scripts {
		texts = append(texts, sc.text)
	}
	var targets []string
	seen, scriptSeen := map[string]bool{}, map[string]bool{}
	start := c.ws.Cwd
	if start == "" {
		start, _ = os.Getwd()
	}
	var dirs []string
	block := func(word string) {
		if c.cfgUnreadable == "" {
			c.cfgUnreadable = word
		}
	}
	var homes []string
	var written map[string]bool
	var writtenDirs []string
	read := func(path string, format configFormat) {
		if seen[path] || c.ctx.Err() != nil {
			return
		}
		if !c.present(path) {
			// The command may write it before the tool reads it.
			clean := filepath.Clean(path)
			if written[clean] || slices.ContainsFunc(writtenDirs, func(d string) bool { return strings.HasPrefix(clean, d+string(filepath.Separator)) }) {
				block(path)
			}
			return
		}
		seen[path] = true
		key := configFileKey{filepath.Clean(path), format.name}
		if c.extras[path] {
			// Past a symlink, a .. may lead to another file than Clean says.
			key.path = path
		}
		f, cached := c.cfg.files[key]
		if !cached {
			var data []byte
			var err error
			data, err = c.readFile(path)
			f.ok = err == nil
			if f.ok {
				f.refs, f.err = format.parse(c.ctx, data)
			}
			if f.ok || !c.tooManyReads {
				c.cfg.files[key] = f
			}
		}
		if !f.ok {
			if !c.tooManyReads && unreadableConfig(path, c.ws) {
				block(path)
			}
			return
		}
		if f.err != nil {
			block(path)
		}
		refs := f.refs
		targets = append(targets, refs.targets...)
		for _, l := range refs.commands {
			if c.cfg.commands == maxConfigCommands {
				c.tooManyConfigCommands = true
				return
			}
			c.cfg.commands++
			targets = append(targets, c.configCommand(l)...)
			texts = append(texts, c.configScripts(l, filepath.Dir(path), scriptSeen)...)
		}
	}
	named := func(name string, format configFormat) {
		for _, v := range s.values {
			if v.name != name {
				continue
			}
			var vars func(string) ([]string, bool, bool)
			if strings.HasPrefix(name, "AWS_") {
				vars = func(n string) ([]string, bool, bool) { return s.varValues(n, homes, dirs) }
			}
			paths, ok := s.expand(v, homes, dirs, vars)
			if !ok {
				block(v.word)
			}
			for _, p := range paths {
				read(p, format)
			}
			others, _ := s.expand(v, homes, c.dirs, vars)
			as, _ := s.expand(v, homes, []string{""}, vars)
			for _, p := range as {
				others = append(others, c.elsewhere(p)...)
			}
			for _, p := range others {
				if !seen[p] && c.extra(p) {
					read(p, format)
				}
			}
		}
	}
	defaultFiles := func(def string, format configFormat) {
		if c.ws.Root == "" {
			return
		}
		for _, h := range homes {
			read(filepath.Join(h, def), format)
		}
		if strings.HasPrefix(def, ".aws/") {
			// With HOME unset and no account entry, Python leaves ~ as it is,
			// so the aws CLI reads a directory named ~ below where it starts.
			for _, d := range dirs {
				read(filepath.Join(d, "~", def), format)
			}
		}
	}
	// Each round reads the files of the tools found so far; the commands
	// and scripts those files run may name another tool, read in the next.
	done := map[string]bool{}
	for scanned := 0; ; {
		for _, text := range texts[scanned:] {
			if c.ctx.Err() != nil {
				return targets
			}
			segs, _ := c.cache.parse(text, false)
			for _, seg := range segs {
				if c.ctx.Err() != nil {
					return targets
				}
				s.segment(seg)
			}
			s.textWrites(text)
		}
		scanned = len(texts)
		if s.limited {
			first(&c.hostsLimited, s.past())
			return targets
		}
		s.paths = 0
		dirs = s.dirs(start, c.defaultHomes(), block)
		homes = s.homes(c.defaultHomes(), dirs, block)
		written, writtenDirs = s.written(homes, dirs, c.ws)
		if s.limited {
			first(&c.hostsLimited, s.past())
			return targets
		}
		switch {
		case s.tools["kube"] && !done["kube"]:
			done["kube"] = true
			targets = append(targets, s.servers(homes, dirs, block)...)
			named("KUBECONFIG", kubeconfigFormat)
			named("--kubeconfig", kubeconfigFormat)
			defaultFiles(".kube/config", kubeconfigFormat)
		case s.tools["aws"] && !done["aws"]:
			done["aws"] = true
			named("AWS_CONFIG_FILE", awsConfigFormat)
			named("AWS_SHARED_CREDENTIALS_FILE", awsConfigFormat)
			defaultFiles(".aws/config", awsConfigFormat)
			defaultFiles(".aws/credentials", awsConfigFormat)
			defaultFiles(".aws/cli/alias", awsAliasFormat)
		case s.tools["helm"] && !done["helm"]:
			done["helm"] = true
			named("HELM_REPOSITORY_CONFIG", helmReposFormat)
			defaultFiles(".config/helm/repositories.yaml", helmReposFormat)
		default:
			return targets
		}
	}
}

// dirs are the directories a tool may start in: start, where the command
// does, and each that a dir value names, resolved against start.
func (s *configScan) dirs(start string, homes []string, block func(string)) []string {
	dirs := []string{start}
	seen := map[string]bool{start: true}
	for _, v := range s.values {
		if v.name != "dir" {
			continue
		}
		words, known := wordValues(v.word, homes, []string{start})
		if !known {
			block(v.word)
			continue
		}
		for _, w := range words {
			d := strings.TrimPrefix(w, v.prefix)
			if !filepath.IsAbs(d) && start != "" {
				d = filepath.Join(start, d)
			}
			if !s.room(d) {
				return dirs
			}
			if !seen[d] {
				seen[d] = true
				dirs = append(dirs, d)
			}
		}
	}
	return dirs
}

// homes are the directories that may be a tool's HOME: defaults, dirs and
// every HOME a word assigns.
func (s *configScan) homes(defaults, dirs []string, block func(string)) []string {
	var homes []string
	seen := map[string]bool{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			homes = append(homes, h)
		}
	}
	for _, h := range defaults {
		add(h)
	}
	for _, d := range dirs {
		add(d)
	}
	for _, v := range s.values {
		if v.name != "HOME" {
			continue
		}
		paths, ok := s.expand(v, homes, dirs, nil)
		if !ok {
			block(v.word)
		}
		for _, p := range paths {
			add(p)
		}
	}
	return homes
}

// servers are the hosts the server words name.
func (s *configScan) servers(homes, dirs []string, block func(string)) []string {
	var out []string
	for _, v := range s.values {
		if v.name != "server" {
			continue
		}
		words, known := wordValues(v.word, homes, dirs)
		if !known {
			block(v.word)
			continue
		}
		for _, w := range words {
			if h, ok := kubeServerHost(strings.TrimPrefix(w, v.prefix)); ok {
				out = append(out, h)
			}
		}
	}
	return out
}

// maxConfigNesting bounds how deep the command lines config files run, and
// the config files those load, are followed; past it the gate blocks.
const maxConfigNesting = 4

// configCommand runs the gate's reading of a typed command over line, a
// command line a config file has its tool run, so that the command lines
// nested in it, the scripts it runs and the config files it names count as
// the command's own, and returns the targets of those config files. A line
// already checked at this depth for the same command is skipped, since what
// its check found already counts.
func (c *shellCommand) configCommand(line string) []string {
	if c.depth >= maxConfigNesting {
		first(&c.hostsLimited, fmt.Sprintf("its config files run command lines that load more config files, more than %d deep", maxConfigNesting))
		return nil
	}
	key := configLineKey{line, c.depth}
	if c.cfg.checked[key] {
		return nil
	}
	c.cfg.checked[key] = true
	sub := shellCommand{ctx: c.ctx, cmd: line, ws: c.ws, cache: c.cache, depth: c.depth + 1, reads: c.reads, readBytes: c.readBytes, cfg: c.cfg}
	sub.around, sub.record, sub.outer = c.around, c.record, slices.Concat(c.outer, c.lines)
	sub.pathFiles = c.pathFiles
	sub.lines = sub.commandLines()
	sub.visitAll(sub.lines, "")
	sub.scripts = sub.executedScripts()
	sub.cfgTargets = sub.configFileTargets()
	c.reads, c.readBytes = sub.reads, sub.readBytes
	c.around, c.record, c.pathFiles = sub.around, sub.record, sub.pathFiles
	c.tooManyReads = c.tooManyReads || sub.tooManyReads
	c.wideGlob = c.wideGlob || sub.wideGlob
	c.tooManyConfigCommands = c.tooManyConfigCommands || sub.tooManyConfigCommands
	first(&c.hostsLimited, sub.hostsLimited)
	c.unbalanced = c.unbalanced || sub.unbalanced
	first(&c.unbalancedAt, sub.unbalancedAt)
	c.manySegments = c.manySegments || sub.manySegments
	c.scriptTwice = cmp.Or(c.scriptTwice, sub.scriptTwice)
	first(&c.sourceOption, sub.sourceOption)
	first(&c.sourceUnsure, sub.sourceUnsure)
	first(&c.stdinUnread, sub.stdinUnread)
	first(&c.substUnread, sub.substUnread)
	if c.unreadScript == "" {
		c.unreadScript, c.unreadPath, c.unreadNote = sub.unreadScript, sub.unreadPath, sub.unreadNote
	}
	if c.cfgUnreadable == "" {
		c.cfgUnreadable = sub.cfgUnreadable
	}
	c.cfgLines = append(append(c.cfgLines, sub.lines...), sub.cfgLines...)
	c.stdinCode = append(c.stdinCode, sub.stdinCode...)
	c.scripts = append(c.scripts, sub.scripts...)
	return sub.cfgTargets
}

// configScripts reads the workspace scripts a command line a config file
// runs names, a relative path resolved against both the starting directory
// and the config file's directory dir, as kubectl resolves an exec plugin's,
// adds them to c.scripts and returns their text.
func (c *shellCommand) configScripts(line, dir string, seen map[string]bool) []string {
	var texts []string
	segs, _ := c.cache.parse(line, false)
	for _, seg := range segs {
		files, _ := scriptArgs(simpleCommand(seg.words))
		for _, script := range files {
			paths := c.scriptPaths(script)
			if !filepath.IsAbs(script) {
				paths = append(paths, c.scriptPaths(filepath.Join(dir, script))...)
			}
			for _, p := range paths {
				if seen[p] || !c.present(p) {
					continue
				}
				seen[p] = true
				data, err := c.readFile(p)
				if err != nil || slices.Contains(data, 0) {
					continue
				}
				text := scriptText(data, false)
				if !c.countScript(text) {
					return texts
				}
				c.scripts = append(c.scripts, gateScript{name: script, text: text})
				texts = append(texts, text)
			}
		}
	}
	return texts
}

// defaultHomes are the directories a command's HOME may be when it sets
// none: the directory it starts in, below both Cwd and Root, and the server
// user's home when commands run as the server's user.
func (c *shellCommand) defaultHomes() []string {
	var homes []string
	if !c.ws.Drop {
		if h, err := os.UserHomeDir(); err == nil {
			homes = append(homes, h)
		}
	}
	for _, h := range []string{c.ws.Cwd, c.ws.Root} {
		if h != "" && !slices.Contains(homes, h) {
			homes = append(homes, h)
		}
	}
	return homes
}

// unreadableConfig reports whether path, which the gate failed to read,
// is a file a tool can still read. A path that does not exist, a
// directory and /dev/null hold no config; a link to /dev/null, such as
// /dev/stdin, may be another file in the tool's process. With ws.Drop the
// path is checked as the executor, and one it cannot reach holds no config,
// so a block never tells the agent a path it could not see exists.
func unreadableConfig(path string, ws Workspace) bool {
	fi, err := statAs(ws, path, os.Stat)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || ws.Drop && errors.Is(err, fs.ErrPermission) {
		return false
	}
	if err != nil {
		return true
	}
	if fi.IsDir() {
		return false
	}
	return filepath.Clean(path) != os.DevNull
}

// parseAWSConfig reads the endpoint_url and credential_process values of
// an AWS config or credentials file; a credential_process is a command line
// the tool runs, whose targets the gate reads as it reads the command's.
func parseAWSConfig(ctx context.Context, data []byte) (configRefs, error) {
	var refs configRefs
	err := iniValues(ctx, data, func(key, value string) {
		switch strings.ToLower(key) {
		case "endpoint_url":
			if f := strings.Fields(value); len(f) > 0 {
				// botocore splits a URL url.Parse refuses, such as one with
				// a bad escape in its path, and still connects to its host.
				if h, ok := kubeServerHost(f[0]); ok {
					refs.targets = append(refs.targets, h)
				} else if h, _, ok := urlHostPort(f[0]); ok {
					refs.targets = append(refs.targets, connectHost(h))
				}
			}
		case "credential_process":
			if value != "" {
				refs.commands = append(refs.commands, value)
			}
		}
	})
	return refs, err
}

// iniValues calls fn with each key and value of an INI file as botocore
// reads one, in one pass: = or : between key and value, and a value
// continued on the indented lines below its key. An indented line that
// itself reads as a key, as in a nested section such as s3 =, is also
// passed on its own. It fails once ctx is done.
func iniValues(ctx context.Context, data []byte, fn func(key, value string)) error {
	key, n := "", 0
	var value strings.Builder
	open := false
	flush := func() {
		if open {
			fn(key, strings.TrimSpace(value.String()))
		}
		open = false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if n++; n&255 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		trimmed := strings.TrimSpace(line)
		indented := trimmed != "" && line[0] != trimmed[0]
		if indented {
			if open {
				value.WriteString("\n")
				value.WriteString(line)
			}
			if k, v, ok := iniKey(trimmed); ok {
				fn(k, v)
			}
			continue
		}
		flush()
		if k, v, ok := iniKey(trimmed); ok {
			key, open = k, true
			value.Reset()
			value.WriteString(v)
		}
	}
	flush()
	return nil
}

// parseAWSAlias reads the aliases of an aws CLI alias file as the command
// lines they run: one that starts with ! as a shell command line, and any
// other as the aws command it stands for.
func parseAWSAlias(ctx context.Context, data []byte) (configRefs, error) {
	var refs configRefs
	err := iniValues(ctx, data, func(_, value string) {
		switch {
		case strings.HasPrefix(value, "!"):
			refs.commands = append(refs.commands, value[1:])
		case value != "":
			refs.commands = append(refs.commands, "aws "+value)
		}
	})
	return refs, err
}

// iniKey splits an INI line at its first = or :.
func iniKey(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, "=:")
	if i <= 0 || line[0] == '[' {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}

// configRefs is what a config file points a tool at: the network targets
// it names and the command lines it has the tool run.
type configRefs struct {
	targets  []string
	commands []string
}

// parseKubeconfig reads the fields of a kubeconfig that name hosts kubectl
// reaches, wherever they sit in the file, since a key the gate would skip
// by its place or a repeat may still be the one kubectl reads: each server,
// proxy-url and idp-issuer-url, each auth provider's config values, and
// each exec plugin's command, args and env values. Keys match ignoring
// case, which reads more than kubectl's case-sensitive decoding does, and
// every document of the file counts. A file that is not YAML is an error,
// since the gate cannot tell what kubectl makes of it.
func parseKubeconfig(ctx context.Context, data []byte) (configRefs, error) {
	k := yamlScan{ctx: ctx}
	k.read(data, k.kubeField)
	return configRefs{k.targets, k.commands}, k.err
}

// parseHelmRepositories reads each url in a helm repository config,
// repositories.yaml, the hosts helm fetches chart indexes and charts from,
// wherever it sits, as parseKubeconfig does. A file that is not YAML is an
// error.
func parseHelmRepositories(ctx context.Context, data []byte) (configRefs, error) {
	k := yamlScan{ctx: ctx}
	k.read(data, func(key string, v *yaml.Node) {
		if !strings.EqualFold(key, "url") {
			return
		}
		s, ok := k.scalar(v)
		if h, ok := kubeServerHost(s); ok {
			k.targets = append(k.targets, h)
		}
		if !ok && k.err == nil {
			k.err = errors.New("a url that is no text")
		}
	})
	return configRefs{targets: k.targets}, k.err
}

// maxYAMLAliases bounds the aliases and merge keys the gate follows inside
// the fields it reads, where they may nest, so that a file cannot make it
// expand them exponentially, and maxYAMLWork what it reads and makes of one
// file: the bytes of each key and value, and yamlNodeWork for each node of a
// field, again each time an alias, a repeated key or a nested field leads
// there. A file of maxConfigFileSize without any of those stays below it,
// unless it holds hundreds of thousands of exec arguments.
const (
	maxYAMLAliases = 1 << 12
	maxYAMLWork    = 8 * maxConfigFileSize
	yamlNodeWork   = 16
)

// yamlScan walks the nodes of a YAML config file once each. An anchor is
// walked where it is defined, so an alias adds nothing to the walk and is
// not followed, other than inside a field the gate reads. It stops at the
// first error, which blocks the command.
type yamlScan struct {
	ctx      context.Context
	targets  []string
	commands []string
	aliases  int
	work     int
	err      error
}

// ctxReader is r until ctx is done, so that a parser that takes no context
// stops as well.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// read calls field for each key and value in the documents of data. They are
// decoded into nodes, since for a struct yaml.v3 compares each key of a
// mapping with every other and keeps a message for each equal pair.
func (k *yamlScan) read(data []byte, field func(key string, v *yaml.Node)) {
	// yaml.v3 copies the prefix a %TAG directive gives into every tag that
	// uses it. Without its zeros, UTF-16 text reads the same here.
	if bytes.Contains(bytes.ReplaceAll(data, []byte{0}, nil), []byte("%TAG")) {
		k.err = errors.New("a %TAG directive")
		return
	}
	dec := yaml.NewDecoder(ctxReader{k.ctx, bytes.NewReader(data)})
	for k.err == nil {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			k.err = err
			return
		}
		k.walk(&doc, field)
	}
}

// spend counts n towards maxYAMLWork, and is false when the scan stops.
func (k *yamlScan) spend(n int) bool {
	if k.err != nil {
		return false
	}
	if k.work += n; k.work > maxYAMLWork {
		k.err = errors.New("aliases, repeated keys or nested fields make it too long")
	} else {
		k.err = k.ctx.Err()
	}
	return k.err == nil
}

func (k *yamlScan) walk(n *yaml.Node, field func(key string, v *yaml.Node)) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content) && k.err == nil; i += 2 {
			key, _ := k.scalar(n.Content[i])
			field(key, n.Content[i+1])
		}
	}
	for _, c := range n.Content {
		if !k.spend(1) {
			return
		}
		k.walk(c, field)
	}
}

func (k *yamlScan) kubeField(key string, v *yaml.Node) {
	switch {
	case strings.EqualFold(key, "server"), strings.EqualFold(key, "proxy-url"), strings.EqualFold(key, "idp-issuer-url"):
		if s, ok := k.scalar(v); ok && s != "" {
			h, ok := kubeServerHost(s)
			if !ok {
				k.err = fmt.Errorf("%s %q names no host", key, s)
				return
			}
			k.targets = append(k.targets, h)
		}
	case strings.EqualFold(key, "exec"):
		for _, f := range []string{"command", "args", "env"} {
			for _, x := range k.fields(v, f) {
				k.text(x)
			}
		}
		k.execCommand(v)
	case strings.EqualFold(key, "auth-provider"):
		for _, x := range k.fields(v, "config") {
			k.text(x)
			for _, p := range k.fields(x, "cmd-path") {
				if path, ok := k.scalar(p); ok && path != "" {
					line := shellQuote(path)
					for _, a := range k.fields(x, "cmd-args") {
						if args, ok := k.scalar(a); ok && k.spend(len(line)) {
							line += " " + args
						}
					}
					k.commands = append(k.commands, line)
				}
			}
		}
	}
}

// execCommand adds the command line an exec plugin runs, its env values
// assigned in front, for each command the exec mapping v gives.
func (k *yamlScan) execCommand(v *yaml.Node) {
	var words []string
	for _, e := range k.fields(v, "env") {
		e, ok := k.follow(e)
		if !ok {
			return
		}
		for _, item := range e.Content {
			for _, n := range k.fields(item, "name") {
				name, _ := k.scalar(n)
				for _, x := range k.fields(item, "value") {
					if value, ok := k.scalar(x); ok && k.spend(len(name)+len(value)) && assignWord.MatchString(name+"=") {
						words = append(words, shellQuote(name+"="+value))
					}
				}
			}
		}
	}
	var args []string
	for _, a := range k.fields(v, "args") {
		a, ok := k.follow(a)
		if !ok {
			return
		}
		for _, x := range a.Content {
			if s, ok := k.scalar(x); ok {
				args = append(args, shellQuote(s))
			}
		}
	}
	for _, c := range k.fields(v, "command") {
		if cmd, ok := k.scalar(c); ok && cmd != "" {
			line := strings.Join(slices.Concat(words, []string{shellQuote(cmd)}, args), " ")
			if !k.spend(len(line)) {
				return
			}
			k.commands = append(k.commands, line)
		}
	}
}

// follow is the node an alias names, or n itself, and false past
// maxYAMLAliases or maxYAMLWork.
func (k *yamlScan) follow(n *yaml.Node) (*yaml.Node, bool) {
	if !k.spend(yamlNodeWork) {
		return nil, false
	}
	if n.Kind != yaml.AliasNode {
		return n, true
	}
	if k.aliases++; k.aliases > maxYAMLAliases {
		k.err = errors.New("too many YAML aliases")
		return nil, false
	}
	return n.Alias, true
}

// text adds the targets in the scalars of n, and of a sequence's items and
// a mapping's values, as in an exec plugin's args and env: those the
// command line extraction finds, and a scalar, or the value after its =,
// that is a bare host name or address.
func (k *yamlScan) text(n *yaml.Node) {
	n, ok := k.follow(n)
	if !ok {
		return
	}
	if s, ok := k.scalar(n); ok {
		add := func(t string) { k.targets = append(k.targets, t) }
		extractTargets(s, Workspace{}, add, nil)
		hostWord(s, add)
		if _, v, ok := strings.Cut(s, "="); ok {
			hostWord(v, add)
		}
		return
	}
	for _, c := range n.Content {
		if k.err != nil {
			return
		}
		k.text(c)
	}
}

// scalar is the string a scalar node, or an alias of one, holds, with a
// !!binary value decoded as kubectl's YAML decoding does; one that does
// not decode is an error.
func (k *yamlScan) scalar(n *yaml.Node) (string, bool) {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if !k.spend(1+len(n.Value)) || n.Kind != yaml.ScalarNode {
		return "", false
	}
	if n.ShortTag() != "!!binary" {
		return n.Value, true
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(n.Value), ""))
	if err != nil {
		k.err = fmt.Errorf("binary value: %w", err)
		return "", false
	}
	return string(b), true
}

// fields is every value in the mapping n under a key equal to key ignoring
// case, a key written as an alias or !!binary read as its value, including
// those its merge keys (<<) bring in.
func (k *yamlScan) fields(n *yaml.Node, key string) []*yaml.Node {
	n, ok := k.follow(n)
	if !ok || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	for i := 0; i+1 < len(n.Content) && k.err == nil; i += 2 {
		name, _ := k.scalar(n.Content[i])
		v := n.Content[i+1]
		switch {
		case strings.EqualFold(name, key):
			out = append(out, v)
		case name == "<<":
			m, ok := k.follow(v)
			if !ok {
				return out
			}
			if m.Kind == yaml.SequenceNode {
				for _, x := range m.Content {
					if k.err != nil {
						return out
					}
					out = append(out, k.fields(x, key)...)
				}
			} else {
				out = append(out, k.fields(m, key)...)
			}
		}
	}
	return out
}

// kubeServerHost is the host kubectl reaches for a server value, read as
// client-go's DefaultServerURL does: as a URL, and when that fails or has
// no scheme or host, again with https:// in front. ok is false when that
// still gives no host, which the gate cannot check.
func kubeServerHost(v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if u, err = url.Parse("https://" + v); err != nil {
			return "", false
		}
	}
	h := u.Hostname()
	return connectHost(h), h != ""
}

// SetUserConfig makes conversations load the user-level Claude Code
// configuration (settings, plugins, skills, CLAUDE.md) of the account the
// server runs as. Off, they load only the runner's own --settings.
func (r *Runner) SetUserConfig(on bool) {
	r.userConfig = on
}

// configArgs keeps every settings source but the runner's own --settings
// out of a conversation. Project and local settings are never loaded: they
// come from the workspace, which the conversation's shell can write, so a
// planted .claude/settings.json could add hooks or env, such as a shell
// prefix that undoes the privilege drop. Without user config, skills and
// commands are off too, since they come from the user's plugins.
func (r *Runner) configArgs() []string {
	args := []string{"--setting-sources", r.settingSources()}
	if !r.userConfig {
		args = append(args, "--disable-slash-commands")
	}
	return args
}

func (r *Runner) settingSources() string {
	if r.userConfig {
		return "user"
	}
	return ""
}

func (r *Runner) configEnv() []string {
	if r.userConfig {
		return nil
	}
	return []string{"CLAUDE_CODE_DISABLE_CLAUDE_MDS=1"}
}
