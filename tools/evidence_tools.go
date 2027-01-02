package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
)

// ExecConfig controls how capture_command_output runs the child process.
type ExecConfig struct {
	// Drop runs the command as UID and GID with supplementary groups
	// cleared, instead of the server's own user.
	Drop     bool
	UID, GID int
	// NoNewPrivs runs the dropped command under ConfineExecutor and without
	// NMAP_PRIVILEGED, for executor egress confinement.
	NoNewPrivs bool
	// Env is added to the allowlisted environment the command gets, such
	// as the recording proxy's variables from ProxyEnv.
	Env []string
	// Gate, when set, must also allow a command, after the check of the
	// hosts its text names.
	Gate CommandGate
	// ServeTaskID is the engagement serve started with, which the web UI's
	// Scope page shows, for the advice in the gate's refusals.
	ServeTaskID int64
	// Proxies are the addresses the recording proxy and the SOCKS5
	// listener listen on, which the scope gate does not count as targets.
	Proxies []string
	// RefuseChat refuses commands from web UI chat conversations, whose
	// identities start with chat/.
	RefuseChat bool
}

// CommandGate returns why command may not run in taskID's engagement, or
// empty when it may. The api package owns the shell gate, so the caller
// passes it in.
type CommandGate func(ctx context.Context, store Store, taskID int64, command string) (string, error)

// RiskScorer scores a shell command's danger level. The tools package
// cannot import the api package (which owns ShellRisk), so the caller
// passes the scorer in.
type RiskScorer func(cmd string) (score int, level string, reasons []string)

// RegisterEvidenceTools registers evidence management tools. exec
// controls privilege dropping for capture_command_output; a zero value
// runs the command as the server user. risk, when non-nil, scores each
// captured command and includes the result in the response.
func RegisterEvidenceTools(reg *Registry, evidenceStore *evidence.Store, store Store, taskID, explorationID int64, exec ExecConfig, risk RiskScorer) {
	reg.evidenceSaved = func(ctx context.Context, id string) (bool, error) {
		saved, err := evidenceStore.List(ctx, taskID, nil)
		return slices.ContainsFunc(saved, func(ev evidence.Evidence) bool { return ev.ID == id }), err
	}
	reg.Register(makeSaveEvidence(evidenceStore, store, taskID))
	reg.Register(makeListEvidence(evidenceStore, taskID))
	reg.Register(makeGetEvidence(evidenceStore))
	reg.Register(makeCaptureCommandOutput(evidenceStore, store, taskID, exec, risk))
	reg.Register(makeBindFactEvidence(evidenceStore, store, taskID, explorationID))
	reg.Register(makeBindFindingEvidence(evidenceStore, store, taskID))
}

func makeSaveEvidence(es *evidence.Store, store Store, taskID int64) Tool {
	return Tool{
		Name:     "save_evidence",
		Category: CategoryEvidence,
		Description: "Save a piece of evidence (screenshot, PoC output, config extract, etc.) " +
			"linked to a finding. Content is base64-encoded.",
		Schema: obj(map[string]any{
			"finding_id":     intp("finding to attach this evidence to"),
			"kind":           enm([]string{"screenshot", "poc_output", "request_response", "config_file", "log_extract", "other"}, "type of evidence"),
			"filename":       str("original filename for the artifact"),
			"content_base64": str("base64-encoded file content"),
		}, "finding_id", "kind", "filename", "content_base64"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID     json.RawMessage `json:"finding_id"`
				Kind          string          `json:"kind"`
				Filename      string          `json:"filename"`
				ContentBase64 string          `json:"content_base64"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}

			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return errResult("finding_id is required"), nil
			}
			if strings.TrimSpace(a.Kind) == "" {
				return errResult("kind is required"), nil
			}
			if strings.TrimSpace(a.Filename) == "" {
				return errResult("filename is required"), nil
			}
			if strings.TrimSpace(a.ContentBase64) == "" {
				return errResult("content_base64 is required"), nil
			}

			const maxEvidenceBase64Len = 50 * 1024 * 1024 * 4 / 3
			if len(a.ContentBase64) > maxEvidenceBase64Len {
				return errResult("evidence too large (50 MB limit)"), nil
			}

			exists, err := store.FindingExists(ctx, taskID, findingID)
			if err != nil {
				return errResult("check finding: " + err.Error()), nil
			}
			if !exists {
				return errResult(fmt.Sprintf("finding %d not found", findingID)), nil
			}

			if len(a.ContentBase64) > maxEvidenceBase64Len {
				return errResult(fmt.Sprintf("content_base64 exceeds %dMB limit", maxEvidenceBytes/(1024*1024))), nil
			}

			data, err := base64.StdEncoding.DecodeString(a.ContentBase64)
			if err != nil {
				return errResult("invalid base64: " + err.Error()), nil
			}

			// A capture could read the file back, so its text and name count
			// as written by the agent when bind_fact_evidence checks a fact.
			windows, err := inputWindows(a.Filename, string(data))
			if err != nil {
				return errResult("evidence not saved: " + err.Error() + "; compress it or save it in parts"), nil
			}
			if err := store.RecordAgentInput(ctx, taskID, windows); err != nil {
				return errResult("record evidence input: " + err.Error()), nil
			}

			ev, err := es.Save(ctx, taskID, findingID, a.Kind, a.Filename, bytes.NewReader(data))
			if err != nil {
				return errResult("save evidence: " + err.Error()), nil
			}

			return jsonResult(map[string]any{
				"id":     ev.ID,
				"sha256": ev.SHA256,
				"size":   ev.Size,
				"path":   ev.Filename,
			})
		},
	}
}

func makeListEvidence(es *evidence.Store, taskID int64) Tool {
	return Tool{
		Name:        "list_evidence",
		Category:    CategoryEvidence,
		Description: "List evidence artifacts for the current engagement, optionally filtered by finding.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"finding_id": intp("filter by finding id (optional)"),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}

			var findingIDPtr *int64
			if fid := pid(a.FindingID); fid > 0 {
				findingIDPtr = &fid
			}

			items, err := es.List(ctx, taskID, findingIDPtr)
			if err != nil {
				return errResult("list evidence: " + err.Error()), nil
			}

			out := make([]map[string]any, 0, len(items))
			for _, ev := range items {
				out = append(out, map[string]any{
					"id":         ev.ID,
					"finding_id": ev.FindingID,
					"kind":       ev.Kind,
					"filename":   ev.Filename,
					"size":       ev.Size,
					"sha256":     ev.SHA256,
					"created_at": ev.CreatedAt,
				})
			}
			return jsonResult(map[string]any{
				"count":    len(out),
				"evidence": out,
			})
		},
	}
}

func makeGetEvidence(es *evidence.Store) Tool {
	return Tool{
		Name:        "get_evidence",
		Category:    CategoryEvidence,
		Description: "Read evidence content by ID. Returns base64-encoded data.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"id": str("evidence id"),
		}, "id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.ID) == "" {
				return errResult("id is required"), nil
			}

			ev, err := es.Get(ctx, a.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			rc, err := es.Read(ctx, a.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			defer rc.Close()

			var buf bytes.Buffer
			if _, err := buf.ReadFrom(rc); err != nil {
				return errResult("read evidence: " + err.Error()), nil
			}

			return notedResult("content_base64", map[string]any{
				"id":             ev.ID,
				"filename":       ev.Filename,
				"kind":           ev.Kind,
				"content_base64": base64.StdEncoding.EncodeToString(buf.Bytes()),
				"sha256":         ev.SHA256,
			})
		},
	}
}

const (
	maxEvidenceBytes     = 50 * 1024 * 1024
	maxEvidenceBase64Len = maxEvidenceBytes * 4 / 3
)

// capture_command_output holds a command's output in memory until it
// ends, once per concurrent call, so it keeps less than save_evidence
// accepts.
var (
	commandTimeout  = 30 * time.Second
	maxCaptureBytes = 10 * 1024 * 1024
)

// cappedOutput keeps the first limit bytes written to it and calls full
// once a write goes past them. It accepts and drops the rest, so the
// command never blocks on a full pipe before it is killed. It grows its
// buffer itself, so the capacity never passes limit.
type cappedOutput struct {
	buf       []byte
	limit     int
	truncated bool
	full      func()
}

func (c *cappedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if c.truncated {
		return n, nil
	}
	if room := c.limit - len(c.buf); len(p) > room {
		p = p[:room]
		c.truncated = true
		defer c.full()
	}
	if need := len(c.buf) + len(p); need > cap(c.buf) {
		grown := make([]byte, len(c.buf), min(c.limit, max(need, 2*cap(c.buf), 4096)))
		copy(grown, c.buf)
		c.buf = grown
	}
	c.buf = append(c.buf, p...)
	return n, nil
}

// runInGroup runs cmd in a process group of its own, killed with it when
// cmd's context ends and once cmd has exited, so no background child
// outlives the call.
func runInGroup(cmd *exec.Cmd) error {
	setProcessGroup(cmd)
	err := cmd.Run()
	if cmd.Process != nil {
		killProcessGroup(cmd)
	}
	return err
}

// execTracker counts the capture_command_output commands running, so
// serve can end them before it lifts the egress restriction they run
// under.
type execTracker struct {
	mu     sync.Mutex
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
}

func newExecTracker() *execTracker {
	ctx, cancel := context.WithCancel(context.Background())
	return &execTracker{ctx: ctx, cancel: cancel}
}

var runningExecs = newExecTracker()

// start counts a command in, unless stop was called. The command must end
// once ctx is done, and call done when it has.
func (t *execTracker) start() (ctx context.Context, done func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return nil, nil, false
	}
	t.wg.Add(1)
	return t.ctx, t.wg.Done, true
}

func (t *execTracker) stop() {
	t.mu.Lock()
	t.cancel()
	t.mu.Unlock()
	t.wg.Wait()
}

// StopExecs kills the capture_command_output commands still running, with
// their process groups, refuses new ones, and waits for them to end.
func StopExecs() { runningExecs.stop() }

func makeCaptureCommandOutput(es *evidence.Store, store Store, taskID int64, ec ExecConfig, risk RiskScorer) Tool {
	return Tool{
		Name:     "capture_command_output",
		Category: CategoryEvidence,
		Description: "Run a command and save its combined stdout+stderr as evidence (kind=poc_output). " +
			"The command must only target in-scope hosts. Returns evidence ID, exit code, and an output preview. " +
			fmt.Sprintf("The command is killed after %s, or once its output passes %d MiB; ", commandTimeout, maxCaptureBytes/(1024*1024)) +
			"the output so far is still saved, and the result marks it timed_out or truncated. " +
			"finding_id is optional: with it the output is saved as that finding's evidence, and bind_finding_evidence " +
			"with the returned evidence_id is what makes it back the finding, so a reproduction the proxy cannot see " +
			"(SSH, SMB, LDAP) proves it; without it the output is evidence for a fact, which bind_fact_evidence can verify " +
			"so the fact proves a goal over a protocol the recording proxy does not see.",
		Schema: obj(map[string]any{
			"finding_id":  intp("finding to attach this evidence to (optional)"),
			"command":     str("shell command to execute"),
			"description": str("what this command demonstrates"),
		}, "command"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if ec.RefuseChat && strings.HasPrefix(IdentityName(ctx), "chat/") {
				return errResult("command execution is not available to web UI chat conversations in this setup: the server cannot run commands as a separate unprivileged user"), nil
			}
			var a struct {
				FindingID   json.RawMessage `json:"finding_id"`
				Command     string          `json:"command"`
				Description string          `json:"description"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}

			findingID := pid(a.FindingID)
			if findingID <= 0 && len(a.FindingID) > 0 && string(a.FindingID) != "null" {
				return errResult("finding_id must be a positive finding id, or omitted"), nil
			}
			if strings.TrimSpace(a.Command) == "" {
				return errResult("command is required"), nil
			}
			if strings.ContainsRune(a.Command, 0) || strings.ContainsRune(a.Description, 0) {
				return errResult("command and description must not contain a NUL character"), nil
			}

			if findingID > 0 {
				exists, err := store.FindingExists(ctx, taskID, findingID)
				if err != nil {
					return errResult("check finding: " + err.Error()), nil
				}
				if !exists {
					return errResult(fmt.Sprintf("finding %d not found", findingID)), nil
				}
			}

			targets := extractTargets(a.Command)
			for _, target := range targets {
				inScope, reason, _, err := store.IsInScope(ctx, taskID, target)
				if err != nil {
					return errResult(fmt.Sprintf("scope check for %q: %s", target, err.Error())), nil
				}
				if !inScope {
					// A name this engagement minted with oob_url is its own
					// callback listener, not a target.
					minted, err := store.OOBHostMinted(ctx, taskID, target)
					if err != nil {
						return errResult(fmt.Sprintf("scope check for %q: %s", target, err.Error())), nil
					}
					if minted {
						continue
					}
					return errResult(fmt.Sprintf("command targets out-of-scope host %q: %s", target, reason)), nil
				}
			}
			if ec.Gate != nil {
				reason, err := ec.Gate(ctx, store, taskID, a.Command)
				if err != nil {
					return errResult("scope check: " + err.Error()), nil
				}
				if reason != "" {
					return errResult(reason), nil
				}
			}

			// Recorded before it runs, so even a command whose output is never
			// saved counts as text the agent wrote when bind_fact_evidence
			// checks a fact against another capture.
			windows, err := inputWindows(a.Command, a.Description)
			if err != nil {
				return errResult("command not run: " + err.Error()), nil
			}
			captureID, err := store.StartCommandCapture(ctx, taskID, a.Command, a.Description, windows)
			if err != nil {
				return errResult("record the command: " + err.Error()), nil
			}

			stopCtx, done, ok := runningExecs.start()
			if !ok {
				return errResult("the server is shutting down"), nil
			}
			defer done()
			if ec.Drop {
				defer holdDroppedRun(ec.UID)()
			}
			cmdCtx, cancel := context.WithTimeout(ctx, commandTimeout)
			defer cancel()
			defer context.AfterFunc(stopCtx, cancel)()

			cmd := exec.CommandContext(cmdCtx, "sh", "-c", a.Command)
			cmd.Env = ExecEnv(os.Environ(), ec.Env)
			cmd.WaitDelay = 2 * time.Second
			out := &cappedOutput{limit: maxCaptureBytes, full: cancel}
			cmd.Stdout, cmd.Stderr = out, out
			var execErr error
			if ec.Drop {
				cmd.Env = append(cmd.Env, WorkspaceHomeEnv()...)
				if wd, err := os.Getwd(); err == nil {
					cmd.Env = append(cmd.Env, "HOME="+wd)
				}
				execErr = runDropped(cmd, ec.UID, ec.GID, ec.NoNewPrivs)
			} else {
				if home, ok := os.LookupEnv("HOME"); ok {
					cmd.Env = append(cmd.Env, "HOME="+home)
				}
				execErr = runInGroup(cmd)
			}

			if stopCtx.Err() != nil {
				return errResult("command stopped: the server is shutting down"), nil
			}
			if ctx.Err() != nil {
				return errResult("command stopped: the call was canceled"), nil
			}
			if cmd.ProcessState == nil || errors.Is(execErr, errNotStarted) {
				return errResult("exec: " + execErr.Error()), nil
			}
			exitCode := cmd.ProcessState.ExitCode()
			timedOut := exitCode == -1 && !out.truncated && errors.Is(cmdCtx.Err(), context.DeadlineExceeded)

			desc := a.Description
			if desc == "" {
				desc = a.Command
			}
			filename := "poc_" + sanitizeForFilename(desc) + ".txt"

			// The description goes on one line, so the header's own lines are
			// exactly the command, the exit code, the description and the
			// notes: a description that holds a "# timed_out:" line of its own
			// would otherwise read as one.
			header := fmt.Sprintf("$ %s\n# exit_code: %d\n# description: %s\n", a.Command, exitCode, headerLine(desc))
			if timedOut {
				header += fmt.Sprintf("# timed_out: killed after %s\n", commandTimeout)
			}
			if out.truncated {
				header += fmt.Sprintf("# truncated: killed once its output passed %d bytes\n", maxCaptureBytes)
			}
			header += "\n"
			output := out.buf
			content := io.MultiReader(strings.NewReader(header), bytes.NewReader(output))

			ev, err := es.Save(ctx, taskID, findingID, "poc_output", filename, content)
			if err != nil {
				return errResult("save evidence: " + err.Error()), nil
			}
			captureErr := store.FinishCommandCapture(ctx, captureID, ev.ID, ev.SHA256, int64(len(header)))

			preview, err := maskPage(ctx, output[:min(len(output), 500)], 0, func(offset, length int64) ([]byte, error) {
				return output[offset:min(offset+length, int64(len(output)))], nil
			})
			if err != nil {
				preview = []byte(redact.SkippedMarker)
			}

			// data_note comes last, since the web UI's Commands page shows only
			// the start of a result.
			res := struct {
				EvidenceID string         `json:"evidence_id"`
				ExitCode   int            `json:"exit_code"`
				Next       string         `json:"next,omitempty"`
				Note       string         `json:"note,omitempty"`
				Preview    string         `json:"output_preview"`
				Risk       map[string]any `json:"risk,omitempty"`
				TimedOut   bool           `json:"timed_out,omitempty"`
				Truncated  bool           `json:"truncated,omitempty"`
				DataNote   string         `json:"data_note"`
			}{
				EvidenceID: ev.ID,
				ExitCode:   exitCode,
				Preview:    string(preview),
				TimedOut:   timedOut,
				Truncated:  out.truncated,
				DataNote:   commandDataNote,
			}
			if findingID > 0 {
				res.Next = fmt.Sprintf("bind this output to finding %d with bind_finding_evidence, role proof or verification, so the capture backs it", findingID)
			}
			if captureErr != nil {
				res.Note = "the capture could not be recorded, so bind_fact_evidence cannot verify a fact against it: " + captureErr.Error()
			}
			if risk != nil {
				score, level, reasons := risk(a.Command)
				res.Risk = map[string]any{
					"score":   score,
					"level":   level,
					"reasons": reasons,
				}
			}

			return jsonResult(res)
		},
	}
}

var (
	ipv4Re   = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	domainRe = regexp.MustCompile(`\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+)\b`)
)

// extractTargets lists the IPv4 addresses and host names anywhere in
// command. A dotted word is a host name when it ends in a public suffix or
// a lab TLD and has no common file extension, so exploit.py is a file; the
// gate (ExecConfig.Gate) reads one as a host by its place instead, as a
// network tool's target, a URL's host or a host:port.
func extractTargets(command string) []string {
	seen := map[string]bool{}
	var targets []string

	for _, m := range ipv4Re.FindAllString(command, -1) {
		ip := net.ParseIP(m)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if !seen[m] {
			seen[m] = true
			targets = append(targets, m)
		}
	}

	for _, m := range domainRe.FindAllString(command, -1) {
		m = strings.ToLower(m)
		if m == "github.com" || m == "golang.org" || !hostname.KnownSuffix(m) || hostname.FileExt(m) {
			continue
		}
		if !seen[m] {
			seen[m] = true
			targets = append(targets, m)
		}
	}

	return targets
}

func sanitizeForFilename(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
	if len(s) > 50 {
		s = s[:50]
	}
	return s
}
