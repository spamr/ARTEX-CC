package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type failingScopeStore struct {
	mockStore
	panics bool
}

func (s *failingScopeStore) CheckScope(context.Context, int64, []string) ([]tools.ScopeCheck, error) {
	if s.panics {
		panic("boom")
	}
	return nil, errors.New("connection refused by 10.0.0.9")
}

func TestHookFailuresSayWhatFailed(t *testing.T) {
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))

	dataDir := t.TempDir()
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	r.shell = ShellConfig{Enabled: true, Capture: true}
	if err := r.SetHooks("http://127.0.0.1:1/runner/pretooluse"); err != nil {
		t.Fatal(err)
	}
	store := &failingScopeStore{}
	a := New(store, nil, 1, 1, WithDataDir(dataDir), WithRunner(r))
	conv, err := a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, chatWorkspacesDir, conv.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	ask := func(token, tool, command string) (int, string) {
		body, _ := json.Marshal(map[string]any{"tool_name": tool, "tool_input": map[string]string{"command": command}})
		req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", bytes.NewReader(body))
		req.Header.Set(scopeTokenHdr, token)
		rec := httptest.NewRecorder()
		a.RunnerHookHandler().ServeHTTP(rec, req)
		var out struct{ Error, Decision, Reason string }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if out.Decision == "allow" {
			return rec.Code, "allow"
		}
		return rec.Code, out.Error + out.Reason
	}
	token := r.HookToken(conv.ID)
	const again, stop = "Try again shortly; if it fails again, stop", "does not help"
	check := func(name string, code int, msg string, wantCode int, wants ...string) {
		t.Helper()
		if code != wantCode {
			t.Errorf("%s: status %d, want %d", name, code, wantCode)
		}
		for _, w := range wants {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: %q does not say %q", name, msg, w)
			}
		}
		if wants[len(wants)-1] != again && strings.Contains(msg, "Try again shortly") {
			t.Errorf("%s: %q suggests a retry", name, msg)
		}
	}

	code, msg := ask(token, "Bash", "nmap in.htb")
	check("database", code, msg, http.StatusInternalServerError, "not a scope decision", again)
	if strings.Contains(msg, "10.0.0.9") {
		t.Errorf("the agent is told the raw error: %q", msg)
	}
	store.panics = true
	code, msg = ask(token, "Bash", "nmap in.htb")
	check("panic", code, msg, http.StatusInternalServerError, "internal error", "fails the same way again")
	if !strings.Contains(log.String(), "panic=boom") {
		t.Errorf("the panic is not in the log: %s", log.String())
	}
	code, msg = ask(conv.ID+".00", "Bash", "id")
	check("token", code, msg, http.StatusUnauthorized, "refused this conversation's hook token", "not a scope decision", stop)
	code, msg = ask(token, "Bash", strings.Repeat("a", MaxHookCall))
	check("size", code, msg, http.StatusOK, "larger than 1 MiB", "not a scope decision", stop)

	notices := func(file string) int {
		events, err := a.chat.Events(conv.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range events {
			if ev.Kind == ChatKindNotice && strings.Contains(ev.Text, file) {
				n++
			}
		}
		return n
	}
	rules, approvals := filepath.Join(dataDir, interceptRulesPath), filepath.Join(dataDir, approvalsPath)
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for round := 1; round < 3; round++ {
		write(rules, "[{")
		for range 3 {
			code, msg = ask(token, "Write", "")
			check("rules", code, msg, http.StatusInternalServerError, "cannot read its file "+interceptRulesPath, "not a scope decision", stop)
		}
		if n := notices(interceptRulesPath); n != round {
			t.Errorf("round %d: %d notices about the rules", round, n)
		}
		write(rules, `[{"id":"r1","pattern":"Ask*","scope":"tool_name","action":"ask","enabled":true}]`)
		if _, msg := ask(token, "Write", ""); msg != "allow" {
			t.Errorf("after the repair: %q", msg)
		}
	}
	write(approvals, "{")
	for range 2 {
		code, msg = ask(token, "AskMe", "")
		check("approvals", code, msg, http.StatusInternalServerError, "cannot read its file "+approvalsPath, stop)
	}
	if n := notices(approvalsPath); n != 1 {
		t.Errorf("%d notices about the approvals", n)
	}
}
