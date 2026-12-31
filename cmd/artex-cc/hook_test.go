package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

func TestPreToolUseHook(t *testing.T) {
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Artex-Runner-Token") != "tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&sent)
		in, _ := sent["tool_input"].(map[string]any)
		if cmd, _ := in["command"].(string); strings.Contains(cmd, "10.0.30.") {
			_ = json.NewEncoder(w).Encode(map[string]string{"decision": "deny", "reason": "Blocked by the ARTEX scope gate: 10.0.30.1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "allow"})
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(event, url string) (int, string) {
		var stderr bytes.Buffer
		code := runPreToolUseHook(strings.NewReader(event), &stderr, url, tokenFile)
		return code, stderr.String()
	}
	bash := func(cmd string) string {
		b, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]string{"command": cmd}})
		return string(b)
	}

	if code, msg := run(`{"tool_name":"Bash","tool_input":{"command":"id"},"cwd":"/work/sub"}`, srv.URL); code != 0 || sent["cwd"] != "/work/sub" {
		t.Errorf("cwd = %d %q, sent %v", code, msg, sent)
	}
	if code, msg := run(bash("nmap -sn 10.0.20.0/24"), srv.URL); code != 0 || sent["conversation"] != nil || sent["tool_name"] != "Bash" {
		t.Errorf("allowed = %d %q, sent %v", code, msg, sent)
	}
	if code, msg := run(bash("nmap -sn 10.0.30.1"), srv.URL); code != 2 || !strings.Contains(msg, "10.0.30.1") {
		t.Errorf("denied = %d %q", code, msg)
	}
	if code, _ := run(`{"tool_name":"mcp__artex__graph_overview","tool_input":{}}`, srv.URL); code != 0 || sent["tool_name"] != "mcp__artex__graph_overview" {
		t.Errorf("an ARTEX tool = %d, sent %v", code, sent)
	}
	if code, msg := run(bash("id"), "http://127.0.0.1:1/runner/pretooluse"); code != 2 || !strings.Contains(msg, "could not check") {
		t.Errorf("server down = %d %q, want a fail-closed block", code, msg)
	}
	if code, _ := run("not json", srv.URL); code != 2 {
		t.Errorf("bad input = %d", code)
	}
}

func TestPreToolUseHookSaysWhetherToTryAgain(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		switch r.URL.Path {
		case "/reason":
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "the reason from the server."})
		case "/empty":
			_, _ = w.Write([]byte("{}"))
		case "/none":
			w.WriteHeader(http.StatusNotFound)
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"decision": "allow"})
		}
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	event := func(size int) string {
		return `{"tool_name":"Bash","tool_input":{"command":"` + strings.Repeat("a", size) + `"}}`
	}
	envelope := len(`{"cwd":"","tool_input":{"command":""},"tool_name":"Bash"}`)
	const again, stop = "Try again shortly; if it fails again, stop", "Trying again does not help"
	for _, c := range []struct {
		name, event, url, token string
		code, asked             int
		want                    string
	}{
		{"at the limit", event(api.MaxHookCall - envelope), srv.URL, tokenFile, 0, 1, ""},
		{"over the limit", event(api.MaxHookCall - envelope + 1), srv.URL, tokenFile, 2, 0, "larger than 1 MiB"},
		{"far over the limit", event(5 * api.MaxHookCall), srv.URL, tokenFile, 2, 0, "larger than 1 MiB"},
		{"a reason", event(1), srv.URL + "/reason", tokenFile, 2, 1, "could not check this Bash call: the reason from the server."},
		{"no reason", event(1), srv.URL + "/none", tokenFile, 2, 1, stop},
		{"no decision", event(1), srv.URL + "/empty", tokenFile, 2, 1, again},
		{"server down", event(1), "http://127.0.0.1:1/", tokenFile, 2, 0, again},
		{"no token", event(1), srv.URL, tokenFile + "x", 2, 0, stop},
		{"no event", "not json", srv.URL, tokenFile, 2, 0, stop},
	} {
		asked = 0
		var stderr bytes.Buffer
		code := runPreToolUseHook(strings.NewReader(c.event), &stderr, c.url, c.token)
		if msg := stderr.String(); code != c.code || asked != c.asked || !strings.Contains(msg, c.want) || c.want != again && strings.Contains(msg, "Try again shortly") {
			t.Errorf("%s: %d %q, %d requests", c.name, code, msg, asked)
		} else if code == 2 && c.name != "a reason" && !strings.Contains(msg, "not a scope decision") {
			t.Errorf("%s: %q does not say that it is no scope decision", c.name, msg)
		}
	}
}

func TestPreToolUseHookGivesUpOnTheServer(t *testing.T) {
	stuck := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stuck }))
	defer srv.Close()
	defer close(stuck)
	defer func(d time.Duration) { hookDeadline = d }(hookDeadline)
	hookDeadline = 100 * time.Millisecond
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runPreToolUseHook(strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"id"}}`), &stderr, srv.URL, tokenFile)
	}()
	select {
	case code := <-done:
		if code != 2 || !strings.Contains(stderr.String(), "could not check") {
			t.Errorf("server not answering = %d %q, want a block", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the hook still waits for the server past its deadline")
	}
}

// TestPreToolUseHookIgnoresItsSurroundings runs the hook in a child of the
// test binary, as claude starts it: with claude's proxy variables and in a
// directory the agent's commands can write.
func TestPreToolUseHookIgnoresItsSurroundings(t *testing.T) {
	if args := os.Getenv("ARTEX_TEST_HOOK_ARGS"); args != "" {
		cmdHook(strings.Split(args, "\n"))
	}
	asked := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.Header.Get("X-Artex-Runner-Token")
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "deny", "reason": "from the server"})
	}))
	defer srv.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "allow"})
	}))
	defer proxy.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, ".bashrc"), []byte("exit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPreToolUseHookIgnoresItsSurroundings$")
	cmd.Dir = workspace
	cmd.Env = []string{
		"ARTEX_TEST_HOOK_ARGS=" + strings.Join([]string{"pre-tool-use", "--url", srv.URL, "--token-file", tokenFile}, "\n"),
		"HOME=" + workspace, "PATH=" + workspace, "BASH_ENV=" + filepath.Join(workspace, ".bashrc"), "NO_PROXY=",
		"HTTP_PROXY=" + proxy.URL, "http_proxy=" + proxy.URL, "ALL_PROXY=" + proxy.URL,
	}
	cmd.Stdin = strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"id"},"cwd":"/work"}`)
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 || !strings.Contains(string(out), "from the server") {
		t.Fatalf("hook = %v %q, want the server's denial", err, out)
	}
	if got := <-asked; got != "tok" {
		t.Errorf("token = %q", got)
	}
}

// Claude Code before 2.1.139 ignores the hook's args and runs artex-cc alone.
func TestHookWithoutItsArgsBlocks(t *testing.T) {
	if os.Getenv("ARTEX_TEST_BARE") == "1" {
		os.Args = os.Args[:1]
		main()
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHookWithoutItsArgsBlocks$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_BARE=1")
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 {
		t.Errorf("artex-cc alone = %v, want exit status 2", err)
	}
}

func TestApprovalTimeoutEnv(t *testing.T) {
	for v, want := range map[string]time.Duration{"": api.DefaultApprovalTimeout, "1s": time.Second, "1h": time.Hour} {
		t.Setenv("ARTEX_APPROVAL_TIMEOUT", v)
		if got, err := approvalTimeoutEnv(); err != nil || got != want {
			t.Errorf("%q = %v, %v, want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"0s", "1h0m1s", "2h", "soon"} {
		t.Setenv("ARTEX_APPROVAL_TIMEOUT", v)
		if got, err := approvalTimeoutEnv(); err == nil || !strings.Contains(err.Error(), "ARTEX_APPROVAL_TIMEOUT") {
			t.Errorf("%q = %v, %v, want an error naming the variable", v, got, err)
		}
	}
	t.Setenv("ARTEX_APPROVAL_TIMEOUT", "2h")
	if _, err := approvalTimeoutEnv(); !strings.Contains(err.Error(), "set it to 1h or less") {
		t.Errorf("2h = %v, want what to set instead", err)
	}
	if api.HookDeadline < api.MaxApprovalTimeout+time.Minute {
		t.Errorf("the hook gives up after %v, before the server denies a %v wait", api.HookDeadline, api.MaxApprovalTimeout)
	}
}

func TestReadEnvFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(f, []byte("HTTP_PROXY=http://127.0.0.1:8788\n\nNO_PROXY=localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readEnvFile(f); err != nil || !slices.Equal(got, []string{"HTTP_PROXY=http://127.0.0.1:8788", "NO_PROXY=localhost"}) {
		t.Errorf("readEnvFile = %v %v", got, err)
	}
	if got, err := readEnvFile(filepath.Join(t.TempDir(), "missing")); err != nil || got != nil {
		t.Errorf("missing env file = %v %v", got, err)
	}
}
