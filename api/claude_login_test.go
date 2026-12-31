package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

const fakeLoginState = "fake-state"

// fakeClaudeLogin stands in for claude auth login and auth status. login
// listens on a loopback port, opens BROWSER with an authorize URL whose
// redirect is that port, and signs in when the callback carries its state;
// a wrong state fails the login, as claude does. FAKE_CLAUDE_HANG makes it
// wait forever with a child in its process group.
func fakeClaudeLogin(args []string) int {
	creds := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), ".credentials.json")
	if log := os.Getenv("FAKE_CLAUDE_LOG"); log != "" {
		f, _ := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintf(f, "ARGS %s\nPROXY %q\nCONFIG %s\n", strings.Join(args, " "), os.Getenv("HTTPS_PROXY"), os.Getenv("CLAUDE_CONFIG_DIR"))
		f.Close()
	}
	switch strings.Join(args[:2], " ") {
	case "auth status":
		if _, err := os.Stat(creds); err != nil {
			fmt.Println(`{"loggedIn":false,"authMethod":"none"}`)
			return 1
		}
		fmt.Println(`{"loggedIn":true,"authMethod":"claude.ai","email":"op@example.com"}`)
		return 0
	case "auth login":
	default:
		return 2
	}
	if os.Getenv("FAKE_CLAUDE_HANG") != "" {
		child := exec.Command("sleep", "300")
		child.Start()                                                                                //nolint:errcheck
		os.WriteFile(os.Getenv("FAKE_CLAUDE_CHILD"), []byte(strconv.Itoa(child.Process.Pid)), 0o600) //nolint:errcheck
		select {}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 1
	}
	port := ln.Addr().(*net.TCPAddr).Port
	redirect := "http://localhost:" + strconv.Itoa(port) + "/callback"
	authorize := os.Getenv("FAKE_CLAUDE_ORIGIN") + "/oauth/authorize?code=true&code_challenge=c&redirect_uri=" + url.QueryEscape(redirect) + "&state=" + fakeLoginState
	if err := exec.Command(os.Getenv("BROWSER"), authorize).Run(); err != nil {
		return 1
	}
	result := make(chan int, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" || r.URL.Query().Get("state") != fakeLoginState || r.URL.Query().Get("code") == "" {
			http.Error(w, "invalid state", http.StatusBadRequest)
			result <- 1
			return
		}
		os.WriteFile(creds, []byte("{}"), 0o600) //nolint:errcheck
		fmt.Fprintln(w, "signed in")
		result <- 0
	})}
	go srv.Serve(ln) //nolint:errcheck
	code := <-result
	time.Sleep(50 * time.Millisecond)
	return code
}

func fakeClaudeLoginBin(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return writeFakeClaude(t, "ARTEX_FAKE_CLAUDE_LOGIN=1 FAKE_CLAUDE_ORIGIN=${FAKE_CLAUDE_ORIGIN:-https://claude.com} exec '"+exe+"' \"$@\"\n")
}

func newTestLoginRunner(t *testing.T, relay bool) (*ClaudeLoginRunner, *ClaudeAccounts) {
	t.Helper()
	accounts := NewClaudeAccounts(t.TempDir(), store.CredentialKeys{})
	r := NewClaudeLoginRunner(accounts, fakeClaudeLoginBin(t), relay)
	t.Cleanup(r.Close)
	return r, accounts
}

func waitLoginState(t *testing.T, r ClaudeLogins, want string) ClaudeLoginStatus {
	t.Helper()
	var st ClaudeLoginStatus
	waitFor(t, func() bool {
		st, _ = r.Status(context.Background())
		return st.State == want
	})
	return st
}

func callback(t *testing.T, host string, port int, state string) int {
	t.Helper()
	resp, err := http.Get("http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/callback?code=abc&state=" + state)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestClaudeLoginRunnerSucceeds(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("FAKE_CLAUDE_LOG", log)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8788")
	r, accounts := newTestLoginRunner(t, false)

	st, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "Work Max", Email: "op@example.com"})
	if err != nil || st.State != ClaudeLoginStarting || st.ID == "" || st.ExpiresAt == "" {
		t.Fatalf("start = %+v, %v", st, err)
	}
	if _, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "Other"}); !errors.Is(err, ErrClaudeLoginBusy) {
		t.Errorf("second start = %v", err)
	}
	st = waitLoginState(t, r, ClaudeLoginWaiting)
	if !strings.Contains(st.URL, "state="+fakeLoginState) || st.CallbackPort == 0 {
		t.Fatalf("waiting = %+v", st)
	}
	if code := callback(t, "127.0.0.1", st.CallbackPort, fakeLoginState); code != http.StatusOK {
		t.Fatalf("callback = %d", code)
	}
	st = waitLoginState(t, r, ClaudeLoginSucceeded)
	if st.Account == nil || st.Account.ID != "work-max" || !st.Account.LoggedIn || st.URL != "" {
		t.Fatalf("succeeded = %+v", st)
	}
	if _, err := accounts.Get("work-max"); err != nil {
		t.Errorf("account: %v", err)
	}
	data, _ := os.ReadFile(log)
	if !strings.Contains(string(data), "ARGS auth login --claudeai --email op@example.com") || !strings.Contains(string(data), `PROXY ""`) ||
		!strings.Contains(string(data), "CONFIG "+accounts.Dir("work-max")) {
		t.Errorf("fake claude saw:\n%s", data)
	}
}

func TestClaudeLoginRunnerRelaysAndRejectsWrongState(t *testing.T) {
	ip := nonLoopbackIPv4(t)
	r, accounts := newTestLoginRunner(t, true)
	if _, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "Team", Method: ClaudeLoginSSO}); err != nil {
		t.Fatal(err)
	}
	st := waitLoginState(t, r, ClaudeLoginWaiting)
	if code := callback(t, ip.String(), st.CallbackPort, "forged"); code != http.StatusBadRequest {
		t.Fatalf("forged callback through the relay = %d", code)
	}
	st = waitLoginState(t, r, ClaudeLoginFailed)
	if !strings.Contains(st.Error, "claude auth login failed") || st.Account != nil {
		t.Errorf("failed = %+v", st)
	}
	if list, _ := accounts.List(); len(list) != 0 {
		t.Errorf("accounts left behind: %+v", list)
	}
	if _, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(st.CallbackPort)), time.Second); err == nil {
		t.Error("relay still listening")
	}
}

func TestClaudeLoginRunnerCancelAndTimeout(t *testing.T) {
	childFile := filepath.Join(t.TempDir(), "child")
	t.Setenv("FAKE_CLAUDE_HANG", "1")
	t.Setenv("FAKE_CLAUDE_CHILD", childFile)
	r, accounts := newTestLoginRunner(t, false)

	st, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "One"})
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	waitFor(t, func() bool {
		data, _ := os.ReadFile(childFile)
		pid, _ = strconv.Atoi(string(data))
		return pid > 0
	})
	if _, err := r.Cancel(context.Background(), "nope"); !errors.Is(err, ErrClaudeLoginNotFound) {
		t.Errorf("cancel unknown = %v", err)
	}
	st, err = r.Cancel(context.Background(), st.ID)
	if err != nil || st.State != ClaudeLoginCanceled {
		t.Fatalf("cancel = %+v, %v", st, err)
	}
	waitFor(t, func() bool { return exec.Command("kill", "-0", strconv.Itoa(pid)).Run() != nil })
	if list, _ := accounts.List(); len(list) != 0 {
		t.Errorf("accounts left behind: %+v", list)
	}

	r.timeout = 300 * time.Millisecond
	if _, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "Two"}); err != nil {
		t.Fatal(err)
	}
	st = waitLoginState(t, r, ClaudeLoginFailed)
	if !strings.Contains(st.Error, "not finished within") {
		t.Errorf("timeout = %+v", st)
	}
}

func TestClaudeLoginRequestValidate(t *testing.T) {
	for _, bad := range []ClaudeLoginRequest{
		{},
		{Label: "x", Method: "paste"},
		{Label: "x", Email: "--console"},
		{Label: "x", Email: "a b@example.com"},
		{Label: "x", Email: "nobody"},
	} {
		if _, err := bad.validate(); !errors.Is(err, ErrClaudeLoginInvalid) {
			t.Errorf("validate(%+v) = %v", bad, err)
		}
	}
	got, err := ClaudeLoginRequest{Label: " Work ", Method: ClaudeLoginConsole}.validate()
	if err != nil || got.Label != "Work" || strings.Join(got.args(), " ") != "auth login --console" {
		t.Errorf("validate = %+v, %v", got, err)
	}
}

func TestClaudeLoginToken(t *testing.T) {
	dir := t.TempDir()
	tok, err := ClaudeLoginToken(dir)
	if err != nil || len(tok) != 64 {
		t.Fatalf("token = %q, %v", tok, err)
	}
	info, _ := os.Stat(filepath.Join(dir, ClaudeLoginTokenFile))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode())
	}
	if again, _ := ClaudeLoginToken(dir); again != tok {
		t.Error("token changed on the second read")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestClaudeLoginSidecarForwarding(t *testing.T) {
	r, _ := newTestLoginRunner(t, false)
	socket := serveClaudeLoginSocket(t, ClaudeLoginHandler(r, "right-token"))

	if _, err := NewClaudeLoginClient(socket, "wrong-token").Status(context.Background()); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Errorf("wrong token = %v", err)
	}
	c := NewClaudeLoginClient(socket, "right-token")
	if _, err := c.Start(context.Background(), ClaudeLoginRequest{}); err == nil || !strings.Contains(err.Error(), "label") {
		t.Errorf("invalid start = %v", err)
	}
	st, err := c.Start(context.Background(), ClaudeLoginRequest{Label: "Remote"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(context.Background(), ClaudeLoginRequest{Label: "Again"}); err == nil {
		t.Error("second start through the client succeeded")
	}
	st = waitLoginState(t, c, ClaudeLoginWaiting)
	if st.URL == "" {
		t.Fatalf("status = %+v", st)
	}
	if st, err = c.Cancel(context.Background(), st.ID); err != nil || st.State != ClaudeLoginCanceled {
		t.Errorf("cancel = %+v, %v", st, err)
	}

	unreachable := NewClaudeLoginClient(filepath.Join(t.TempDir(), "none"), "t")
	if _, err := unreachable.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Errorf("unreachable = %v", err)
	}
}

func serveClaudeLoginSocket(t *testing.T, h http.Handler) string {
	t.Helper()
	// Not t.TempDir, whose path can be too long for a socket.
	dir, err := os.MkdirTemp("", "artex") //nolint:usetesting
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		os.RemoveAll(dir) //nolint:errcheck
	})
	return socket
}

var badSignInURLs = []string{
	"javascript:alert(1)//https://claude.com/?redirect_uri=http://localhost:1/",
	"JaVaScRiPt:alert(1)",
	"data:text/html,<script>alert(1)</script>",
	"http://claude.com/oauth/authorize",
	"https://claude.ai.evil.test/",
	"https://claude.ai@evil.test/",
	"https://user@claude.ai/",
	"https://CLAUDE.AI.EVIL.TEST/",
	"https://evil.test/claude.com",
	"https://claude.com:8443/",
	`https://evil.test\\@claude.com/`,
	"//claude.com/",
	" https://claude.com/",
	"claude.com",
}

func TestCheckSignInURL(t *testing.T) {
	for _, bad := range badSignInURLs {
		if checkSignInURL(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{
		"https://claude.com/cai/oauth/authorize?code=true&login_method=sso",
		"https://platform.claude.com/oauth/authorize?code=true",
		"HTTPS://Claude.AI/oauth/authorize",
	} {
		if err := checkSignInURL(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}

func TestClaudeLoginRunnerRefusesOtherSignInHosts(t *testing.T) {
	t.Setenv("FAKE_CLAUDE_ORIGIN", "https://claude.com.evil.test")
	r, _ := newTestLoginRunner(t, false)
	if _, err := r.Start(context.Background(), ClaudeLoginRequest{Label: "Work"}); err != nil {
		t.Fatal(err)
	}
	if st := waitLoginState(t, r, ClaudeLoginFailed); st.URL != "" || !strings.Contains(st.Error, "not one of Anthropic's") {
		t.Errorf("status = %+v", st)
	}
}

func TestClaudeLoginClientChecksAnswers(t *testing.T) {
	var answer string
	status := http.StatusOK
	socket := serveClaudeLoginSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Error("followed a redirect")
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
		w.Write([]byte(answer)) //nolint:errcheck
	}))
	c := NewClaudeLoginClient(socket, "t")
	for _, bad := range badSignInURLs {
		data, _ := json.Marshal(ClaudeLoginStatus{ID: "x", State: ClaudeLoginWaiting, URL: bad})
		answer = string(data)
		if st, err := c.Status(context.Background()); err == nil || st.URL != "" || st.State != "" {
			t.Errorf("%q: %+v, %v", bad, st, err)
		}
	}
	status, answer = http.StatusTemporaryRedirect, "{}"
	if _, err := c.Status(context.Background()); err == nil {
		t.Error("a redirect was accepted")
	}
}
