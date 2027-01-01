package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

func TestRunWebPassword(t *testing.T) {
	run := func(env, stdin string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runWebPassword(args, func(string) string { return env }, strings.NewReader(stdin), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	dir := t.TempDir()
	unread := strings.NewReader("battery staple\n")
	if code := runWebPassword([]string{"--data", dir}, func(string) string { return "" }, unread, io.Discard, io.Discard); code != 1 || unread.Len() != int(unread.Size()) {
		t.Errorf("a directory serve never used: exit %d, %d bytes of stdin left", code, unread.Len())
	}
	if err := os.WriteFile(filepath.Join(dir, ".artex.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		env, stdin string
		args       []string
		code       int
	}{
		"empty":           {code: 1},
		"short":           {stdin: "s3cret!", code: 1},
		"as an argument":  {stdin: "battery staple", args: []string{"s3cret!-one"}, code: 2},
		"as a flag":       {stdin: "battery staple", args: []string{"--password=s3cret!-one"}, code: 2},
		"file is in use":  {env: "/run/secrets/x", stdin: "battery staple", code: 1},
		"half of a hash":  {stdin: "$2a$10$abcdefgh", code: 1},
		"hash and a file": {env: "/run/secrets/x", args: []string{"--hash"}, code: 1},
	} {
		code, stdout, stderr := run(c.env, c.stdin, append([]string{"--data", dir}, c.args...)...)
		if code != c.code || stderr == "" || stdout != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "s3cret") {
			t.Errorf("%s: the output holds the password: %q", name, stderr)
		}
		if set, _ := api.LoginState(dir); set {
			t.Fatalf("%s: a password was set", name)
		}
	}
	code, stdout, stderr := run("/run/secrets/x", "battery staple\n", "--hash")
	if code != 0 || bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(stdout)), []byte("battery staple")) != nil {
		t.Errorf("--hash: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = run("", "battery staple\n", "--data", dir)
	if code != 0 || strings.Contains(stdout+stderr, "battery") || strings.Contains(stderr, "warning") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if set, _ := api.LoginState(dir); !set {
		t.Error("no password was set")
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"password_hash":"x","password_file":"/etc/artex/pw"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("", "battery staple\n", "--data", dir); code != 0 || !strings.Contains(stderr, "/etc/artex/pw") {
		t.Errorf("while serve uses a file: exit %d, stderr %q", code, stderr)
	}
}

// passwordFileDir is t.TempDir without the group's write access some umasks
// leave.
func passwordFileDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestServeRefusesABadPasswordFile(t *testing.T) {
	if args := os.Getenv("ARTEX_TEST_SERVE_ARGS"); args != "" {
		cmdServe(strings.Fields(args))
		os.Exit(0)
	}
	dir := passwordFileDir(t)
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := map[string]string{
		"missing":        filepath.Join(dir, "missing"),
		"blank name":     " ",
		"directory":      dir,
		"empty":          write("empty", "", 0o600),
		"short":          write("short", "s3cret!", 0o600),
		"truncated hash": write("hash", "$2b$12$s3crets3crets3cret", 0o600),
		"world-readable": write("world", "s3cret!-one", 0o644),
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		bad["an executor's"] = write("executor", "s3cret!-one", 0o600)
		if err := os.Chown(bad["an executor's"], api.DefaultExecID+1, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, path := range bad {
		for _, mode := range []string{"--web", "--web --listen :0", "--stdio"} {
			data := filepath.Join(t.TempDir(), "data")
			cmd := exec.Command(os.Args[0], "-test.run=^TestServeRefusesABadPasswordFile$")
			cmd.Env = append(os.Environ(),
				"ARTEX_TEST_SERVE_ARGS="+mode+" --pg postgres://127.0.0.1:1/none --data "+data,
				"ARTEX_WEB_PASSWORD_FILE="+path)
			out, err := cmd.CombinedOutput()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				t.Errorf("%s, serve %s: %v, want status 1: %s", name, mode, err, out)
			}
			if s := string(out); !strings.Contains(s, "error: ARTEX_WEB_PASSWORD_FILE: ") || strings.Contains(s, "s3cret") || strings.Contains(s, "etup token") {
				t.Errorf("%s, serve %s: output %q", name, mode, s)
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Errorf("%s, serve %s touched the data directory: %v", name, mode, err)
			}
		}
	}
}

func TestServeUsesThePasswordFile(t *testing.T) {
	if args := os.Getenv("ARTEX_TEST_SERVE_ARGS"); args != "" {
		if strings.HasPrefix(args, "init ") {
			cmdInit(strings.Fields(args)[1:])
		} else {
			cmdServe(strings.Fields(args))
		}
		os.Exit(0)
	}
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	dir := passwordFileDir(t)
	data, password, settings := filepath.Join(dir, "data"), filepath.Join(dir, "pw"), filepath.Join(dir, "settings")
	claude := filepath.Join(dir, "claude")
	for path, content := range map[string]string{
		password: "correct horse\n",
		claude: "#!" + sh + `
while [ $# -gt 0 ]; do
	if [ "$1" = --settings ]; then cat "$2" >"` + settings + `.tmp" && mv "` + settings + `.tmp" "` + settings + `"; fi
	shift
done
`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(claude, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	command := func(args string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeUsesThePasswordFile$")
		cmd.Env = append(os.Environ(), "ARTEX_PG="+dsn, "ARTEX_TEST_SERVE_ARGS="+args+" --data "+data,
			"ARTEX_WEB_PASSWORD_FILE="+password, "ARTEX_AUTH=", "ARTEX_ALLOWED_HOSTS=", "ARTEX_CHAT_SHELL=off", "ARTEX_EXEC_EGRESS=off")
		return cmd
	}
	if out, err := command("init --goal password-file").CombinedOutput(); err != nil {
		t.Fatalf("init: %v: %s", err, out)
	}
	serve := command("--web --no-plugins --listen " + addr + " --claude-bin " + claude)
	var stderr bytes.Buffer
	serve.Stderr = &stderr
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = serve.Process.Kill()
		_ = serve.Wait()
		if out := stderr.String(); t.Failed() || strings.Contains(out, "correct horse") || strings.Contains(out, "etup token") {
			t.Errorf("serve: %s", out)
		}
	})

	var cookies []*http.Cookie
	call := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		if c := res.Cookies(); len(c) > 0 {
			cookies = c
		}
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	for code := 0; code == 0; time.Sleep(50 * time.Millisecond) {
		if code, _ = call("GET", "/api/auth/status", ""); ctx.Err() != nil {
			t.Fatal("serve did not start")
		}
	}
	if code, body := call("GET", "/api/conversations", ""); code != http.StatusUnauthorized {
		t.Errorf("without a login: %d %s", code, body)
	}
	if code, body := call("POST", "/api/auth/login", `{"password":"correct horse"}`); code != http.StatusOK {
		t.Fatalf("login: %d %s", code, body)
	}
	if code, body := call("GET", "/api/conversations", ""); code != http.StatusOK {
		t.Errorf("after the login: %d %s", code, body)
	}

	code, body := call("POST", "/api/conversations", `{}`)
	var conv struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &conv); err != nil || conv.ID == "" {
		t.Fatalf("conversation: %d %s", code, body)
	}
	call("POST", "/api/conversations/"+conv.ID+"/messages", `{"message":"hello"}`)
	for {
		got, err := os.ReadFile(settings)
		if err == nil {
			if !strings.Contains(string(got), "Read(/"+password+")") {
				t.Errorf("claude's file tools may read the password file: %s", got)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("claude did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
