package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func TestClaudeLoginOption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sign-in from the web UI is unavailable on Windows")
	}
	for _, tc := range []struct {
		env  map[string]string
		mode string
	}{
		{map[string]string{}, api.ClaudeLoginLocal},
		{map[string]string{"ARTEX_CONTAINER": "1"}, api.ClaudeLoginSidecar},
	} {
		dir := t.TempDir()
		opt, stop, err := claudeLoginOption(dir, "", api.NewClaudeAccounts(dir, store.CredentialKeys{}), func(k string) string { return tc.env[k] })
		if err != nil {
			t.Fatalf("%v: %v", tc.env, err)
		}
		a := api.New(nil, nil, 1, 1, api.WithDataDir(dir), opt)
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/claude/login", nil))
		stop()
		var info struct {
			Mode string `json:"mode"`
		}
		json.Unmarshal(rec.Body.Bytes(), &info) //nolint:errcheck
		if info.Mode != tc.mode {
			t.Errorf("%v: %d %s", tc.env, rec.Code, rec.Body)
		}
		_, err = os.Stat(filepath.Join(dir, api.ClaudeLoginTokenFile))
		if (tc.mode == api.ClaudeLoginSidecar) != (err == nil) {
			t.Errorf("%v: token file: %v", tc.env, err)
		}
	}
}

// TestClaudeLoginThroughDataDir starts serve's client and the sidecar on one
// data directory. A listener stands for a host that answers for the old
// address of the sidecar.
func TestClaudeLoginThroughDataDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sign-in from the web UI is unavailable on Windows")
	}
	var asked atomic.Int32
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.Write([]byte(`{"id":"x","state":"waiting","url":"javascript:alert(1)"}`)) //nolint:errcheck
	}))
	t.Cleanup(impostor.Close)
	// Not t.TempDir, whose path can be too long for a socket.
	dir, err := os.MkdirTemp("", "artex") //nolint:usetesting
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck
	env := map[string]string{"ARTEX_CONTAINER": "1", "ARTEX_CLAUDE_LOGIN_URL": impostor.URL}
	opt, _, err := claudeLoginOption(dir, "", nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	h := api.New(nil, nil, 1, 1, api.WithDataDir(dir), opt).Handler()
	status := func() string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/claude/login", nil))
		return rec.Body.String()
	}
	if s := status(); !strings.Contains(s, "not reachable") {
		t.Errorf("without the sidecar: %s", s)
	}
	socket := filepath.Join(dir, api.ClaudeLoginSocketFile)
	// What a sidecar that was killed leaves behind.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	ln, err := listenOwnerOnly(socket)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, %v", fi.Mode(), err)
	}
	token, err := api.ClaudeLoginToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	runner := api.NewClaudeLoginRunner(api.NewClaudeAccounts(dir, store.CredentialKeys{}), "claude", true)
	srv := &http.Server{Handler: api.ClaudeLoginHandler(runner, token), ReadHeaderTimeout: time.Second}
	go srv.Serve(ln) //nolint:errcheck
	if s := status(); strings.Contains(s, "error") || !strings.Contains(s, `"mode":"sidecar"`) {
		t.Errorf("with the sidecar: %s", s)
	}
	srv.Close()
	if s := status(); !strings.Contains(s, "not reachable") {
		t.Errorf("after the sidecar stopped: %s", s)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("another host got %d requests", n)
	}
}
