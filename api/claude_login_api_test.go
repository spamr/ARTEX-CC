package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func getLoginInfo(t *testing.T, srv *httptest.Server) claudeLoginInfo {
	t.Helper()
	resp, body := doJSON(t, "GET", srv.URL+"/api/claude/login", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d: %s", resp.StatusCode, body)
	}
	var info claudeLoginInfo
	json.Unmarshal(body, &info) //nolint:errcheck
	return info
}

func TestClaudeLoginRoutesUnavailable(t *testing.T) {
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(t.TempDir()), WithClaudeLoginUnavailable(ClaudeLoginUnsupported))
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	if info := getLoginInfo(t, srv); info.Mode != ClaudeLoginUnavailable || info.Reason != ClaudeLoginUnsupported {
		t.Errorf("info = %+v", info)
	}
	if resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login", ClaudeLoginRequest{Label: "x"}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("start = %d: %s", resp.StatusCode, body)
	}
}

func TestClaudeLoginRoutesLocal(t *testing.T) {
	dir := t.TempDir()
	accounts := NewClaudeAccounts(dir, store.CredentialKeys{})
	bin := fakeClaudeLoginBin(t)
	runner := NewClaudeLoginRunner(accounts, bin, false)
	t.Cleanup(runner.Close)
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(dir), WithClaudeAccounts(accounts), WithClaudeBin(bin), WithClaudeLogins(runner, ClaudeLoginLocal))
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)

	if info := getLoginInfo(t, srv); info.Mode != ClaudeLoginLocal || info.Login.State != "" {
		t.Errorf("idle info = %+v", info)
	}
	if resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login", ClaudeLoginRequest{Label: "x", Method: "paste"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad method = %d: %s", resp.StatusCode, body)
	}
	resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login", ClaudeLoginRequest{Label: "Web"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("start = %d: %s", resp.StatusCode, body)
	}
	if resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login", ClaudeLoginRequest{Label: "Again"}); resp.StatusCode != http.StatusConflict {
		t.Errorf("second start = %d: %s", resp.StatusCode, body)
	}
	if resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login/nope/cancel", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cancel unknown = %d: %s", resp.StatusCode, body)
	}
	var info claudeLoginInfo
	waitFor(t, func() bool {
		info = getLoginInfo(t, srv)
		return info.Login.State == ClaudeLoginWaiting
	})
	if !strings.HasPrefix(info.Login.URL, "https://claude.com/oauth/authorize?") {
		t.Fatalf("waiting = %+v", info)
	}
	if code := callback(t, "127.0.0.1", info.Login.CallbackPort, fakeLoginState); code != http.StatusOK {
		t.Fatalf("callback = %d", code)
	}
	waitFor(t, func() bool {
		info = getLoginInfo(t, srv)
		return info.Login.State == ClaudeLoginSucceeded
	})
	_, body = doJSON(t, "GET", srv.URL+"/api/claude/accounts", nil)
	if !strings.Contains(string(body), `"id":"web"`) {
		t.Errorf("accounts = %s", body)
	}
}

func TestClaudeLoginRoutesSidecar(t *testing.T) {
	dir := t.TempDir()
	runner := NewClaudeLoginRunner(NewClaudeAccounts(dir, store.CredentialKeys{}), fakeClaudeLoginBin(t), false)
	t.Cleanup(runner.Close)
	socket := serveClaudeLoginSocket(t, ClaudeLoginHandler(runner, "sidecar-token"))

	for _, tc := range []struct {
		token string
		ok    bool
	}{{"wrong", false}, {"sidecar-token", true}} {
		a := New(&mockStore{}, nil, 1, 1, WithDataDir(dir), WithClaudeLogins(NewClaudeLoginClient(socket, tc.token), ClaudeLoginSidecar))
		srv := httptest.NewServer(a.Handler())
		t.Cleanup(srv.Close)
		info := getLoginInfo(t, srv)
		if info.Mode != ClaudeLoginSidecar || (info.Error == "") != tc.ok {
			t.Errorf("token %s: info = %+v", tc.token, info)
		}
		resp, body := doJSON(t, "POST", srv.URL+"/api/claude/login", ClaudeLoginRequest{Label: "Side"})
		want := http.StatusCreated
		if !tc.ok {
			want = http.StatusBadGateway
		}
		if resp.StatusCode != want {
			t.Fatalf("token %s: start = %d: %s", tc.token, resp.StatusCode, body)
		}
		if tc.ok {
			var st ClaudeLoginStatus
			json.Unmarshal(body, &st) //nolint:errcheck
			resp, body = doJSON(t, "POST", srv.URL+"/api/claude/login/"+st.ID+"/cancel", nil)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), ClaudeLoginCanceled) {
				t.Errorf("cancel = %d: %s", resp.StatusCode, body)
			}
		}
	}
}
