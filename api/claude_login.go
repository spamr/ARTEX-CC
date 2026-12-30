package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	ClaudeLoginStarting  = "starting"
	ClaudeLoginWaiting   = "waiting"
	ClaudeLoginSucceeded = "succeeded"
	ClaudeLoginFailed    = "failed"
	ClaudeLoginCanceled  = "canceled"

	ClaudeLoginClaudeAI = "claudeai"
	ClaudeLoginConsole  = "console"
	ClaudeLoginSSO      = "sso"

	DefaultClaudeLoginTimeout = 5 * time.Minute
	// ClaudeLoginTokenFile holds the bearer token the server sends to the
	// claude-login sidecar, owner-only in the data directory both share.
	ClaudeLoginTokenFile = "claude-login-token"
	// ClaudeLoginSocketFile is the Unix socket in that directory the sidecar
	// serves. A host name would also be answered while the sidecar is off, by
	// whoever answers the network's DNS queries.
	ClaudeLoginSocketFile = "claude-login.sock"

	maxClaudeLoginEmail = 254
)

var (
	ErrClaudeLoginBusy     = errors.New("a Claude sign-in is already running")
	ErrClaudeLoginNotFound = errors.New("no such Claude sign-in")
	ErrClaudeLoginInvalid  = errors.New("invalid Claude sign-in request")
)

type ClaudeLoginRequest struct {
	Label  string `json:"label"`
	Method string `json:"method"`
	Email  string `json:"email,omitempty"`
}

// ClaudeLoginStatus is the current or last sign-in. URL is the authorize URL
// claude opened, with the login's state and PKCE challenge; it is kept only
// while the sign-in waits and is never logged.
type ClaudeLoginStatus struct {
	ID           string         `json:"id,omitempty"`
	State        string         `json:"state,omitempty"`
	Label        string         `json:"label,omitempty"`
	Method       string         `json:"method,omitempty"`
	URL          string         `json:"url,omitempty"`
	CallbackPort int            `json:"callback_port,omitempty"`
	Account      *ClaudeAccount `json:"account,omitempty"`
	Error        string         `json:"error,omitempty"`
	StartedAt    string         `json:"started_at,omitempty"`
	ExpiresAt    string         `json:"expires_at,omitempty"`
}

func (s ClaudeLoginStatus) Active() bool {
	return s.State == ClaudeLoginStarting || s.State == ClaudeLoginWaiting
}

// ClaudeLogins runs claude auth login for a new account, in this process or
// in the claude-login sidecar.
type ClaudeLogins interface {
	Start(ctx context.Context, req ClaudeLoginRequest) (ClaudeLoginStatus, error)
	Status(ctx context.Context) (ClaudeLoginStatus, error)
	Cancel(ctx context.Context, id string) (ClaudeLoginStatus, error)
}

func (req ClaudeLoginRequest) validate() (ClaudeLoginRequest, error) {
	label, err := validateClaudeAccountLabel(req.Label)
	if err != nil {
		return req, fmt.Errorf("%w: %v", ErrClaudeLoginInvalid, err)
	}
	req.Label = label
	switch req.Method {
	case "":
		req.Method = ClaudeLoginClaudeAI
	case ClaudeLoginClaudeAI, ClaudeLoginConsole, ClaudeLoginSSO:
	default:
		return req, fmt.Errorf("%w: unknown method %q", ErrClaudeLoginInvalid, req.Method)
	}
	req.Email = strings.TrimSpace(req.Email)
	switch {
	case req.Email == "":
	case len(req.Email) > maxClaudeLoginEmail,
		strings.HasPrefix(req.Email, "-"),
		!strings.Contains(req.Email, "@"),
		strings.IndexFunc(req.Email, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return req, fmt.Errorf("%w: not an email address", ErrClaudeLoginInvalid)
	}
	return req, nil
}

func (req ClaudeLoginRequest) args() []string {
	args := []string{"auth", "login", "--" + req.Method}
	if req.Email != "" {
		args = append(args, "--email", req.Email)
	}
	return args
}

// ClaudeLoginRunner runs one claude auth login at a time into a new account
// directory, with BROWSER set to a LoginBrowser that hands it the authorize
// URL. With relay set it also forwards the callback port from this machine's
// other addresses, for the claude-login container. It never reads claude's
// output, so nothing claude prints about the sign-in reaches ARTEX.
type ClaudeLoginRunner struct {
	accounts  *ClaudeAccounts
	claudeBin string
	relay     bool
	timeout   time.Duration

	mu     sync.Mutex
	cur    ClaudeLoginStatus
	cancel context.CancelFunc
	done   chan struct{}
}

func NewClaudeLoginRunner(accounts *ClaudeAccounts, claudeBin string, relay bool) *ClaudeLoginRunner {
	return &ClaudeLoginRunner{accounts: accounts, claudeBin: claudeBin, relay: relay, timeout: DefaultClaudeLoginTimeout}
}

func (r *ClaudeLoginRunner) Status(context.Context) (ClaudeLoginStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur, nil
}

func (r *ClaudeLoginRunner) Start(_ context.Context, req ClaudeLoginRequest) (ClaudeLoginStatus, error) {
	req, err := req.validate()
	if err != nil {
		return ClaudeLoginStatus{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur.Active() {
		return r.cur, ErrClaudeLoginBusy
	}
	acct, err := r.accounts.Create(req.Label, ClaudeAccountLogin)
	if err != nil {
		return ClaudeLoginStatus{}, err
	}
	fail := func(err error) (ClaudeLoginStatus, error) {
		r.accounts.Remove(acct.ID) //nolint:errcheck
		return ClaudeLoginStatus{}, err
	}
	env, err := r.accounts.Environ(WithoutProxyEnv(os.Environ()), acct.ID)
	if err != nil {
		return fail(err)
	}
	browser, err := NewLoginBrowser()
	if err != nil {
		return fail(err)
	}
	cmd := exec.Command(r.claudeBin, req.args()...) //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.Env = append(env, "BROWSER="+browser.Path)
	cmd.Dir = r.accounts.Dir(acct.ID)
	setProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		browser.Close()
		return fail(fmt.Errorf("start claude: %w", err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	now := time.Now().UTC()
	r.cur = ClaudeLoginStatus{
		ID:        randomLoginID(),
		State:     ClaudeLoginStarting,
		Label:     acct.Label,
		Method:    req.Method,
		StartedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(r.timeout).Format(time.RFC3339),
	}
	r.cancel = cancel
	r.done = make(chan struct{})
	slog.Info("claude sign-in started", "login", r.cur.ID, "account", acct.ID, "method", req.Method)
	go r.run(ctx, r.cur.ID, acct.ID, cmd, browser, r.done) //nolint:gosec // the sign-in outlives the request that starts it
	return r.cur, nil
}

// claudeSignInHosts are where claude auth login sends the browser: the hosts of
// its current and earlier versions, and the government one a custom sign-in
// server may name. Keep in step with web/src/lib/api/accounts.ts.
var claudeSignInHosts = []string{
	"claude.com",
	"claude.ai",
	"platform.claude.com",
	"console.anthropic.com",
	"claude.fedstart.com",
}

func checkSignInURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || !slices.Contains(claudeSignInHosts, strings.ToLower(u.Host)) {
		return errors.New("the sign-in address is not one of Anthropic's")
	}
	return nil
}

func randomLoginID() string {
	b := make([]byte, 8)
	rand.Read(b) //nolint:errcheck // crypto/rand.Read never fails
	return hex.EncodeToString(b)
}

func (r *ClaudeLoginRunner) update(id string, fn func(*ClaudeLoginStatus)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur.ID == id {
		fn(&r.cur)
	}
}

func (r *ClaudeLoginRunner) run(ctx context.Context, id, acctID string, cmd *exec.Cmd, browser *LoginBrowser, done chan struct{}) {
	defer close(done)
	defer browser.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	urlCtx, stopURL := context.WithCancel(ctx)
	defer stopURL()
	opened := make(chan string, 1)
	go func() {
		if u, err := browser.WaitURL(urlCtx); err == nil {
			opened <- u
		}
	}()

	var waitErr, failure error
	stopped := false
wait:
	for {
		select {
		case u := <-opened:
			port, err := CallbackPort(u)
			if err == nil {
				err = checkSignInURL(u)
			}
			if err == nil && r.relay {
				err = browser.Relay(port)
			}
			if err != nil {
				failure = err
				killProcessGroup(cmd) //nolint:errcheck
				waitErr = <-exited
				break wait
			}
			r.update(id, func(s *ClaudeLoginStatus) { s.State, s.URL, s.CallbackPort = ClaudeLoginWaiting, u, port })
		case waitErr = <-exited:
			break wait
		case <-ctx.Done():
			stopped = true
			killProcessGroup(cmd) //nolint:errcheck
			waitErr = <-exited
			break wait
		}
	}
	// claude's own children, such as the BROWSER script, may outlive it.
	killProcessGroup(cmd) //nolint:errcheck

	state, msg := ClaudeLoginFailed, ""
	var acct *ClaudeAccount
	switch {
	case failure != nil:
		msg = failure.Error()
	case stopped && errors.Is(ctx.Err(), context.Canceled):
		state = ClaudeLoginCanceled
	case stopped:
		msg = fmt.Sprintf("the sign-in was not finished within %s", r.timeout)
	case waitErr != nil:
		msg = "claude auth login failed: " + waitErr.Error()
	default:
		a, err := r.accounts.CheckStatus(context.Background(), r.claudeBin, acctID)
		if err != nil || !a.LoggedIn {
			msg = "claude reports no login after the sign-in"
		} else {
			state, acct = ClaudeLoginSucceeded, &a
		}
	}
	if state != ClaudeLoginSucceeded {
		r.accounts.Remove(acctID) //nolint:errcheck
	}
	r.update(id, func(s *ClaudeLoginStatus) {
		s.State, s.Error, s.Account, s.URL, s.CallbackPort = state, msg, acct, "", 0
	})
	slog.Info("claude sign-in finished", "login", id, "account", acctID, "state", state, "error", msg)
}

// Cancel stops sign-in id and waits briefly for it to clean up. A finished
// sign-in is returned as it ended.
func (r *ClaudeLoginRunner) Cancel(ctx context.Context, id string) (ClaudeLoginStatus, error) {
	r.mu.Lock()
	if r.cur.ID == "" || r.cur.ID != id {
		r.mu.Unlock()
		return ClaudeLoginStatus{}, ErrClaudeLoginNotFound
	}
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	case <-ctx.Done():
	}
	return r.Status(ctx)
}

// Close stops a running sign-in and waits for it to clean up.
func (r *ClaudeLoginRunner) Close() {
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// ClaudeLoginToken reads the sidecar bearer token from dataDir, creating it
// owner-only when missing. The server and the sidecar both call it, so the
// file is linked into place to let only one of them create it.
func ClaudeLoginToken(dataDir string) (string, error) {
	path := filepath.Join(dataDir, ClaudeLoginTokenFile)
	for range 2 {
		data, err := os.ReadFile(path) //nolint:gosec // path is in the operator's data directory
		if err == nil {
			tok := strings.TrimSpace(string(data))
			if len(tok) < 32 {
				return "", fmt.Errorf("%s holds no token; delete it to generate one", path)
			}
			return tok, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		b := make([]byte, 32)
		rand.Read(b) //nolint:errcheck // crypto/rand.Read never fails
		tmp, err := os.CreateTemp(dataDir, ".claude-login-token-*")
		if err != nil {
			return "", err
		}
		_, werr := tmp.WriteString(hex.EncodeToString(b) + "\n")
		cerr := tmp.Close()
		if werr == nil && cerr == nil {
			err = os.Link(tmp.Name(), path)
		}
		os.Remove(tmp.Name()) //nolint:errcheck
		switch {
		case werr != nil:
			return "", werr
		case cerr != nil:
			return "", cerr
		case err != nil && !errors.Is(err, os.ErrExist):
			return "", err
		}
	}
	return "", fmt.Errorf("could not read %s", path)
}

// ClaudeLoginHandler serves logins to the server's ClaudeLoginClient, for
// requests that carry token.
func ClaudeLoginHandler(logins ClaudeLogins, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		st, err := logins.Status(r.Context())
		writeClaudeLogin(w, http.StatusOK, st, err)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var req ClaudeLoginRequest
		if err := decodeBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		st, err := logins.Start(r.Context(), req)
		writeClaudeLogin(w, http.StatusCreated, st, err)
	})
	mux.HandleFunc("POST /login/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		st, err := logins.Cancel(r.Context(), r.PathValue("id"))
		writeClaudeLogin(w, http.StatusOK, st, err)
	})
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// claudeLoginRemoteError is an error status the sidecar answered.
type claudeLoginRemoteError struct {
	status int
	msg    string
}

func (e *claudeLoginRemoteError) Error() string { return e.msg }

func writeClaudeLogin(w http.ResponseWriter, ok int, st ClaudeLoginStatus, err error) {
	if err == nil {
		writeJSON(w, ok, st)
		return
	}
	status := http.StatusInternalServerError
	var remote *claudeLoginRemoteError
	switch {
	case errors.As(err, &remote) && remote.status < 500 && remote.status != http.StatusUnauthorized && remote.status != http.StatusForbidden:
		status = remote.status
	case errors.As(err, &remote):
		status = http.StatusBadGateway
	case errors.Is(err, ErrClaudeLoginInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, ErrClaudeLoginBusy):
		status = http.StatusConflict
	case errors.Is(err, ErrClaudeLoginNotFound):
		status = http.StatusNotFound
	}
	writeError(w, status, err.Error())
}

// ClaudeLoginClient forwards logins to the claude-login sidecar over its
// socket.
type ClaudeLoginClient struct {
	token string
	http  *http.Client
}

func NewClaudeLoginClient(socket, token string) *ClaudeLoginClient {
	return &ClaudeLoginClient{token: token, http: &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *ClaudeLoginClient) do(ctx context.Context, method, path string, body any) (ClaudeLoginStatus, error) {
	var st ClaudeLoginStatus
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return st, err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://claude-login"+path, rd)
	if err != nil {
		return st, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return st, fmt.Errorf("the claude-login service is not reachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return st, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(data, &e) //nolint:errcheck
		if e.Error == "" {
			e.Error = resp.Status
		}
		return st, &claudeLoginRemoteError{status: resp.StatusCode, msg: "claude-login service: " + e.Error}
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return ClaudeLoginStatus{}, err
	}
	if st.URL != "" {
		if err := checkSignInURL(st.URL); err != nil {
			return ClaudeLoginStatus{}, fmt.Errorf("claude-login service: %w", err)
		}
	}
	return st, nil
}

func (c *ClaudeLoginClient) Start(ctx context.Context, req ClaudeLoginRequest) (ClaudeLoginStatus, error) {
	return c.do(ctx, http.MethodPost, "/login", req)
}

func (c *ClaudeLoginClient) Status(ctx context.Context) (ClaudeLoginStatus, error) {
	return c.do(ctx, http.MethodGet, "/login", nil)
}

func (c *ClaudeLoginClient) Cancel(ctx context.Context, id string) (ClaudeLoginStatus, error) {
	return c.do(ctx, http.MethodPost, "/login/"+url.PathEscape(id)+"/cancel", nil)
}
