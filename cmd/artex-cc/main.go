package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
	"github.com/SREsAreHumanToo/ARTEX-CC/enrich"
	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/httpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/plugin"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
	"github.com/SREsAreHumanToo/ARTEX-CC/web"
)

var (
	version   = "v0.1.0-dev"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "init":
		cmdInit(os.Args[2:])
	case "health":
		cmdHealth(os.Args[2:])
	case "tools":
		cmdTools(os.Args[2:])
	case "identity":
		cmdIdentity(os.Args[2:])
	case "web-info":
		cmdWebInfo(os.Args[2:])
	case "web-password":
		cmdWebPassword(os.Args[2:])
	case "wrapup":
		cmdWrapup(os.Args[2:])
	case "traffic":
		cmdTraffic(os.Args[2:])
	case "claude-account":
		cmdClaudeAccount(os.Args[2:])
	case "credentials":
		cmdCredentials(os.Args[2:])
	case "assets":
		cmdAssets(os.Args[2:])
	case "claude-login-server":
		cmdClaudeLoginServer(os.Args[2:])
	case "completion":
		cmdCompletion(os.Args[2:])
	case "hook":
		cmdHook(os.Args[2:])
	case "exec-shell":
		cmdExecShell(os.Args[2:])
	case "version":
		cmdVersion(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: artex-cc <command>")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "  serve       Start the MCP tool server")
	fmt.Fprintln(os.Stderr, "  init        Initialize a new engagement")
	fmt.Fprintln(os.Stderr, "  health      Check PostgreSQL connectivity")
	fmt.Fprintln(os.Stderr, "  tools       List the MCP tool catalog (--json for machine output)")
	fmt.Fprintln(os.Stderr, "  identity    Issue, rotate or inspect client identity tokens")
	fmt.Fprintln(os.Stderr, "  web-info    Show the web UI URL and how to log in")
	fmt.Fprintln(os.Stderr, "  web-password  Set the web UI password from a prompt or stdin")
	fmt.Fprintln(os.Stderr, "  wrapup      Send a usage-limit wrap-up signal (for a statusline)")
	fmt.Fprintln(os.Stderr, "  traffic     Purge recorded traffic older than a date")
	fmt.Fprintln(os.Stderr, "  claude-account  Add, list, check or remove the Claude accounts web UI conversations run as")
	fmt.Fprintln(os.Stderr, "  credentials  Re-encrypt stored passwords and API keys with a new ARTEX_CREDENTIAL_KEY")
	fmt.Fprintln(os.Stderr, "  assets      List, assign or delete the asset logins and details an upgrade set aside")
	fmt.Fprintln(os.Stderr, "  claude-login-server  Run web UI Claude sign-ins for a serve in another container (the claude-login service)")
	fmt.Fprintln(os.Stderr, "  completion  Generate shell completion script")
	fmt.Fprintln(os.Stderr, "  version     Print version")
	// Claude Code before 2.1.139 ignores a hook's args and runs artex-cc alone; 2 blocks the tool call.
	os.Exit(2)
}

func pgDSN(fs *flag.FlagSet) *string {
	return fs.String("pg", "", "PostgreSQL connection string (or ARTEX_PG env)")
}

func resolvePG(val string) string {
	if val != "" {
		return val
	}
	if v := os.Getenv("ARTEX_PG"); v != "" {
		return v
	}
	return ""
}

func envEnabled(name string) bool {
	v, err := strconv.ParseBool(os.Getenv(name))
	return err == nil && v
}

// requireIdentity resolves --require-identity and ARTEX_REQUIRE_IDENTITY.
// An unparsable env value is an error rather than off, so a typo cannot
// silently disable the requirement. stdio is refused because a stdio client
// cannot send X-Artex-Identity, so every claim would fail.
func requireIdentity(flagSet, stdio bool, env string) (bool, error) {
	on := flagSet
	if v := strings.TrimSpace(env); v != "" && !on {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("ARTEX_REQUIRE_IDENTITY=%q is not a boolean (use 1/true or 0/false)", env)
		}
		on = b
	}
	if on && stdio {
		return false, fmt.Errorf("--require-identity (or ARTEX_REQUIRE_IDENTITY) needs an HTTP transport: stdio clients cannot send X-Artex-Identity, so every intent claim would be refused; unset it for stdio, or serve with --listen or --web")
	}
	return on, nil
}

// proxyRequireTag resolves ARTEX_PROXY_REQUIRE_TAG. An unparsable value is an
// error so a typo cannot silently leave untagged traffic admitted.
func proxyRequireTag(env string) (bool, error) {
	return boolEnv("ARTEX_PROXY_REQUIRE_TAG", env, false)
}

// boolEnv parses the value of the variable name, def when it is empty. An
// unparsable value is an error, so a typo cannot silently pick a side.
func boolEnv(name, value string, def bool) (bool, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (use 1/true or 0/false)", name, value)
	}
	return b, nil
}

// cookieSecure resolves ARTEX_COOKIE_SECURE. Unset returns nil, leaving the
// decision to the request. An unparsable value is an error so a typo cannot
// silently fall back to the default.
func cookieSecure(env string) (*bool, error) {
	v := strings.TrimSpace(env)
	if v == "" {
		return nil, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return nil, fmt.Errorf("ARTEX_COOKIE_SECURE=%q is not a boolean (use 1/true or 0/false)", env)
	}
	return &b, nil
}

// agentScopeAutoApprove resolves the agent_scope_auto_approve setting of the
// engagement in .artex.json and ARTEX_AGENT_SCOPE_AUTO_APPROVE, which
// overrides it either way. The result applies to that engagement only.
// An unparsable env value is an error, so a typo cannot silently change who
// approves scope.
func agentScopeAutoApprove(engagement bool, env string) (bool, error) {
	v := strings.TrimSpace(env)
	if v == "" {
		return engagement, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("ARTEX_AGENT_SCOPE_AUTO_APPROVE=%q is not a boolean (use 1/true or 0/false)", env)
	}
	return b, nil
}

// applyEgressPolicyToScope lets an agent's first scope call take effect as a
// whole unless ARTEX_EGRESS_POLICY blocks targets that are not in scope. It
// applies without --proxy too: another serve on the same database may be the
// one whose proxy blocks.
func applyEgressPolicyToScope(s *store.Store, env string) error {
	policy, err := traffic.ParseEgressPolicy(env)
	s.SetFirstScopeCallWhole(err == nil && policy != traffic.EgressBlock)
	return err
}

type autoApproveStore interface {
	GetEngagement(ctx context.Context, id int64) (*tools.EngagementDetail, error)
	SetAgentScopeAutoApprove(taskID int64)
}

// applyAgentScopeAutoApprove opts the engagement in .artex.json in to agent
// scope auto-approve when on. It must still exist: after a database reset,
// a new engagement that reuses its id has not opted in.
func applyAgentScopeAutoApprove(ctx context.Context, s autoApproveStore, on bool, taskID int64) error {
	if !on {
		return nil
	}
	if taskID <= 0 {
		slog.Warn("agent scope auto-approve is on but .artex.json names no engagement, so it applies to none")
		return nil
	}
	eng, err := s.GetEngagement(ctx, taskID)
	if err != nil {
		return err
	}
	if eng == nil {
		slog.Warn("agent scope auto-approve is on but the engagement in .artex.json does not exist, so it applies to none", "task_id", taskID)
		return nil
	}
	s.SetAgentScopeAutoApprove(taskID)
	slog.Warn("agent scope auto-approve is on: agents can widen this engagement's enforced scope without operator approval", "task_id", taskID)
	return nil
}

type engagementLookup interface {
	GetEngagement(ctx context.Context, id int64) (*tools.EngagementDetail, error)
}

// configuredEngagementMissing reports whether the engagement named in
// .artex.json does not exist in this database, because it was deleted or
// because the DSN points at another database. A taskID of 0 means no
// engagement is configured, which is not "missing". A lookup error is returned
// unchanged so the caller can tell a database failure (which should stop
// startup) from a missing engagement (which should not).
func configuredEngagementMissing(ctx context.Context, s engagementLookup, taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	eng, err := s.GetEngagement(ctx, taskID)
	if err != nil {
		return false, err
	}
	return eng == nil, nil
}

// allowedHosts resolves --allowed-host and ARTEX_ALLOWED_HOSTS. Each value may
// hold several comma-separated hosts; flags win over the env var. stdio is
// refused because it has no HTTP listener to put behind a proxy.
func allowedHosts(flagVals []string, env string, stdio bool) ([]string, error) {
	vals := flagVals
	if len(vals) == 0 {
		vals = []string{env}
	}
	var hosts []string
	for _, v := range vals {
		for _, h := range strings.Split(v, ",") {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			if err := checkAllowedHost(h); err != nil {
				return nil, err
			}
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > 0 && stdio {
		return nil, fmt.Errorf("--allowed-host (or ARTEX_ALLOWED_HOSTS) needs an HTTP transport: stdio has no listener to put behind a reverse proxy; unset it for stdio, or serve with --listen or --web")
	}
	return hosts, nil
}

func checkAllowedHost(h string) error {
	notHost := fmt.Errorf("allowed host %q is not a host: give the name the browser uses, optionally with a port, such as artex.example.com or artex.example.com:8443", h)
	if strings.ContainsAny(h, "*@/") {
		return notHost
	}
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		host, port = h, ""
	}
	if strings.Trim(host, "[]") == "" {
		return notHost
	}
	if strings.HasSuffix(host, ".") {
		return fmt.Errorf("allowed host %q ends with a dot: browsers send the name without it, so list %q", h, strings.TrimSuffix(host, "."))
	}
	if port == "" {
		return nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return notHost
	}
	if n == 80 || n == 443 {
		return fmt.Errorf("allowed host %q has a default port, which browsers leave out of Host and Origin, so it can never match: list the host without the port", h)
	}
	return nil
}

// webAuthReason returns why the web UI requires a password login, or "" when
// it does not. Allowed hosts force it because the UI is reachable through the
// proxy even though the listener is loopback, and executors because they
// reach loopback too.
func webAuthReason(authFlag bool, listen string, allowed []string, executors bool) string {
	switch {
	case authFlag:
		return "--auth, ARTEX_AUTH or ARTEX_WEB_PASSWORD_FILE set"
	case !isLoopbackAddr(listen):
		return "non-loopback listener"
	case len(allowed) > 0:
		return "allowed hosts set, so the web UI is reachable through a reverse proxy"
	case executors:
		return "agents' commands run on this host, as executor users or with the chat shell on, and can reach the loopback listener"
	}
	return ""
}

func webAPIOptions(dataDir, authReason string, hosts []string, toolList []tools.Tool, claudeBin string) []api.Option {
	if authReason != "" {
		slog.Info("web UI password login required", "reason", authReason)
	}
	opts := []api.Option{api.WithDataDir(dataDir), api.WithAuthRequired(authReason != ""), api.WithAllowedHosts(hosts), api.WithToolList(toolList), api.WithGateTools(mcpserver.SessionTools())}
	if claudeBin != "" {
		opts = append(opts, api.WithClaudeBin(claudeBin))
	}
	return opts
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func setupURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://localhost:9400/setup"
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port) + "/setup"
}

// mcpListenToken returns the bearer token /mcp must require on a listener
// without --web, or "" when none is needed. Only literal loopback addresses
// may run without one; other hostnames are not resolved and count as exposed.
// Allowed hosts count as exposed too, since a reverse proxy publishes /mcp.
func mcpListenToken(addr, token string, allowed []string, executors bool) (string, error) {
	token = strings.TrimSpace(token)
	if token != "" {
		return token, nil
	}
	if !isLoopbackAddr(addr) {
		return "", fmt.Errorf("--listen %s is not a loopback address, so /mcp needs a bearer token: set ARTEX_MCP_TOKEN (for example ARTEX_MCP_TOKEN=$(openssl rand -hex 32)) and send it as \"Authorization: Bearer <token>\", or listen on localhost", addr)
	}
	if len(allowed) > 0 {
		return "", fmt.Errorf("--allowed-host (or ARTEX_ALLOWED_HOSTS) is set, so /mcp is reachable through a reverse proxy and needs a bearer token: set ARTEX_MCP_TOKEN (for example ARTEX_MCP_TOKEN=$(openssl rand -hex 32)) and send it as \"Authorization: Bearer <token>\"")
	}
	if executors {
		return "", fmt.Errorf("serve runs as root on Linux, so capture_command_output runs commands on this host as executor users, who can reach /mcp on loopback: set ARTEX_MCP_TOKEN (for example ARTEX_MCP_TOKEN=$(openssl rand -hex 32)) and send it as \"Authorization: Bearer <token>\", or use --stdio")
	}
	return "", nil
}

const webPasswordFileEnv = "ARTEX_WEB_PASSWORD_FILE"

const mcpTokenFile = "mcp-token"

// webMCPToken returns the bearer /mcp requires under --web: ARTEX_MCP_TOKEN
// when set, else the token in mcp-token in the data directory, generated on
// first use and kept so MCP client configs survive a restart. Deleting the
// file and restarting rotates it.
func webMCPToken(dataDir, env string) (string, error) {
	if env = strings.TrimSpace(env); env != "" {
		return env, nil
	}
	path := filepath.Join(dataDir, mcpTokenFile)
	data, err := os.ReadFile(path) //nolint:gosec // path is in the operator's --data directory
	if err == nil {
		if tok := strings.TrimSpace(string(data)); len(tok) == 64 {
			if _, err := hex.DecodeString(tok); err == nil {
				return tok, nil
			}
		}
		slog.Warn("replacing malformed mcp token file", "path", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tok, nil
}

func bearerAuth(token string, next http.Handler) http.Handler {
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loadIdentitySigner(dataDir string) *identity.Signer {
	signer, err := identity.NewSigner(dataDir)
	if err != nil {
		slog.Error("loading identity key failed", "err", err)
		os.Exit(1)
	}
	return signer
}

// webMCPHandler is /mcp under --web: bearer auth, then identity.
func webMCPHandler(srv *mcpserver.Server, token string, signer *identity.Signer) http.Handler {
	return bearerAuth(token, srv.IdentityMiddleware(signer)(srv.ReleaseOnSessionEnd(srv.StreamableHTTP())))
}

// listenMiddleware builds the middleware for plain --listen. Serve wraps
// handlers in order, so bearer auth runs before the identity check.
func listenMiddleware(srv *mcpserver.Server, signer *identity.Signer, token string) []func(http.Handler) http.Handler {
	middleware := []func(http.Handler) http.Handler{srv.IdentityMiddleware(signer)}
	if token != "" {
		middleware = append(middleware, func(h http.Handler) http.Handler { return bearerAuth(token, h) })
	}
	return middleware
}

// loopbackHostOnly refuses requests that arrived on a loopback address with a
// Host that is neither a loopback name nor in allowed, so a DNS-rebound page
// cannot reach the listener as if it were same-origin. Connections on other
// local addresses pass, so remote access by hostname keeps working.
// X-Forwarded-Host is deliberately ignored: a rebound page can set it.
func loopbackHostOnly(allowed []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			if local != nil && isLoopbackAddr(local.String()) && !api.LoopbackHost(r) && !api.HostAllowed(r.Host, allowed) {
				http.Error(w, "host not allowed", http.StatusMisdirectedRequest)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func webHandler(mcp, restAPI http.Handler, runnerHook http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp)
	mux.Handle("/runner/pretooluse", runnerHook)
	mux.Handle("/api/", restAPI)
	mux.Handle("/", web.Handler())
	return api.SecurityHeaders(mux)
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "", "HTTP listen address (or ARTEX_LISTEN env, default localhost:9400)")
	stdio := fs.Bool("stdio", false, "use stdio transport instead of HTTP")
	webUI := fs.Bool("web", false, "enable web UI and REST API")
	authFlag := fs.Bool("auth", false, "require password login for the web UI (or ARTEX_AUTH env; always on for non-loopback listeners)")
	debug := fs.Bool("debug", false, "enable debug-level logging")
	logFormatFlag := fs.String("log-format", "", "server log format: text or json (or ARTEX_LOG_FORMAT env, default text)")
	showVersion := fs.Bool("version", false, "print version and exit")
	pg := pgDSN(fs)
	dataDir := fs.String("data", ".", "data directory for traffic, evidence, etc.")
	auditDir := fs.String("audit-dir", "", "audit log directory (or ARTEX_AUDIT_DIR env, default <data>/audit)")
	claudeBin := fs.String("claude-bin", "", "path to the claude CLI binary (or ARTEX_CLAUDE_BIN env, default claude)")
	proxyAddr := fs.String("proxy", "", "start the recording proxy on ADDR (e.g., 127.0.0.1:8788; a bare :port binds loopback; a non-loopback address needs ARTEX_PROXY_AUTH=user:password)")
	socksAddr := fs.String("socks5", "", "start a SOCKS5 listener on ADDR that records raw TCP streams (or ARTEX_SOCKS5 env; needs --proxy; a bare :port binds loopback; a non-loopback address needs ARTEX_PROXY_AUTH=user:password)")
	oobURL := fs.String("oob", "", "use this interactsh server for out-of-band callbacks: registers the oob_* tools, which fetch callbacks on demand, and bind_finding_oob (or ARTEX_OOB_URL env; ARTEX_OOB_TOKEN authenticates)")
	cveLookup := fs.Bool("cve-lookup", false, "register cve_lookup, which sends product names and versions to the NVD to find their CVEs (or ARTEX_CVE_LOOKUP env; ARTEX_NVD_API_KEY raises its rate limit)")
	pluginDir := fs.String("plugin-dir", "", "plugin directory (or ARTEX_PLUGIN_DIR env, default ~/.artex/plugins)")
	noPlugins := fs.Bool("no-plugins", false, "disable plugin loading")
	shutdownSecs := fs.Int("timeout", 30, "graceful shutdown timeout in seconds")
	requireIdentityFlag := fs.Bool("require-identity", false, "refuse intent claims from callers without a verified X-Artex-Identity (or ARTEX_REQUIRE_IDENTITY env; HTTP only)")
	var allowedHostFlags []string
	fs.Func("allowed-host", "accept this Host and Origin from a same-host reverse proxy; repeatable or comma-separated (or ARTEX_ALLOWED_HOSTS env; forces --auth with --web, needs ARTEX_MCP_TOKEN without it)", func(v string) error {
		allowedHostFlags = append(allowedHostFlags, v)
		return nil
	})
	fs.Parse(args)

	if *showVersion {
		fmt.Println("artex-cc " + version)
		return
	}

	if *claudeBin == "" {
		*claudeBin = os.Getenv("ARTEX_CLAUDE_BIN")
	}
	if *socksAddr == "" {
		*socksAddr = os.Getenv("ARTEX_SOCKS5")
	}
	if *socksAddr != "" && *proxyAddr == "" {
		fmt.Fprintln(os.Stderr, "error: --socks5 (or ARTEX_SOCKS5) needs --proxy: the SOCKS5 listener records into the recording proxy's traffic store")
		os.Exit(1)
	}

	if *listen == "" {
		if v := os.Getenv("ARTEX_LISTEN"); v != "" {
			*listen = v
		} else {
			*listen = "localhost:9400"
		}
	}

	hosts, err := allowedHosts(allowedHostFlags, os.Getenv("ARTEX_ALLOWED_HOSTS"), *stdio)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	secureCookie, err := cookieSecure(os.Getenv("ARTEX_COOKIE_SECURE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	shellCfg, _, err := api.ResolveShell(os.Getenv, os.Geteuid())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: invalid executor or chat shell setting:", err)
		os.Exit(1)
	}
	execCfg, err := evidenceExecConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: invalid executor setting:", err)
		os.Exit(1)
	}
	var webPassword api.WebPassword
	passwordFile := os.Getenv(webPasswordFileEnv)
	if passwordFile != "" {
		if webPassword, err = api.ReadWebPasswordFile(passwordFile, execCfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", webPasswordFileEnv, err)
			os.Exit(1)
		}
	}
	webAuth := webAuthReason(*authFlag || passwordFile != "" || envEnabled("ARTEX_AUTH"), *listen, hosts, execCfg.Drop || shellCfg.Enabled)

	var listenToken string
	if !*stdio && !*webUI {
		var err error
		listenToken, err = mcpListenToken(*listen, os.Getenv("ARTEX_MCP_TOKEN"), hosts, execCfg.Drop)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}

	identityRequired, err := requireIdentity(*requireIdentityFlag, *stdio, os.Getenv("ARTEX_REQUIRE_IDENTITY"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	dsn := resolvePG(*pg)
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "error: PostgreSQL connection string is required")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  Option 1: pass --pg flag")
		fmt.Fprintln(os.Stderr, "    artex-cc serve --pg 'postgres://user:pass@localhost/ccartex'")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  Option 2: set ARTEX_PG environment variable")
		fmt.Fprintln(os.Stderr, "    export ARTEX_PG='postgres://user:pass@localhost/ccartex'")
		os.Exit(1)
	}

	format, err := logFormat(*logFormatFlag, os.Getenv("ARTEX_LOG_FORMAT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	initServeLogging(os.Stderr, format, *debug)

	// A start that cannot listen must not change anything, so open the port
	// before the database.
	var ln net.Listener
	if !*stdio {
		if ln, err = net.Listen("tcp", *listen); err != nil {
			slog.Error("http server failed", "err", err)
			os.Exit(1)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	engCfg, err := config.LoadEngagement(*dataDir)
	if err != nil {
		slog.Error("failed to load engagement config", "err", err)
		os.Exit(1)
	}
	if err := config.PrepareDataDir(*dataDir); err != nil {
		slog.Warn("failed to restrict data directory permissions", "path", *dataDir, "err", err)
	}

	s, err := store.Open(ctx, dsn)
	if err != nil {
		slog.Error("failed to open store", "err", err)
		os.Exit(1)
	}

	missingEngagement, err := configuredEngagementMissing(ctx, s, engCfg.TaskID)
	if err != nil {
		slog.Error("failed to look up the configured engagement", "task_id", engCfg.TaskID, "err", err)
		os.Exit(1)
	}
	if missingEngagement {
		// Fail closed and loud: the engagement in .artex.json is not in this
		// database, either deleted or behind the wrong DSN. Tools refuse every
		// target in this state. Don't rebind or rewrite .artex.json: that could
		// carry the old engagement's settings onto an unrelated one or silently
		// repoint a mismatched DSN. Leave the fix to the operator, and name the
		// DSN first, since `init` would overwrite a .artex.json that is right.
		slog.Error("the engagement in .artex.json does not exist in this database; tools will refuse every target until this is fixed. "+
			"Check that ARTEX_PG (or --pg) points at the database the engagement was created in. "+
			"If it does, run `artex-cc init` to start a new engagement, or point .artex.json at an existing engagement",
			"task_id", engCfg.TaskID)
	}

	auditLog, err := openAudit(*auditDir, *dataDir, engCfg.TaskID)
	if err != nil {
		slog.Error("failed to open audit log", "err", err)
		os.Exit(1)
	}

	retention, err := traffic.RetentionFromEnv(os.Getenv)
	if err != nil {
		slog.Error("invalid traffic retention", "err", err)
		os.Exit(1)
	}
	if *proxyAddr == "" && retention != (traffic.Retention{}) {
		slog.Warn("traffic retention applies only to a serve with --proxy; use artex-cc traffic purge")
	}

	autoScope, err := agentScopeAutoApprove(engCfg.AgentScopeAutoApprove, os.Getenv("ARTEX_AGENT_SCOPE_AUTO_APPROVE"))
	if err != nil {
		slog.Error("invalid agent scope auto-approve setting", "err", err)
		os.Exit(1)
	}
	if err := applyAgentScopeAutoApprove(ctx, s, autoScope, engCfg.TaskID); err != nil {
		slog.Error("failed to look up the agent scope auto-approve engagement", "err", err)
		os.Exit(1)
	}

	s.SetScopeCeiling(engCfg.TaskID)

	if err := applyEgressPolicyToScope(s, os.Getenv("ARTEX_EGRESS_POLICY")); err != nil {
		slog.Error("invalid egress settings", "err", err)
		os.Exit(1)
	}

	credentialKeys, err := store.LoadCredentialKeys(os.Getenv)
	if err != nil {
		slog.Error("invalid credential key", "err", err)
		os.Exit(1)
	}
	s.SetCredentialKeys(credentialKeys)
	if credentialKeys.Current == nil {
		slog.Warn("ARTEX_CREDENTIAL_KEY is not set; credentials will be stored in plaintext")
	}

	if err := s.RunBackfills(ctx); err != nil {
		slog.Error("failed to update the stored data", "err", err)
		os.Exit(1)
	}

	setAside, err := s.CountSetAside(ctx)
	if err != nil {
		slog.Error("failed to count the set-aside assets", "err", err)
		os.Exit(1)
	}
	if setAside.Entries > 0 {
		slog.Warn("asset logins and details from before engagements had their own assets are set aside, as nothing says which engagement recorded them. "+
			"They stay in the database until the last engagement they can belong to is deleted, but no tool, page or export shows them. The logins can include those that the engagements listed here recorded themselves. "+
			"artex-cc assets set-aside lists them, gives them to an engagement or deletes them",
			"entries", setAside.Entries, "logins", setAside.Logins, "engagements", setAside.Engagements)
	}

	if v := os.Getenv("ARTEX_INTENT_LEASE"); v != "" {
		lease, err := tools.ParseIntentLease(v)
		if err != nil {
			slog.Error("invalid intent lease", "err", err)
			os.Exit(1)
		}
		tools.IntentLease = lease
		slog.Info("intent claim lease set", "lease", lease)
	}
	if v := os.Getenv("ARTEX_UNOWNED_CHANGE_THRESHOLD"); v != "" {
		threshold, err := tools.ParseUnownedChangeThreshold(v)
		if err != nil {
			slog.Error("invalid unowned change threshold", "err", err)
			os.Exit(1)
		}
		tools.UnownedChangeThreshold = threshold
		slog.Info("unowned target change threshold set", "threshold", threshold)
	}
	if identityRequired {
		tools.RequireIdentity = true
		slog.Info("intent claims require a verified identity")
	}
	wrapupAuto, err := tools.ParseWrapupSetting(os.Getenv("ARTEX_WRAPUP"))
	if err != nil {
		slog.Error("invalid wrap-up setting", "err", err)
		os.Exit(1)
	}
	tools.WrapupAutomatic = wrapupAuto
	if !wrapupAuto {
		slog.Info("automatic wrap-up is off; manual wrap-up requests still apply")
	}
	autonomous, err := boolEnv("ARTEX_AUTONOMOUS", os.Getenv("ARTEX_AUTONOMOUS"), false)
	if err != nil {
		slog.Error("invalid autonomous setting", "err", err)
		os.Exit(1)
	}
	tools.Autonomous = autonomous
	if autonomous {
		slog.Info("graph_overview tells agents to work autonomously")
	}
	maskCredentials, err := boolEnv("ARTEX_MCP_MASK_CREDENTIALS", os.Getenv("ARTEX_MCP_MASK_CREDENTIALS"), false)
	if err != nil {
		slog.Error("invalid ARTEX_MCP_MASK_CREDENTIALS", "err", err)
		os.Exit(1)
	}
	if maskCredentials {
		slog.Info("tool results mask stored passwords of the current engagement and of one a call names")
	}
	if engCfg.EndTime != nil {
		tools.EndTime = engCfg.EndTime
		slog.Info("engagement SOW window end time set", "end_time", engCfg.EndTime.Format(time.RFC3339))
	}
	wrapupDefaults, err := api.ParseWrapupEnv(os.Getenv)
	if err != nil {
		slog.Error("invalid wrap-up setting", "err", err)
		os.Exit(1)
	}
	api.WrapupDefaults = wrapupDefaults

	if key, err := config.OwnerLabelKey(*dataDir); err != nil {
		slog.Warn("claim holder labels will differ between processes", "err", err)
	} else {
		tools.SetOwnerLabeler(tools.NewOwnerLabeler(key))
	}

	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, engCfg.TaskID, engCfg.ExplorationID)

	evStore := evidence.NewStore(*dataDir)
	if execCfg.Drop {
		if err := tools.ClaimExecUID(execCfg.UID); err != nil {
			slog.Error("capture_command_output cannot use the base executor uid", "err", err)
			os.Exit(1)
		}
	}
	execCfg = confineExec(execCfg)
	riskScorer := tools.RiskScorer(func(cmd string) (int, string, []string) {
		r := api.ShellRisk(cmd)
		return r.Score, r.Level, r.Reasons
	})

	// Read ARTEX_NOISE_PROFILE at startup, so an unknown name is reported now
	// rather than on the first request to a target.
	egress.Current()

	refusals := internalRefusals(dsn, []string{*listen}, func(ctx context.Context) ([]tools.ScopeRule, error) {
		return s.ListScopeRules(ctx, engCfg.TaskID)
	})
	enrich.DialControl = refusals.Control

	var t *traffic.Traffic
	var proxyFailed atomic.Bool
	var pscope *proxyScope
	if *proxyAddr != "" {
		proxyUser, proxyPass, proxyAuth := strings.Cut(os.Getenv("ARTEX_PROXY_AUTH"), ":")
		proxyAuth = proxyAuth && proxyUser != "" && proxyPass != ""
		if os.Getenv("ARTEX_PROXY_AUTH") != "" && !proxyAuth {
			slog.Error("ARTEX_PROXY_AUTH must be user:password")
			os.Exit(1)
		}
		if !traffic.LoopbackOnly(*proxyAddr) {
			if !proxyAuth {
				slog.Error("--proxy on a non-loopback address requires ARTEX_PROXY_AUTH=user:password", "addr", *proxyAddr)
				os.Exit(1)
			}
			slog.Warn("recording proxy listens beyond loopback; clients other than loopback must send proxy credentials", "addr", *proxyAddr)
		}
		if *socksAddr != "" && !traffic.LoopbackOnly(*socksAddr) {
			if !proxyAuth {
				slog.Error("--socks5 on a non-loopback address requires ARTEX_PROXY_AUTH=user:password", "addr", *socksAddr)
				os.Exit(1)
			}
			slog.Warn("SOCKS5 listener listens beyond loopback; clients other than loopback must send proxy credentials", "addr", *socksAddr)
		}
		t, err = openTraffic(filepath.Join(*dataDir, "traffic"), *proxyAddr)
		if err != nil {
			slog.Error("failed to open traffic proxy", "err", err)
			os.Exit(1)
		}
		if proxyAuth {
			t.SetProxyAuth(proxyUser, proxyPass)
		}
		requireTag, err := proxyRequireTag(os.Getenv("ARTEX_PROXY_REQUIRE_TAG"))
		if err != nil {
			slog.Error("invalid ARTEX_PROXY_REQUIRE_TAG", "err", err)
			os.Exit(1)
		}
		if key, err := config.ProxyTagKey(*dataDir); err != nil {
			if requireTag {
				slog.Error("ARTEX_PROXY_REQUIRE_TAG needs the proxy tag key", "err", err)
				os.Exit(1)
			}
			slog.Warn("proxy attribution tags are unavailable", "err", err)
		} else {
			t.SetTagKey(key)
		}
		t.SetRequireTag(requireTag)
		t.SetAudit(auditLog)
		if err := t.SetAnthropic(anthropicConfig(*dataDir)); err != nil {
			slog.Error("failed to open the anthropic traffic store", "err", err)
			os.Exit(1)
		}
		refusals.OwnPorts = append(refusals.OwnPorts, listenPorts(t.Addr())...)
		t.SetRefusals(refusals)
		enrich.DialControl = t.ProbeControl
		policy, allow, err := configureEgress(t, os.Getenv)
		if err != nil {
			slog.Error("invalid egress settings", "err", err)
			os.Exit(1)
		}
		pscope = newProxyScope(t.SetScope, s.LoadScope, func() int64 { return engCfg.TaskID })
		if err := pscope.refresh(ctx); err != nil {
			if policy == traffic.EgressBlock {
				slog.Error("reading the scope for the recording proxy failed", "err", err)
				os.Exit(1)
			}
			slog.Warn("reading the scope for the recording proxy failed; destinations go unchecked until it is read", "err", err)
		}
		slog.Info("recording proxy checks destinations against the scope", "policy", policy, "allowed_hosts", allow)
		if *socksAddr != "" {
			_, addr, err := startSOCKS5(t, *socksAddr, refusals)
			if err != nil {
				slog.Error("failed to start the SOCKS5 listener", "err", err)
				os.Exit(1)
			}
			slog.Info("SOCKS5 listener started", "addr", addr)
		}
		execCfg.Proxies = []string{t.Addr()}
		if a := t.SOCKS5Addr(); a != "" {
			execCfg.Proxies = append(execCfg.Proxies, a)
		}
		absData, err := filepath.Abs(*dataDir)
		if err == nil {
			execCfg.Env, err = tools.ProxyEnv(absData, t.InternalProxyAddr(traffic.TagExec), t.CACertPath())
		}
		if err != nil {
			slog.Error("routing executors through the recording proxy failed", "err", err)
			os.Exit(1)
		}
		trafficDatabase{s, t, engCfg, *dataDir, store.DSNDatabase(dsn)}.startRetention(ctx, retention)
		go runProxy(t.Start, &proxyFailed, cancel)
		slog.Info("recording proxy started", "addr", t.Addr(), "ca_cert", t.CACertPath())
	}
	execCfg.ServeTaskID = engCfg.TaskID
	execCfg.Gate = api.CaptureGate(execCfg)
	tools.RegisterEvidenceTools(reg, evStore, s, engCfg.TaskID, engCfg.ExplorationID, execCfg, riskScorer)
	if t != nil {
		tools.RegisterTrafficTools(reg, t, s, engCfg.TaskID, engCfg.ExplorationID, auditLog)
	}

	oobListener, stopOOB, err := startOOB(ctx, *dataDir, *oobURL, reg, s, auditLog, engCfg.TaskID)
	if err != nil {
		slog.Error("failed to start the out-of-band listener", "err", err)
		os.Exit(1)
	}
	if oobListener != nil {
		slog.Info("out-of-band interactions enabled", "domain", oobListener.Domain())
	}

	cveSource := startCVELookup(*cveLookup, reg)

	// srv is assigned below; plugin handlers and the chat runner only read it
	// once serving starts.
	var srv *mcpserver.Server
	if !*noPlugins {
		pdir := *pluginDir
		if pdir == "" {
			pdir = os.Getenv("ARTEX_PLUGIN_DIR")
		}
		if pdir == "" {
			if home, err := os.UserHomeDir(); err == nil {
				pdir = filepath.Join(home, ".artex", "plugins")
			}
		}
		if pdir != "" {
			absPath := func(p string) string {
				if a, err := filepath.Abs(p); err == nil {
					return a
				}
				return p
			}
			var proxy *plugin.Proxy
			if t != nil {
				proxy = &plugin.Proxy{URL: t.InternalProxyAddr(traffic.TagPlugin), CACert: absPath(t.CACertPath())}
			}
			active := func() (int64, int64, *tools.Registry) { return srv.ActiveRegistry() }
			pctx := plugin.EngagementContext(s, active, absPath(*dataDir), proxy)
			if err := plugin.DiscoverAndRegister(ctx, reg, pdir, plugin.DefaultTimeout, pctx); err != nil {
				slog.Warn("plugin loading failed", "dir", pdir, "err", err)
			}
		}
	}

	var srvOpts []mcpserver.Option
	srvOpts = append(srvOpts, mcpserver.WithEngagement(s, engCfg.TaskID, engCfg.ExplorationID))
	srvOpts = append(srvOpts, mcpserver.WithEvidence(evStore))
	srvOpts = append(srvOpts, mcpserver.WithAudit(auditLog))
	if key, err := config.AuditKey(*dataDir); err != nil {
		slog.Warn("audit digests will differ between processes", "err", err)
	} else {
		srvOpts = append(srvOpts, mcpserver.WithAuditKey(key))
	}
	if *stdio {
		srvOpts = append(srvOpts, mcpserver.WithClaudeSessionID(os.Getenv("CLAUDE_CODE_SESSION_ID")))
	}
	srvOpts = append(srvOpts, mcpserver.WithExecConfig(execCfg))
	srvOpts = append(srvOpts, mcpserver.WithRiskScorer(riskScorer))
	srvOpts = append(srvOpts, mcpserver.WithMaskCredentials(maskCredentials))
	if t != nil {
		srvOpts = append(srvOpts, mcpserver.WithTraffic(t))
	}
	if oobListener != nil {
		srvOpts = append(srvOpts, mcpserver.WithOOB(oobListener))
	}
	if cveSource != nil {
		srvOpts = append(srvOpts, mcpserver.WithCVELookup(cveSource))
	}
	var restAPI *api.API
	var runner *api.Runner
	chatShell := false
	var mcpToken string
	var webIdentity *identity.Signer
	var setupToken string
	stopLogin := func() {}
	if *webUI {
		apiOpts := webAPIOptions(*dataDir, webAuth, hosts, reg.Tools(), *claudeBin)
		if secureCookie != nil {
			apiOpts = append(apiOpts, api.WithCookieSecure(*secureCookie))
		}
		mcpToken, err = webMCPToken(*dataDir, os.Getenv("ARTEX_MCP_TOKEN"))
		if err != nil {
			slog.Error("loading mcp token failed", "err", err)
			os.Exit(1)
		}
		mcpConfig, err := api.WriteMCPConfig(*dataDir, *listen, mcpToken)
		if err != nil {
			slog.Error("writing mcp config failed", "err", err)
			os.Exit(1)
		}
		webIdentity = loadIdentitySigner(*dataDir)
		runner = api.NewRunner(*claudeBin, mcpConfig, *dataDir, 0)
		runner.SetIdentitySigner(webIdentity)
		runner.SetClaimReleaser(s.ReleaseHolderClaims)
		runner.SetResourceAttributes(auditLog.InstanceID(), func() int64 {
			taskID, _ := srv.ActiveEngagement()
			return taskID
		})
		runner.SetUserConfig(envEnabled("ARTEX_CHAT_USER_CONFIG"))
		runner.SetPasswordFile(passwordFile)
		chatTools, err := api.ParseChatAllowedTools(os.Getenv("ARTEX_CHAT_ALLOWED_TOOLS"))
		if err != nil {
			slog.Error("invalid chat allowed tools", "err", err)
			os.Exit(1)
		}
		if len(chatTools) > 0 {
			slog.Info("chat agents may also use", "tools", chatTools)
		}
		if slices.Contains(chatTools, "WebFetch") {
			slog.Warn("ARTEX_CHAT_ALLOWED_TOOLS lets chat agents fetch any host with WebFetch, which the scope gate does not check; WebFetch(domain:HOST) or an Intercept ask rule limits it")
		}
		runner.SetAllowedTools(chatTools)
		approvalTimeout, err := approvalTimeoutEnv()
		if err != nil {
			slog.Error("invalid approval timeout", "err", err)
			os.Exit(1)
		}
		apiOpts = append(apiOpts, api.WithApprovalTimeout(approvalTimeout))
		if chatShell, err = setupRunnerShell(runner, *listen, os.Geteuid()); err != nil {
			slog.Error("setting up the chat shell failed", "err", err)
			os.Exit(1)
		}
		if t != nil {
			agentProxy, err := boolEnv("ARTEX_AGENT_PROXY", os.Getenv("ARTEX_AGENT_PROXY"), true)
			if err != nil {
				slog.Error("invalid ARTEX_AGENT_PROXY", "err", err)
				os.Exit(1)
			}
			if !agentProxy {
				slog.Info("chat agents' own traffic bypasses the recording proxy (ARTEX_AGENT_PROXY); their Bash commands still use it")
			}
			runner.SetProxy(api.RunnerProxy{Env: execCfg.Env, TaggedURL: t.TaggedProxyAddr, Agent: agentProxy, Listeners: execCfg.Proxies})
		}
		accounts := api.NewClaudeAccounts(*dataDir, credentialKeys)
		loginOpt, stop, err := claudeLoginOption(*dataDir, *claudeBin, accounts, os.Getenv)
		if err != nil {
			slog.Error("setting up web UI sign-in failed", "err", err)
			os.Exit(1)
		}
		stopLogin = stop
		apiOpts = append(apiOpts, api.WithRunner(runner), api.WithCaptureExec(execCfg), api.WithClaudeAccounts(accounts), loginOpt)
		apiOpts = append(apiOpts, api.WithAudit(auditLog))
		apiOpts = append(apiOpts, api.WithWrapupChanged(func() { srv.InvalidateWrapup() }))
		apiOpts = append(apiOpts, api.WithActiveEngagement(func() int64 {
			taskID, _ := srv.ActiveEngagement()
			return taskID
		}))
		if pscope != nil {
			apiOpts = append(apiOpts, api.WithScopeChanged(pscope.changed))
		}
		restAPI = api.New(s, t, engCfg.TaskID, engCfg.ExplorationID, apiOpts...)
		if passwordFile != "" {
			replaced, err := restAPI.UsePasswordFile(webPassword, passwordFile)
			if err != nil {
				slog.Error("setting the web UI password from its file failed", "err", err)
				os.Exit(1)
			}
			slog.Info("the web UI password comes from "+webPasswordFileEnv, "file", passwordFile)
			if replaced {
				slog.Info("that password is new, so every web UI session has ended")
			}
		} else if setupToken, err = restAPI.IssueSetupToken(); err != nil {
			slog.Error("generating setup token failed", "err", err)
			os.Exit(1)
		}
	}
	if os.Geteuid() == 0 && (execCfg.Drop || chatShell) {
		if err := tools.PrepareExecConfigDir(tools.ExecConfigDir); err != nil {
			slog.Warn("executors' curl and wget will read rc files from the workspace", "path", tools.ExecConfigDir, "err", err)
		}
	}
	proxyListen, socksListen := "", ""
	if t != nil {
		proxyListen, socksListen = t.Addr(), t.SOCKS5Addr()
	}
	var egressFailed atomic.Bool
	serveListen := *listen
	if *stdio {
		serveListen = ""
	}
	dbEndpoints, _ := store.DSNEndpoints(dsn)
	removeEgress, err := setupExecEgress(ctx, execCfg, chatShell, proxyListen, socksListen, serveListen, dbEndpoints, func(ctx context.Context) ([]tools.ScopeRule, error) {
		return s.ListScopeRules(ctx, engCfg.TaskID)
	}, auditLog, func() {
		egressFailed.Store(true)
		tools.StopExecs()
		if runner != nil {
			runner.KillAll()
		}
		cancel()
	})
	if err != nil {
		slog.Error("restricting executors' egress failed; to run them unrestricted, set ARTEX_EXEC_EGRESS=off in the environment (for Docker Compose, in .env next to docker-compose.yml)", "err", err)
		os.Exit(1)
	}
	changeOrigin := store.NewChangeOrigin()
	srvOpts = append(srvOpts, mcpserver.WithNotifier(func(name string, args json.RawMessage) {
		if restAPI != nil {
			restAPI.NotifyChange(name)
		}
		if pscope != nil && scopeChange(name) {
			pscope.changed()
		}
		taskID, expID := srv.ActiveEngagement()
		pubCtx, pubCancel := context.WithTimeout(ctx, 2*time.Second)
		defer pubCancel()
		if err := s.PublishChange(pubCtx, store.NewChange(changeOrigin, name, taskID, expID, args)); err != nil {
			slog.Warn("publishing change failed", "tool", name, "err", err)
		}
	}))
	alerts := alertRelay{web: restAPI, origin: changeOrigin, engagement: func() (int64, int64) { return srv.ActiveEngagement() }, publish: s.PublishChange}
	srvOpts = append(srvOpts, mcpserver.WithReleaseNotifier(alerts.sessionReleased))
	if runner != nil {
		runner.SetAlertPublisher(alerts.publishAlert)
	}
	srvOpts = append(srvOpts, mcpserver.WithVersion(strings.TrimPrefix(version, "v")))
	if runner != nil {
		srvOpts = append(srvOpts, mcpserver.WithToolCallHook(runner.ToolCall))
	}
	srv = mcpserver.New(reg, srvOpts...)
	if t != nil {
		renewer := tools.NewHostClaimRenewer(func(ctx context.Context, host, holder string, lease time.Duration) ([]int64, error) {
			_, expID := srv.ActiveEngagement()
			if expID <= 0 {
				return nil, nil
			}
			return s.RenewIntentClaimsForHost(ctx, expID, host, holder, lease)
		})
		t.OnExchange(renewer.Touch)
		pscope.task = func() int64 {
			taskID, _ := srv.ActiveEngagement()
			return taskID
		}
		pscope.changed()
		activeExploration := func() int64 {
			_, expID := srv.ActiveEngagement()
			return expID
		}
		go store.ListenChanges(ctx, dsn, changeOrigin, activeExploration, func(c store.Change) {
			if scopeChange(c.Tool) {
				pscope.changed()
			}
		})
		go pscope.run(ctx, proxyScopeRefresh)
	}
	if restAPI != nil {
		webExploration := func() int64 { return engCfg.ExplorationID }
		go store.ListenChanges(ctx, dsn, changeOrigin, webExploration, func(c store.Change) {
			if pscope != nil && scopeChange(c.Tool) {
				pscope.changed()
			}
			handleRemoteChange(restAPI, c)
		})
		go runner.RunWrapup(ctx)
	}
	if watchesUnowned(restAPI, *stdio) {
		go restAPI.WatchUnownedChanges(ctx)
	}
	// Past this point a failure falls through to the shutdown below, so the
	// executors stop before their egress restriction is lifted.
	failed := false
	if *stdio {
		slog.Info("serving", "transport", "stdio")
		if err := srv.ServeStdio(ctx); err != nil && ctx.Err() == nil {
			slog.Error("stdio server failed", "err", err)
			failed = true
		}
	} else if *webUI {
		mcpHandler := webMCPHandler(srv, mcpToken, webIdentity)
		handler := loopbackHostOnly(hosts)(webHandler(mcpHandler, restAPI.Handler(), restAPI.RunnerHookHandler()))
		httpServer := httpserver.New(*listen, handler)
		proxyShown := ""
		if t != nil {
			proxyShown = publicProxy(t.Addr())
		}
		passwordSet, _ := api.LoginState(*dataDir)
		egress := bannerEgress(execCfg.Drop, os.Getenv)
		announceWebUI(os.Stderr, format, webInfo{
			URL:          publicURL(*listen),
			AuthRequired: webAuth != "",
			PasswordSet:  passwordSet,
			SetupToken:   setupToken,
			PasswordFile: passwordFile,
			DataDir:      *dataDir,
			ProxyAddr:    proxyShown,
			Container:    containerRuntime(),
			Egress:       egress,
		})
		errCh := make(chan error, 1)
		runner.SettleInterrupted()
		go func() { errCh <- httpServer.Serve(ln) }()

		slog.Info("serving", "addr", *listen, "web", true, "allowed_hosts", hosts)
		select {
		case err := <-errCh:
			if err != nil && ctx.Err() == nil {
				slog.Error("http server failed", "err", err)
				failed = true
			}
		case <-ctx.Done():
		}
		sdCtx, sdCancel := context.WithTimeout(context.Background(), time.Duration(*shutdownSecs)*time.Second)
		defer sdCancel()
		// Conversations wrap up through /mcp, so stop them before the HTTP server.
		runner.StopAll(sdCtx)
		stopLogin()
		httpServer.Shutdown(sdCtx)
	} else {
		middleware := listenMiddleware(srv, loadIdentitySigner(*dataDir), listenToken)
		middleware = append(middleware, loopbackHostOnly(hosts), api.SecurityHeaders)
		slog.Info("serving", "addr", *listen, "mcp_auth", listenToken != "", "allowed_hosts", hosts)
		if err := srv.Serve(ctx, ln, middleware...); err != nil && ctx.Err() == nil {
			slog.Error("http server failed", "err", err)
			failed = true
		}
	}

	tools.StopExecs()
	if stopOOB != nil {
		stopOOB(time.Duration(*shutdownSecs) * time.Second)
	}
	shutdown(t, s, auditLog, time.Duration(*shutdownSecs)*time.Second)
	if removeEgress != nil && !removeEgress() {
		failed = true
	}
	if failed || proxyFailed.Load() || egressFailed.Load() {
		os.Exit(1)
	}
}

// openTraffic opens the traffic store and checks that the proxy address is
// free. Concurrent stdio sessions each spawn a serve with the same --proxy, and
// a process whose proxy never bound must not register traffic tools for it.
func openTraffic(dir, addr string) (*traffic.Traffic, error) {
	t, err := traffic.Open(dir, addr)
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "listen" {
		return nil, fmt.Errorf("%w: cannot listen on --proxy %s, often because another serve --stdio session holds it; see https://artex-cc.com/docs/troubleshooting/#serve-exits-with-failed-to-open-traffic-proxy", err, addr)
	}
	return t, err
}

func anthropicDir(dataDir string) string { return filepath.Join(dataDir, "traffic-anthropic") }

// anthropicConfig is the recording proxy's Anthropic stream: the hosts from
// the environment, its own store beside the traffic directory, the audit key
// for prompt digests, and bodies only with ARTEX_ANTHROPIC_BODIES.
func anthropicConfig(dataDir string) traffic.AnthropicConfig {
	c := traffic.AnthropicConfig{
		Hosts:  traffic.AnthropicHosts(os.Getenv),
		Dir:    anthropicDir(dataDir),
		Bodies: envEnabled("ARTEX_ANTHROPIC_BODIES"),
	}
	if key, err := config.AuditKey(dataDir); err != nil {
		slog.Warn("anthropic prompt digests are off", "err", err)
	} else {
		c.Key = key
	}
	if c.Bodies {
		slog.Warn("ARTEX_ANTHROPIC_BODIES is on: the anthropic store keeps prompts and completions", "dir", c.Dir)
	}
	return c
}

// runProxy runs the proxy until it stops. Any stop other than the one Shutdown
// causes marks the proxy failed and cancels serve, so the normal shutdown path
// still closes the stores before serve exits non-zero.
func runProxy(start func() error, failed *atomic.Bool, cancel context.CancelFunc) {
	if err := start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("traffic proxy failed", "err", err)
		failed.Store(true)
		cancel()
	}
}

func shutdown(t *traffic.Traffic, s *store.Store, a *audit.Log, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if t != nil {
		if err := t.Shutdown(ctx); err != nil {
			slog.Error("traffic proxy shutdown failed", "err", err)
		}
		if err := t.Close(); err != nil {
			slog.Error("traffic close failed", "err", err)
		}
	}
	if err := s.Close(); err != nil {
		slog.Error("store close failed", "err", err)
	}
	if a != nil {
		if err := a.Close(); err != nil {
			slog.Error("audit log close failed", "err", err)
		}
	}
}

// configureEgress sets the recording proxy's egress policy, allow-list and
// exfiltration list from the environment, and returns the first two.
func configureEgress(t *traffic.Traffic, getenv func(string) string) (traffic.EgressPolicy, []string, error) {
	policy, err := traffic.ParseEgressPolicy(getenv("ARTEX_EGRESS_POLICY"))
	if err != nil {
		return "", nil, err
	}
	allow, err := traffic.EgressAllowList(getenv("ARTEX_EGRESS_ALLOW"))
	if err != nil {
		return "", nil, err
	}
	exfil, err := traffic.ParseExfilHosts(getenv("ARTEX_EXFIL_DOMAINS"))
	if err != nil {
		return "", nil, err
	}
	t.SetEgressPolicy(policy, allow)
	t.SetExfilHosts(exfil)
	return policy, allow, nil
}

// openAudit opens the audit streams in dir, else ARTEX_AUDIT_DIR, else
// <data>/audit. They are always on, since they are the authoritative record.
func openAudit(dir, dataDir string, engagementID int64) (*audit.Log, error) {
	dir = resolveAuditDir(dir, dataDir)
	heartbeat, err := durationEnv("ARTEX_AUDIT_HEARTBEAT", audit.DefaultHeartbeat)
	if err != nil {
		return nil, err
	}
	retention, err := audit.RetentionFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	l, err := openAuditLog(dir, heartbeat, engagementID)
	if err != nil {
		return nil, err
	}
	l.StartRetention(retention)
	slog.Info("audit log open", "dir", dir, "heartbeat", heartbeat, "retention", retention)
	return l, nil
}

func resolveAuditDir(dir, dataDir string) string {
	if dir == "" {
		dir = os.Getenv("ARTEX_AUDIT_DIR")
	}
	if dir == "" {
		dir = filepath.Join(dataDir, "audit")
	}
	return dir
}

func openAuditLog(dir string, heartbeat time.Duration, engagementID int64) (*audit.Log, error) {
	return audit.Open(audit.Options{
		Dir:          dir,
		Heartbeat:    heartbeat,
		Resource:     processResource(engagementID),
		Correlations: []audit.Correlation{traffic.ExfilCorrelation},
	})
}

var processInstanceID = sync.OnceValue(func() string { return audit.NewULID(time.Now()) })

// processResource holds the resource attributes of this process's audit
// records and JSON logs, with one service.instance.id for both.
func processResource(engagementID int64) audit.Resource {
	res := audit.BuildResource(strings.TrimPrefix(version, "v"), engagementID)
	if res.InstanceID == "" {
		res.InstanceID = processInstanceID()
	}
	return res
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	showVersion := fs.Bool("version", false, "print version and exit")
	dryRun := fs.Bool("dry-run", false, "show what would be created without creating it")
	format := fs.String("format", "text", "output format: text or json")
	pg := pgDSN(fs)
	goal := fs.String("goal", "", "engagement goal")
	desc := fs.String("description", "", "target description")
	dataDir := fs.String("data", ".", "data directory for config file")
	autoScope := fs.Bool("agent-scope-auto-approve", false, "enforce agents' scope widening at once instead of holding it for operator approval (unsafe against prompt injection; for unattended runs)")
	endTimeStr := fs.String("end-time", "", "optional SOW window end time (RFC 3339, e.g. 2026-12-31T23:59:59Z)")
	fs.Parse(args)

	if *showVersion {
		fmt.Println("artex-cc " + version)
		return
	}

	if *format != "text" && *format != "json" {
		fmt.Fprintf(os.Stderr, "unsupported format: %s (use text or json)\n", *format)
		os.Exit(1)
	}

	initLogging(os.Stderr, false)

	dsn := resolvePG(*pg)
	if dsn == "" {
		slog.Error("--pg or ARTEX_PG is required")
		os.Exit(1)
	}

	if *dryRun {
		cmdInitDryRun(*dataDir, dsn, *goal, *desc, *format)
		return
	}

	ctx := context.Background()

	s, err := store.Open(ctx, dsn)
	if err != nil {
		slog.Error("failed to open store", "err", err)
		os.Exit(1)
	}
	defer s.Close()

	if err := config.PrepareDataDir(*dataDir); err != nil {
		slog.Error("failed to create data directory", "path", *dataDir, "err", err)
		os.Exit(1)
	}

	certPath, err := generateCA(*dataDir)
	if err != nil {
		slog.Warn("failed to generate CA certificate", "err", err)
	}
	var claudeEnv [][2]string
	if certPath != "" {
		if claudeEnv, err = claudeSettingsEnv(*dataDir, "http://127.0.0.1:8788", certPath); err != nil {
			slog.Warn("failed to write the proxy CA bundle", "err", err)
		}
	}

	var endTime *time.Time
	if *endTimeStr != "" {
		t, err := time.Parse(time.RFC3339, *endTimeStr)
		if err != nil {
			slog.Error("invalid --end-time: must be RFC 3339", "value", *endTimeStr, "err", err)
			os.Exit(1)
		}
		endTime = &t
	}

	taskID, explorationID, err := s.CreateEngagement(ctx, *goal, *desc)
	if err != nil {
		slog.Error("failed to create engagement", "err", err)
		os.Exit(1)
	}

	engCfg := config.EngagementConfig{
		TaskID:        taskID,
		ExplorationID: explorationID,
		Goal:          *goal,
		Description:   *desc,
		EndTime:       endTime,

		AgentScopeAutoApprove: *autoScope,
	}
	if err := config.SaveEngagement(*dataDir, engCfg); err != nil {
		slog.Error("failed to save config", "err", err)
		if err := s.DeleteEngagement(ctx, taskID); err != nil {
			slog.Error("failed to remove engagement", "task_id", taskID, "err", err)
		}
		os.Exit(1)
	}

	if *format == "json" {
		info := map[string]any{
			"task_id":        taskID,
			"exploration_id": explorationID,
			"config_path":    filepath.Join(*dataDir, ".artex.json"),
			"goal":           *goal,
			"description":    *desc,
		}
		if endTime != nil {
			info["end_time"] = endTime.Format(time.RFC3339)
		}
		if *autoScope {
			info["agent_scope_auto_approve"] = true
		}
		if certPath != "" {
			info["ca_cert_path"] = certPath
		}
		if claudeEnv != nil {
			env := map[string]string{}
			for _, kv := range claudeEnv {
				env[kv[0]] = kv[1]
			}
			info["claude_settings_env"] = env
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(info)
		return
	}

	fmt.Printf("Engagement created:\n")
	fmt.Printf("  Task ID:        %d\n", taskID)
	fmt.Printf("  Exploration ID: %d\n", explorationID)
	fmt.Printf("  Config written: %s/.artex.json\n", *dataDir)
	if *autoScope {
		fmt.Println("  Agent scope auto-approve is on: agents can widen the enforced scope without your approval.")
	}
	fmt.Println()
	if certPath != "" {
		fmt.Printf("  CA certificate: %s\n", certPath)
		fmt.Println()
		fmt.Println("Trust the CA certificate so the recording proxy can intercept HTTPS:")
		fmt.Println()
		fmt.Println("  Linux:   sudo cp " + certPath + " /usr/local/share/ca-certificates/artex.crt && sudo update-ca-certificates")
		fmt.Println("  macOS:   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " + certPath)
		fmt.Println("  Windows: certutil -addstore Root " + certPath)
		fmt.Println()
	}
	printMCPSnippets(os.Stdout, dsn, *dataDir)
	fmt.Println()
	if claudeEnv != nil {
		printClaudeEnv(os.Stdout, claudeEnv)
		fmt.Println()
	}
	fmt.Println("Flags:")
	fmt.Println("  --pg        PostgreSQL connection string (or set ARTEX_PG)")
	fmt.Println("  --data      directory for traffic captures, evidence, and config")
	fmt.Println("  --proxy     start the MITM recording proxy on ADDR (e.g. 127.0.0.1:8788)")
	fmt.Println("  --debug     enable debug-level logging")
}

// printMCPSnippets never writes the DSN password: init output often lands in
// logs (docker logs, CI), so a password must be filled in by the reader.
func printMCPSnippets(w io.Writer, dsn, dataDir string) {
	shown := store.RedactDSN(dsn)
	fmt.Fprintln(w, "Add to your Claude Code MCP config (~/.claude.json or project .mcp.json):")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Minimal (no proxy, data in cwd):")
	fmt.Fprintln(w)
	fmt.Fprintf(w, `  {
    "mcpServers": {
      "artex": {
        "command": "artex-cc",
        "args": ["serve", "--stdio", "--pg", %q]
      }
    }
  }`, shown)
	fmt.Fprintln(w)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Full (recording proxy + explicit data directory):")
	fmt.Fprintln(w)
	fmt.Fprintf(w, `  {
    "mcpServers": {
      "artex": {
        "command": "artex-cc",
        "args": [
          "serve", "--stdio",
          "--pg", %q,
          "--data", %q,
          "--proxy", "127.0.0.1:8788"
        ]
      }
    }
  }`, shown, dataDir)
	fmt.Fprintln(w)
	if shown != dsn {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "The password in --pg is shown as ***. Replace it with the real one, or drop")
		fmt.Fprintln(w, `--pg and set it through the server's environment: "env": {"ARTEX_PG": "<dsn>"}.`)
	}
}

// claudeNoProxy keeps loopback, where an HTTP MCP server listens, off the
// recording proxy. Claude Code's own Anthropic traffic goes through it, into
// the anthropic stream, with its credential masked.
const claudeNoProxy = "localhost,127.0.0.1,::1"

// claudeSettingsEnv is the env block that routes a CLI Claude Code session
// and its tools through the recording proxy at proxyURL. It writes the same
// CA copy and CA plus system roots bundle that serve --proxy writes.
func claudeSettingsEnv(dataDir, proxyURL, caCert string) ([][2]string, error) {
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	proxyEnv, err := tools.ProxyEnv(absData, proxyURL, caCert)
	if err != nil {
		return nil, err
	}
	var ca, bundle string
	for _, kv := range proxyEnv {
		name, value, _ := strings.Cut(kv, "=")
		switch name {
		case "NODE_EXTRA_CA_CERTS":
			ca = value
		case "SSL_CERT_FILE":
			bundle = value
		}
	}
	return [][2]string{
		{"HTTPS_PROXY", proxyURL},
		{"HTTP_PROXY", proxyURL},
		{"NO_PROXY", claudeNoProxy},
		{"NODE_EXTRA_CA_CERTS", ca},
		{"SSL_CERT_FILE", bundle},
		{"CURL_CA_BUNDLE", bundle},
		{"REQUESTS_CA_BUNDLE", bundle},
	}, nil
}

func printClaudeEnv(w io.Writer, env [][2]string) {
	fmt.Fprintln(w, "To record a CLI Claude Code session's HTTP tools, add to ~/.claude/settings.json")
	fmt.Fprintln(w, "(match the port to serve --proxy; for a non-loopback proxy put the ARTEX_PROXY_AUTH")
	fmt.Fprintln(w, "credentials in both proxy URLs, as http://user:password@host:port):")
	fmt.Fprintln(w)
	fmt.Fprintln(w, `  {`)
	fmt.Fprintln(w, `    "env": {`)
	for i, kv := range env {
		sep := ","
		if i == len(env)-1 {
			sep = ""
		}
		fmt.Fprintf(w, "      %q: %q%s\n", kv[0], kv[1], sep)
	}
	fmt.Fprintln(w, `    }`)
	fmt.Fprintln(w, `  }`)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "NO_PROXY keeps loopback MCP off the proxy. Claude Code's own Anthropic API traffic")
	fmt.Fprintln(w, "goes to the anthropic stream, apart from target traffic, with its credential masked.")
	fmt.Fprintln(w, "Tools that ignore these variables, non-HTTP traffic and DNS bypass the proxy.")
}

func cmdInitDryRun(dataDir, dsn, goal, desc, format string) {
	configPath := filepath.Join(dataDir, ".artex.json")
	caDir := filepath.Join(dataDir, "traffic", "_ca")
	caCertPath := filepath.Join(caDir, "mitmproxy-ca-cert.pem")
	caKeyPath := filepath.Join(caDir, "mitmproxy-ca.pem")

	type planned struct {
		Path   string `json:"path"`
		Action string `json:"action"`
	}
	var actions []planned

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		actions = append(actions, planned{configPath, "create"})
	} else {
		actions = append(actions, planned{configPath, "overwrite"})
	}

	if _, err := os.Stat(caKeyPath); os.IsNotExist(err) {
		actions = append(actions, planned{caKeyPath, "create"})
		actions = append(actions, planned{caCertPath, "create"})
	} else {
		actions = append(actions, planned{caCertPath, "exists"})
	}

	if format == "json" {
		out := map[string]any{
			"dry_run":     true,
			"pg_dsn":      store.RedactDSN(dsn),
			"goal":        goal,
			"description": desc,
			"actions":     actions,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
		return
	}

	fmt.Println("Dry run: the following actions would be performed:")
	fmt.Println()
	fmt.Printf("  Database:  connect to PostgreSQL and create engagement\n")
	fmt.Printf("  Goal:      %s\n", goal)
	fmt.Printf("  Desc:      %s\n", desc)
	fmt.Println()
	for _, a := range actions {
		fmt.Printf("  [%s] %s\n", a.Action, a.Path)
	}
}

func cmdVersion(args []string) {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "output as JSON")
	fs.Parse(args)

	if *jsonOut {
		info := map[string]string{
			"version":    version,
			"commit":     commit,
			"build_date": buildDate,
			"go_version": runtime.Version(),
			"os":         runtime.GOOS,
			"arch":       runtime.GOARCH,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(info)
	} else {
		fmt.Println("artex-cc " + version)
	}
}

// evidenceExecConfig builds the privilege-drop config for
// capture_command_output from the executor id env vars the chat shell
// reads. When the server runs as root on Linux, whether or not chat agents
// have a shell, the command drops to the base executor uid (offset 0, which
// no conversation ever gets), so it cannot reach the data directory or
// another conversation's workspace. An invalid setting is an error rather
// than no drop, which would run the command as root. Without the drop, chat
// conversations may not run it unless ARTEX_CHAT_SHELL=on.
func evidenceExecConfig() (tools.ExecConfig, error) {
	cfg, _, err := api.ResolveShell(os.Getenv, os.Geteuid())
	if err != nil {
		return tools.ExecConfig{}, err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return tools.ExecConfig{RefuseChat: !cfg.Capture}, nil
	}
	return tools.ExecConfig{Drop: true, UID: cfg.UID, GID: cfg.GID}, nil
}

// dbHosts are the hosts of the database endpoints, each host:port.
func dbHosts(endpoints []string) []string {
	var out []string
	for _, ep := range endpoints {
		if h, _, err := net.SplitHostPort(ep); err == nil {
			out = append(out, h)
		}
	}
	return out
}

// internalRefusals is what the recording proxy and the enrichment probes
// refuse: the database dsn names, this server's listen ports on loopback
// and its own addresses, and link-local and cloud metadata addresses
// outside the scope's IP and CIDR rules.
func internalRefusals(dsn string, listen []string, scope func(context.Context) ([]tools.ScopeRule, error)) *traffic.Refusals {
	r := &traffic.Refusals{InScope: func(ctx context.Context, a netip.Addr) bool {
		rules, err := scope(ctx)
		return err == nil && api.InIPScope(rules, a)
	}}
	db, err := store.DSNEndpoints(dsn)
	if err != nil {
		slog.Warn("cannot tell the database's address from ARTEX_PG, so the recording proxy and the enrichment probes do not refuse it", "err", err)
	}
	r.Database = db
	r.OwnPorts = listenPorts(listen...)
	return r
}

// closablePorts is ports and those of listen, less the port proxyListen
// names, which executors must keep reaching.
func closablePorts(ports []uint16, proxyListen string, listen ...string) []uint16 {
	for _, p := range listenPorts(listen...) {
		if p > 0 && p <= math.MaxUint16 {
			ports = append(ports, uint16(p))
		}
	}
	proxy := listenPorts(proxyListen)
	return slices.DeleteFunc(slices.Clone(ports), func(p uint16) bool { return slices.Contains(proxy, int(p)) })
}

// startSOCKS5 starts t's SOCKS5 listener on addr and refuses its bound port,
// known only once bound when addr asks for any port, as one of the server's
// own. It returns the refusals now in force, a copy, since the proxy may be
// reading the ones it was given.
func startSOCKS5(t *traffic.Traffic, addr string, r *traffic.Refusals) (*traffic.Refusals, string, error) {
	bound, err := t.StartSOCKS5(traffic.SOCKS5Config{Addr: addr})
	if err != nil {
		return r, "", err
	}
	withSOCKS := *r
	withSOCKS.OwnPorts = append(slices.Clip(r.OwnPorts), listenPorts(bound)...)
	t.SetRefusals(&withSOCKS)
	return &withSOCKS, bound, nil
}

func listenPorts(addrs ...string) []int {
	var ports []int
	for _, l := range addrs {
		if _, p, err := net.SplitHostPort(l); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				ports = append(ports, n)
			}
		}
	}
	return ports
}

// setupRunnerShell gives chat conversations the Bash tool and
// capture_command_output per ARTEX_CHAT_SHELL, behind the scope hook on this
// server's listener, and reports whether they have Bash. euid is the
// server's effective user id.
func setupRunnerShell(runner *api.Runner, listen string, euid int) (bool, error) {
	cfg, warning, err := api.ResolveShell(os.Getenv, euid)
	if err != nil {
		return false, err
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false, err
	}
	if err := runner.SetHooks("http://127.0.0.1:" + port + "/runner/pretooluse"); err != nil {
		return false, err
	}
	if warning != "" {
		slog.Warn(warning)
	}
	if !cfg.Capture {
		slog.Info("chat agents have no command execution: serve cannot run their commands as an unprivileged executor user here, so they get neither Bash nor capture_command_output; ARTEX_CHAT_SHELL=on gives them both, running as this server's user")
		return false, runner.SetShell(cfg)
	}
	version, blocks, err := runner.HookFailureBlocks(context.Background())
	switch {
	case err != nil && strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_CHAT_SHELL")), api.ShellOn):
		slog.Warn("could not check the claude version; chat agents' commands need Claude Code 2.1.295 or later", "err", err)
	case err != nil:
		slog.Error("chat agents get neither Bash nor capture_command_output: could not check that claude is 2.1.295 or later; ARTEX_CHAT_SHELL=on gives them both anyway", "err", err)
		return false, runner.SetShell(api.ShellConfig{})
	case !blocks:
		slog.Error("chat agents get neither Bash nor capture_command_output: this claude lets a command run when the hook that checks it fails; run claude update, then restart serve", "version", version, "needs", "2.1.295")
		return false, runner.SetShell(api.ShellConfig{})
	}
	if !cfg.Enabled {
		slog.Info("chat agents have no shell (ARTEX_CHAT_SHELL); they use ARTEX tools only")
		return false, runner.SetShell(cfg)
	}
	cfg.NoNewPrivs = cfg.Drop && execEgressOn()
	slog.Info("chat agents have a Bash tool behind the scope gate", "drop", cfg.Drop, "no_new_privs", cfg.NoNewPrivs, "uids_from", cfg.UID, "gids_from", cfg.GID)
	return true, runner.SetShell(cfg)
}

// bannerEgress returns the egress mode the serve banner should show. The
// banner shows it whenever the privilege drop is on, inside the image or not,
// since executors are confined by their uid regardless of container runtime.
func bannerEgress(drop bool, getenv func(string) string) string {
	if !drop {
		return ""
	}
	mode, _ := api.ResolveEgress(getenv)
	return mode
}

// confineExec applies ARTEX_EXEC_EGRESS to capture_command_output's commands
// and has check_scope tell agents how commands are confined.
func confineExec(cfg tools.ExecConfig) tools.ExecConfig {
	cfg.NoNewPrivs = cfg.Drop && execEgressOn()
	tools.ExecEgress = bannerEgress(cfg.Drop, os.Getenv)
	return cfg
}

// execEgressOn reports whether ARTEX_EXEC_EGRESS confines executors, or is
// invalid, in which case setupExecEgress stops serve. Confined executors
// run under tools.ConfineExecutor: nmap's file capability would otherwise
// give them CAP_NET_RAW and with it packet sockets, which netfilter never
// sees, and the owner match misses sockets the kernel opens for others.
func execEgressOn() bool {
	mode, err := api.ResolveEgress(os.Getenv)
	return err != nil || mode != api.EgressOff
}

// execEgressRefresh is how often scope mode re-reads the scope and
// re-resolves its domain names, and execEgressCheck how often the executor
// firewall is checked and put back where something removed it.
const (
	execEgressRefresh = 30 * time.Second
	execEgressCheck   = 5 * time.Second
)

// execEgressRepairAttempts and execEgressRepairDelay bound how long a check
// keeps trying to put back a firewall it found changed, and
// execEgressMaxUnverified how many checks in a row may fail to list the
// rules, before serve stops. execEgressScopeTimeout bounds a scope read.
const (
	execEgressRepairAttempts = 3
	execEgressRepairDelay    = time.Second
	execEgressMaxUnverified  = 3
	execEgressScopeTimeout   = 20 * time.Second
)

// execEgressAlertEvery is how often the same firewall alert may repeat;
// execEgressContested restores within that time raise a contested alert.
const (
	execEgressAlertEvery = time.Minute
	execEgressContested  = 5
)

var (
	canLimitExecCaps = tools.CanLimitExecCaps
	tryConfinedExec  = tools.TryConfinedExec
)

// execProxies is where executors reach the recording proxy and the SOCKS5
// listener, socksListen empty when there is none, beyond loopback.
func execProxies(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error), proxyListen, socksListen string) ([]netip.AddrPort, error) {
	proxies, err := api.ProxyEgress(ctx, proxyListen, lookup)
	if err != nil || socksListen == "" {
		return proxies, err
	}
	socks, err := api.ProxyEgress(ctx, socksListen, lookup)
	return append(proxies, socks...), err
}

// setupExecEgress restricts the outbound traffic of the executor uids,
// chat agents' Bash commands and capture_command_output, per
// ARTEX_EXEC_EGRESS and returns what lifts the restriction, nil when there
// is none. proxyListen is where the recording proxy listens, empty when it
// is off, socksListen where the SOCKS5 listener does, empty when it is off,
// serveListen where serve's own HTTP listener does, empty with
// --stdio, and db the database's host:port endpoints. A domain rule never
// opens the database's hosts to executors, and the chain rejects their
// connections to the database's port on the host's own addresses when it
// runs on this host, and the base executor's to serve's port. Where the
// restriction was asked for but cannot apply, it fails rather than let
// executors out unrestricted. Without CAP_SETPCAP the
// executors keep the server's capability bounding set, which would let a
// setuid or file-capability program hand one of them CAP_NET_ADMIN and
// undo the restriction, so that fails too; with the mode off it is only
// warned about, since executors ran with the full bounding set before it
// was limited. It also fails when a command cannot start as confined ones
// do, see tools.ConfineExecutor. Once installed, the firewall is checked every
// execEgressCheck and put back where something else in the network
// namespace changed it; when it cannot be put back or checked, failClosed
// is called, which must stop the executors at once and then serve, as it
// would have refused to start. Any executor process still running is then
// killed, as it is again before the firewall is removed; when some survive
// that, the firewall stays installed and what lifts it reports false.
// Reading the scope runs apart from the checks, so a stalled database or
// resolver never delays them. With the mode off it warns that nothing
// confines what executor commands connect to.
func setupExecEgress(ctx context.Context, ec tools.ExecConfig, chatShell bool, proxyListen, socksListen, serveListen string, db []string, scope func(context.Context) ([]tools.ScopeRule, error), auditor tools.AuditEmitter, failClosed func()) (func() bool, error) {
	mode, err := api.ResolveEgress(os.Getenv)
	if err != nil {
		return nil, err
	}
	capsLimited := !ec.Drop || canLimitExecCaps()
	if mode == api.EgressOff {
		who := "capture_command_output's commands"
		if chatShell {
			who = "chat agents' Bash commands and capture_command_output's commands"
		}
		reach := "any host serve can reach, outside scope"
		if proxyListen != "" {
			reach += " and around the recording proxy"
		}
		fix := "Set ARTEX_EXEC_EGRESS=scope to confine them. It also needs iptables, CAP_NET_ADMIN and CAP_SETPCAP, and ip6tables where IPv6 is configured, which the image and docker-compose.yml provide."
		if reason := api.EgressUnavailable(ec.Drop, proxyListen != ""); reason != "" {
			fix = "ARTEX_EXEC_EGRESS=scope cannot confine them here, since " + reason + "."
		}
		slog.Warn("ARTEX_EXEC_EGRESS is off, so nothing confines what " + who + " connect to. The scope gate reads only the targets a command names, so a command, or a payload a target supplies, can still connect to " + reach + ". " + fix + " See https://artex-cc.com/docs/web-ui/#executor-egress")
		if !capsLimited {
			slog.Warn("serve lacks CAP_SETPCAP: " + who + " keep the server's full capability bounding set, so a setuid or file-capability program can give them any capability serve holds; grant CAP_SETPCAP to limit it")
		}
		return nil, nil
	}
	pin, err := api.ResolveEgressPin(os.Getenv)
	if err != nil {
		return nil, err
	}
	if reason := api.EgressUnavailable(ec.Drop, proxyListen != ""); reason != "" {
		return nil, fmt.Errorf("ARTEX_EXEC_EGRESS=%s cannot restrict executors: %s; set it to off to run them unrestricted", mode, reason)
	}
	if !capsLimited {
		return nil, fmt.Errorf("ARTEX_EXEC_EGRESS=%s cannot restrict executors: serve lacks CAP_SETPCAP, so it cannot limit their capability bounding set and a setuid or file-capability program could give them CAP_NET_ADMIN; grant CAP_SETPCAP or set ARTEX_EXEC_EGRESS=off", mode)
	}
	if err := tryConfinedExec(ctx, ec.UID, ec.GID); err != nil {
		return nil, fmt.Errorf("ARTEX_EXEC_EGRESS=%s cannot restrict executors: a command could not start under no_new_privs and the socket filter: %w; set it to off to run them unrestricted", mode, err)
	}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	proxies, err := execProxies(ctx, lookup, proxyListen, socksListen)
	if err != nil {
		return nil, fmt.Errorf("ARTEX_EXEC_EGRESS=%s: %w", mode, err)
	}
	resolv, _ := os.ReadFile("/etc/resolv.conf")
	fw := api.NewExecFirewall(ec.UID, api.Nameservers(resolv), proxies)
	dbPorts, err := api.LocalPorts(ctx, db, lookup)
	if err != nil {
		slog.Error("cannot tell whether the database runs on this host, so the executor chain does not close its port: if it does, executors can connect to it directly through loopback or the host's own addresses", "err", err)
	}
	serveOn6 := serveListen != "" && api.ListensOnLoopback6(ctx, serveListen, lookup)
	fw.CloseLocalPorts(closablePorts(dbPorts, proxyListen), closablePorts(nil, proxyListen, serveListen), serveOn6)
	pins := api.NewScopeEgress(pin, api.EgressMoveAlert(auditor))
	pins.SetInternal(dbHosts(db), api.EgressInternalAlert(auditor))
	scopeEgress := func(ctx context.Context) ([]netip.Prefix, error) {
		sctx, cancel := context.WithTimeout(ctx, execEgressScopeTimeout)
		defer cancel()
		rules, err := scope(sctx)
		if err != nil {
			return nil, err
		}
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return pins.Allow(lctx, rules, lookup), nil
	}
	var allow []netip.Prefix
	if mode == api.EgressScope {
		if allow, err = scopeEgress(ctx); err != nil {
			slog.Warn("reading the scope for executor egress failed; only the proxy is reachable until the next refresh", "err", err)
		}
	}
	if err := fw.Install(allow); err != nil {
		return nil, fmt.Errorf("ARTEX_EXEC_EGRESS=%s: installing the firewall failed; it needs iptables and CAP_NET_ADMIN, which docker-compose.yml grants: %w", mode, err)
	}
	slog.Info("executors' egress restricted to loopback, where the recording proxy listens, DNS and, in scope mode, in-scope addresses", "mode", mode, "chain", fw.Chain(), "uids", fw.UIDRange(), "ipv4_only", fw.IPv4Only(), "direct_prefixes", len(allow))
	var mu sync.Mutex
	removed := false
	update := func() ([]api.EgressRepair, error) {
		mu.Lock()
		defer mu.Unlock()
		if removed {
			return nil, nil
		}
		return fw.Update(allow)
	}
	checker := newEgressChecker(update, func(ev api.EgressFirewallEvent) {
		api.EgressFirewallAlert(auditor, fw.Chain(), ev)
	})
	var refresh func(context.Context)
	if mode == api.EgressScope {
		refresh = func(ctx context.Context) {
			next, err := scopeEgress(ctx)
			if err != nil {
				slog.Warn("reading the scope for executor egress failed; keeping the current scope's rules", "err", err)
				return
			}
			mu.Lock()
			allow = next
			mu.Unlock()
		}
	}
	go func() {
		if !runEgressLoops(ctx, execEgressCheck, execEgressRefresh, func() bool { return checker.check(ctx) }, refresh) {
			slog.Error("stopping serve, since executors' egress can no longer be restricted; to run them unrestricted, set ARTEX_EXEC_EGRESS=off")
			failClosed()
			killExecutors(fw, false)
		}
	}()
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		removed = true
		if !killExecutors(fw, true) {
			return false
		}
		fw.Remove()
		return true
	}, nil
}

// killExecutors kills the executor processes still running, such as
// commands that left their process group, and logs it. It reports whether
// none is left, so the firewall may be removed; removing says it is about
// to be.
func killExecutors(fw *api.ExecFirewall, removing bool) bool {
	n, err := fw.KillExecutors()
	if n > 0 {
		slog.Warn("killed executor processes that outlived their conversation or command", "count", n, "uids", fw.UIDRange())
	}
	if err == nil {
		return true
	}
	const find = "find them as root with ps -eo pid,ruid,euid,suid,args and kill -9 each, or pkill -KILL -u <uid> and pkill -KILL -U <uid> for each uid named"
	if removing {
		slog.Error("executor processes may still be running, so the executor egress chain stays installed to keep them confined; "+find+", and the next serve start removes the chain", "chain", fw.Chain(), "err", err)
	} else {
		slog.Error("executor processes may still be running after the executor egress firewall was lost; "+find, "chain", fw.Chain(), "err", err)
	}
	return false
}

// runEgressLoops calls check every checkEvery and, when refresh is not
// nil, refresh every refreshEvery in a goroutine of its own, so a refresh
// waiting on the database or DNS never holds up a check. It returns false
// as soon as check does, and true once ctx ends.
func runEgressLoops(ctx context.Context, checkEvery, refreshEvery time.Duration, check func() bool, refresh func(context.Context)) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if refresh != nil {
		go func() {
			tick := time.NewTicker(refreshEvery)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				refresh(ctx)
			}
		}()
	}
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return true
		case <-tick.C:
		}
		if !check() {
			return false
		}
	}
}

// egressChecker runs the executor firewall's checks, decides when
// executors' egress can no longer be trusted to be restricted, and keeps
// the alerts about repairs to one per kind and details per
// execEgressAlertEvery, with a count, plus a contested alert when
// execEgressContested checks within that time had to restore the firewall.
type egressChecker struct {
	update        func() ([]api.EgressRepair, error)
	report        func(api.EgressFirewallEvent)
	now           func() time.Time
	attempts      int
	delay         time.Duration
	maxUnverified int
	unverified    int
	throttled     map[string]*throttledEgressEvent
	restores      []time.Time
	contestedAt   time.Time
	scopeWarnedAt time.Time
	scopeFailures int
}

type throttledEgressEvent struct {
	ev      api.EgressFirewallEvent
	last    time.Time
	pending int
}

func newEgressChecker(update func() ([]api.EgressRepair, error), report func(api.EgressFirewallEvent)) *egressChecker {
	return &egressChecker{
		update:        update,
		report:        report,
		now:           time.Now,
		attempts:      execEgressRepairAttempts,
		delay:         execEgressRepairDelay,
		maxUnverified: execEgressMaxUnverified,
		throttled:     map[string]*throttledEgressEvent{},
	}
}

// check runs one check and reports what it put right. When the firewall
// was found changed and cannot be put back, it retries up to attempts
// times, delay apart, then reports it lost and returns false. When the
// rules cannot be listed, it reports that and returns false once
// maxUnverified checks in a row could not list them. A failure to apply a
// new scope to an intact chain leaves the previous scope's rules in force
// and is only logged, at most once per execEgressAlertEvery.
func (c *egressChecker) check(ctx context.Context) bool {
	c.flush()
	for attempt := 1; ; attempt++ {
		repairs, err := c.update()
		c.record(repairs)
		switch {
		case err == nil:
			c.unverified = 0
			c.scopeFailures = 0
			return true
		case errors.Is(err, api.ErrEgressUnconfined):
			if attempt >= c.attempts {
				c.report(api.EgressFirewallEvent{Kind: api.EgressLost, Count: 1, Err: err})
				return false
			}
			select {
			case <-ctx.Done():
				return true
			case <-time.After(c.delay):
			}
		case errors.Is(err, api.ErrEgressUnverified):
			c.unverified++
			if c.unverified >= c.maxUnverified {
				c.report(api.EgressFirewallEvent{Kind: api.EgressLost, Count: 1, Err: err})
				return false
			}
			c.emit(api.EgressFirewallEvent{Kind: api.EgressUnverified, Err: err})
			return true
		default:
			c.unverified = 0
			c.scopeFailures++
			if now := c.now(); now.Sub(c.scopeWarnedAt) >= execEgressAlertEvery {
				slog.Warn("applying the new scope to executor egress rules failed; the chain keeps the previous scope's rules", "failures", c.scopeFailures, "err", err)
				c.scopeWarnedAt = now
				c.scopeFailures = 0
			}
			return true
		}
	}
}

// record reports repairs, one event per kind, and raises the contested
// alert when the firewall keeps needing to be restored.
func (c *egressChecker) record(repairs []api.EgressRepair) {
	byKind := map[string][]string{}
	var kinds []string
	for _, r := range repairs {
		if _, ok := byKind[r.Kind]; !ok {
			kinds = append(kinds, r.Kind)
		}
		byKind[r.Kind] = append(byKind[r.Kind], r.Detail)
	}
	for _, k := range kinds {
		c.emit(api.EgressFirewallEvent{Kind: k, Details: byKind[k]})
	}
	if len(byKind[api.EgressRestored]) == 0 {
		return
	}
	now := c.now()
	c.restores = append(slices.DeleteFunc(c.restores, func(t time.Time) bool { return now.Sub(t) >= execEgressAlertEvery }), now)
	if len(c.restores) >= execEgressContested && now.Sub(c.contestedAt) >= execEgressAlertEvery {
		c.contestedAt = now
		c.report(api.EgressFirewallEvent{Kind: api.EgressContested, Details: byKind[api.EgressRestored], Count: len(c.restores)})
	}
}

// emit reports ev unless an event of the same kind and details was
// reported within execEgressAlertEvery, in which case flush reports it
// later with a count.
func (c *egressChecker) emit(ev api.EgressFirewallEvent) {
	key := ev.Kind + "\x00" + strings.Join(ev.Details, "\x00")
	now := c.now()
	t := c.throttled[key]
	if t != nil && now.Sub(t.last) < execEgressAlertEvery {
		t.pending++
		t.ev = ev
		return
	}
	ev.Count = 1
	c.report(ev)
	c.throttled[key] = &throttledEgressEvent{ev: ev, last: now}
}

// flush reports the events held back for longer than execEgressAlertEvery,
// and forgets those with nothing held back.
func (c *egressChecker) flush() {
	now := c.now()
	for key, t := range c.throttled {
		if now.Sub(t.last) < execEgressAlertEvery {
			continue
		}
		if t.pending == 0 {
			delete(c.throttled, key)
			continue
		}
		ev := t.ev
		ev.Count = t.pending
		c.report(ev)
		t.last, t.pending = now, 0
	}
}

// durationEnv reads a duration such as 5m from name, def when unset.
func durationEnv(name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Second {
		return 0, fmt.Errorf("%s=%q is not a duration of at least 1s", name, v)
	}
	return d, nil
}

func approvalTimeoutEnv() (time.Duration, error) {
	d, err := durationEnv("ARTEX_APPROVAL_TIMEOUT", api.DefaultApprovalTimeout)
	if err == nil && d > api.MaxApprovalTimeout {
		return 0, fmt.Errorf("ARTEX_APPROVAL_TIMEOUT=%q is longer than a tool call can wait for approval: set it to 1h or less", os.Getenv("ARTEX_APPROVAL_TIMEOUT"))
	}
	return d, err
}
