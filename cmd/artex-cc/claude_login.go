package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/httpserver"
)

// claudeLoginOption chooses where web UI sign-ins run: a runner in this
// process, or in a container, where no browser can reach claude's loopback
// callback, the claude-login sidecar that shares the data directory. stop ends
// a local sign-in.
func claudeLoginOption(dataDir, claudeBin string, accounts *api.ClaudeAccounts, getenv func(string) string) (opt api.Option, stop func(), err error) {
	stop = func() {}
	if getenv("ARTEX_CLAUDE_LOGIN_URL") != "" {
		slog.Warn("ARTEX_CLAUDE_LOGIN_URL is no longer used: serve reaches the claude-login service through the data directory")
	}
	switch {
	case runtime.GOOS == "windows":
		return api.WithClaudeLoginUnavailable(api.ClaudeLoginUnsupported), stop, nil
	case getenv("ARTEX_CONTAINER") == "1":
		token, err := api.ClaudeLoginToken(dataDir)
		if err != nil {
			return nil, stop, err
		}
		return api.WithClaudeLogins(api.NewClaudeLoginClient(filepath.Join(dataDir, api.ClaudeLoginSocketFile), token), api.ClaudeLoginSidecar), stop, nil
	}
	if claudeBin == "" {
		claudeBin = "claude"
	}
	r := api.NewClaudeLoginRunner(accounts, claudeBin, false)
	return api.WithClaudeLogins(r, api.ClaudeLoginLocal), r.Close, nil
}

func cmdClaudeLoginServer(args []string) {
	os.Exit(runClaudeLoginServer(args, os.Getenv, os.Stderr))
}

// runClaudeLoginServer is the claude-login sidecar: it runs web UI sign-ins
// for a serve in another container, which reaches it over a socket in the
// data directory both share, and relays the browser's callback to claude.
func runClaudeLoginServer(args []string, getenv func(string) string, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-login-server", flag.ContinueOnError)
	f := addClaudeAccountFlags(fs, true)
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument: %s\n", fs.Arg(0))
		return 2
	}
	accounts, err := f.open(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	token, err := api.ClaudeLoginToken(*f.dataDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	socket := filepath.Join(*f.dataDir, api.ClaudeLoginSocketFile)
	ln, err := listenOwnerOnly(socket)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	runner := api.NewClaudeLoginRunner(accounts, f.bin(getenv), true)
	srv := httpserver.New("", api.ClaudeLoginHandler(runner, token))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	slog.Info("claude-login serving", "socket", socket)
	code := 0
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, err)
			code = 1
		}
	case <-ctx.Done():
	}
	runner.Close()
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sdCancel()
	srv.Shutdown(sdCtx) //nolint:errcheck
	return code
}

// listenOwnerOnly listens on a Unix socket only its owner can connect to. A
// server that was killed leaves its socket behind.
func listenOwnerOnly(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close() //nolint:errcheck
		return nil, err
	}
	return ln, nil
}
