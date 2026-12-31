package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

// cmdHook runs the runner's Claude Code hooks. pre-tool-use passes a
// PreToolUse event to the server and blocks the call, with exit code 2, when
// the server denies it or cannot be asked.
func cmdHook(args []string) {
	if len(args) == 0 || args[0] != "pre-tool-use" {
		fmt.Fprintln(os.Stderr, "usage: artex-cc hook pre-tool-use --url URL --token-file FILE")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("hook pre-tool-use", flag.ExitOnError)
	hookURL := fs.String("url", "", "the server's /runner/pretooluse endpoint")
	tokenFile := fs.String("token-file", "", "file holding the conversation's hook token")
	fs.Parse(args[1:])
	os.Exit(runPreToolUseHook(os.Stdin, os.Stderr, *hookURL, *tokenFile))
}

func runPreToolUseHook(stdin io.Reader, stderr io.Writer, hookURL, tokenFile string) int {
	var ev struct {
		ToolName  string          `json:"tool_name"`
		ToolInput json.RawMessage `json:"tool_input"`
		Cwd       string          `json:"cwd"`
	}
	// The event holds more than the call, so its own bound is wider.
	event, err := io.ReadAll(io.LimitReader(stdin, 4*api.MaxHookCall+1))
	if len(event) > 4*api.MaxHookCall {
		fmt.Fprintln(stderr, "Blocked: ARTEX could not check this call:", api.HookCallTooLarge)
		return 2
	}
	if err == nil {
		err = json.Unmarshal(event, &ev)
	}
	if err != nil || ev.ToolName == "" {
		fmt.Fprintln(stderr, "Blocked: the ARTEX hook could not read this tool call, as when its input nests too deeply. This is not a scope decision. Trying again does not help: send only the arguments in the tool's schema, or stop and tell the operator.")
		return 2
	}
	decision, reason, err := askHook(hookURL, tokenFile, ev.ToolName, ev.Cwd, ev.ToolInput)
	if err != nil {
		fmt.Fprintf(stderr, "Blocked: ARTEX could not check this %s call: %v\n", ev.ToolName, err)
		return 2
	}
	if decision != "allow" {
		if reason == "" {
			reason = "Blocked: the ARTEX server gave no decision on this " + ev.ToolName + " call. " + tryAgainLater
		}
		fmt.Fprintln(stderr, reason)
		return 2
	}
	return 0
}

const (
	tellOperator  = "This is a server problem, not a scope decision. Trying again does not help: stop and tell the operator."
	tryAgainLater = "This is a server problem, not a scope decision. Try again shortly; if it fails again, stop and tell the operator."
)

// hookDeadline is a variable so tests need not wait it out.
var hookDeadline = api.HookDeadline

func askHook(hookURL, tokenFile, tool, cwd string, input json.RawMessage) (string, string, error) {
	token, err := os.ReadFile(tokenFile) //nolint:gosec // the runner names its own token file
	if err != nil {
		return "", "", fmt.Errorf("the hook could not read its token (%w). %s", err, tellOperator)
	}
	body, _ := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "cwd": cwd})
	if len(body) > api.MaxHookCall {
		return "", "", errors.New(api.HookCallTooLarge)
	}
	req, err := http.NewRequest(http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return "", "", fmt.Errorf("%w. %s", err, tellOperator)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Artex-Runner-Token", strings.TrimSpace(string(token)))
	resp, err := (&http.Client{Timeout: hookDeadline}).Do(req)
	if timeout := net.Error(nil); errors.As(err, &timeout) && timeout.Timeout() {
		return "", "", fmt.Errorf("the server did not answer within %v. %s", hookDeadline, tellOperator)
	}
	if err != nil {
		return "", "", fmt.Errorf("the server cannot be reached (%w). %s", err, tryAgainLater)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var out struct {
			Error string `json:"error"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil || out.Error == "" {
			return "", "", fmt.Errorf("the server answered %s. %s", resp.Status, tellOperator)
		}
		return "", "", errors.New(out.Error)
	}
	var out struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", fmt.Errorf("the server's answer could not be read (%w). %s", err, tryAgainLater)
	}
	return out.Decision, out.Reason, nil
}
