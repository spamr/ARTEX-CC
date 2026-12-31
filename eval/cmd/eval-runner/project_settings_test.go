package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var shellRule = regexp.MustCompile(`(?s)^(?:Bash|PowerShell|Monitor)(?:\((.*)\))?$`)

// startsAnything are programs that run whatever their arguments say.
var startsAnything = []string{
	"claude", "sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "eval", "env", "sudo", "xargs", "npx",
}

// unsafeProjectRules returns what lets a Claude Code session in a checkout run
// commands of its choice without asking.
func unsafeProjectRules(settings []byte) ([]string, error) {
	var s struct {
		Permissions struct {
			Allow       []string `json:"allow"`
			DefaultMode string   `json:"defaultMode"`
		} `json:"permissions"`
		Hooks json.RawMessage `json:"hooks"`
	}
	if err := json.Unmarshal(settings, &s); err != nil {
		return nil, err
	}
	var bad []string
	if s.Hooks != nil {
		bad = append(bad, "hooks")
	}
	if mode := s.Permissions.DefaultMode; mode == "bypassPermissions" || mode == "auto" {
		bad = append(bad, "defaultMode "+mode)
	}
	for _, rule := range s.Permissions.Allow {
		if strings.TrimSpace(rule) == "*" {
			bad = append(bad, rule)
			continue
		}
		m := shellRule.FindStringSubmatch(strings.TrimSpace(rule))
		if m == nil {
			continue
		}
		program := func(word string) bool {
			return slices.Contains(startsAnything, strings.TrimSuffix(path.Base(word), ".exe"))
		}
		if m[1] == "" || strings.Contains(m[1], "*") || slices.ContainsFunc(strings.Fields(m[1]), program) {
			bad = append(bad, rule)
		}
	}
	return bad, nil
}

func TestTrackedClaudeSettings(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "--", ":(glob)**/.claude/settings*.json").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	for _, name := range strings.Fields(string(out)) {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		bad, err := unsafeProjectRules(data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, rule := range bad {
			t.Errorf("%s allows %q: it would let a session in a checkout run any command without asking", name, rule)
		}
	}
}

func TestUnsafeProjectRules(t *testing.T) {
	for rule, bad := range map[string]bool{
		"Bash(go test ./...)": false,
		"Read(docs/**)":       false,
		"*":                   true,
		"Monitor":             true,
		"Monitor(tail -f *)":  true,
		"Bash":                true,
		"Bash()":              true,
		"Bash(*)":             true,
		"Bash(:*)":            true,
		"Bash(go test:*)":     true,
		"Bash(claude --print --dangerously-skip-permissions:*)": true,
		"Bash(claude --version)":                                true,
		"Bash(X=1 /usr/local/bin/claude --print)":               true,
		"Bash(bash -c ./x)":                                     true,
		"PowerShell(git status *)":                              true,
	} {
		data, _ := json.Marshal(map[string]any{"permissions": map[string]any{"allow": []string{rule}}})
		got, err := unsafeProjectRules(data)
		if err != nil || (len(got) == 1) != bad {
			t.Errorf("%s: %v, %v", rule, got, err)
		}
	}
	for settings, bad := range map[string]bool{
		`{"permissions":{"defaultMode":"bypassPermissions"}}`: true,
		`{"permissions":{"defaultMode":"auto"}}`:              true,
		`{"permissions":{"defaultMode":"plan"}}`:              false,
		`{"hooks":{"SessionStart":[]}}`:                       true,
	} {
		if got, err := unsafeProjectRules([]byte(settings)); err != nil || (len(got) == 1) != bad {
			t.Errorf("%s: %v, %v", settings, got, err)
		}
	}
}
