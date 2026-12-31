package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

// serve has to hold an engagement an agent switches to to the scope of the one
// it started with.
func TestServeSetsScopeCeiling(t *testing.T) {
	if args := strings.Fields(os.Getenv("ARTEX_TEST_CEILING_ARGS")); len(args) > 0 {
		if args[0] == "init" {
			cmdInit(args[1:])
		} else {
			cmdServe(args[1:])
		}
		os.Exit(0)
	}
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	command := func(args string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeSetsScopeCeiling$")
		cmd.Env = append(os.Environ(), "ARTEX_PG="+dsn, "ARTEX_TEST_CEILING_ARGS="+args+" --data "+dir)
		return cmd
	}
	if out, err := command("init --goal ceiling").CombinedOutput(); err != nil {
		t.Fatalf("init: %v: %s", err, out)
	}
	cfg, err := config.LoadEngagement(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := s.AddTaskScope(ctx, cfg.TaskID, "root_domain", "client.example", "", "manual"); err != nil {
		t.Fatal(err)
	}

	serve := command("serve --stdio --no-plugins")
	var stderr strings.Builder
	serve.Stderr = &stderr
	in, err := serve.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := serve.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = serve.Wait()
		if t.Failed() {
			t.Log(stderr.String())
		}
	})
	lines := bufio.NewReader(out)
	rpc := func(method string, params map[string]any) string {
		t.Helper()
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		if _, err := in.Write(append(msg, '\n')); err != nil {
			t.Fatal(err)
		}
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			var res struct {
				ID     int `json:"id"`
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			if json.Unmarshal(line, &res) == nil && res.ID == 1 {
				if len(res.Result.Content) == 0 {
					return string(line)
				}
				return res.Result.Content[0].Text
			}
		}
	}
	call := func(name string, args map[string]any) string {
		t.Helper()
		return rpc("tools/call", map[string]any{"name": name, "arguments": args})
	}
	rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	var created struct {
		TaskID int64 `json:"task_id"`
	}
	if text := call("create_engagement", map[string]any{"goal": "other"}); json.Unmarshal([]byte(text), &created) != nil || created.TaskID == 0 {
		t.Fatalf("create_engagement: %s", text)
	}
	if text := call("switch_engagement", map[string]any{"task_id": created.TaskID}); !strings.Contains(text, "switched to engagement") {
		t.Fatalf("switch_engagement: %s", text)
	}
	for host, want := range map[string]string{"www.client.example": `"in_scope":true`, "other.example": `"in_scope":false`} {
		if text := strings.ReplaceAll(call("check_scope", map[string]any{"target": host}), " ", ""); !strings.Contains(text, want) {
			t.Errorf("check_scope %s after a switch: %s, want %s", host, text, want)
		}
	}
	want := fmt.Sprintf("what add_task_scope adds to engagement %d cannot be approved there", created.TaskID)
	if text := call("capture_command_output", map[string]any{"command": "curl -s http://127.0.0.9:1/"}); !strings.Contains(text, want) {
		t.Errorf("capture_command_output after a switch: %s, want %s", text, want)
	}
}
