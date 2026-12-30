package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type heldCall struct {
	id   string
	ws   string
	done chan hookDecision
}

// hold makes a Bash call in a new conversation, after setup has filled its
// workspace, and waits until it is held for approval.
func (h *hookHarness) hold(t *testing.T, cmd string, setup func(ws string)) heldCall {
	t.Helper()
	return h.holdTool(t, "Bash", cmd, setup)
}

func (h *hookHarness) holdTool(t *testing.T, tool, cmd string, setup func(ws string)) heldCall {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	h.r.shell = ShellConfig{Enabled: true, Capture: true}
	rules := []InterceptRule{{ID: "r1", Pattern: tool, Scope: "tool_name", Action: "ask", Enabled: true}}
	if err := h.a.files.WriteJSON(interceptRulesPath, rules); err != nil {
		t.Fatal(err)
	}
	conv, err := h.a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(h.r.dataDir, chatWorkspacesDir, conv.ID)
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if ws, err = filepath.EvalSymlinks(ws); err != nil {
		t.Fatal(err)
	}
	setup(ws)
	c := heldCall{ws: ws, done: make(chan hookDecision, 1)}
	in, _ := json.Marshal(map[string]any{"tool_name": tool, "tool_input": map[string]string{"command": strings.ReplaceAll(cmd, "$WS", ws)}})
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(string(in)))
		req.Header.Set(scopeTokenHdr, h.r.HookToken(conv.ID))
		rec := httptest.NewRecorder()
		h.a.RunnerHookHandler().ServeHTTP(rec, req)
		var d hookDecision
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		c.done <- d
	}()
	waitFor(t, func() bool {
		select {
		case d := <-c.done:
			t.Fatalf("%s: not held: %+v", cmd, d)
		default:
		}
		list, _ := h.a.loadApprovals()
		for _, ap := range list {
			if ap.ConversationID == conv.ID {
				c.id = ap.ID
			}
		}
		return c.id != ""
	})
	return c
}

func (h *hookHarness) approval(t *testing.T, id string) Approval {
	t.Helper()
	list, err := h.a.loadApprovals()
	if err != nil {
		t.Fatal(err)
	}
	return list[slices.IndexFunc(list, func(ap Approval) bool { return ap.ID == id })]
}

func (h *hookHarness) approve(t *testing.T, c heldCall) (hookDecision, Approval) {
	t.Helper()
	srv := httptest.NewServer(h.a.Handler())
	defer srv.Close()
	code, body := agentsDo(t, srv, "POST", "/api/approvals/"+c.id+"/decide", `{"action":"approve"}`)
	var answered Approval
	if err := json.Unmarshal(body, &answered); err != nil || code != 200 {
		t.Fatalf("decide: %d %s", code, body)
	}
	if ap := h.approval(t, c.id); ap.Status != answered.Status {
		t.Errorf("the decision answered %s, the record says %s", answered.Status, ap.Status)
	}
	return <-c.done, answered
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil { //nolint:gosec // a script the tests run
		t.Fatal(err)
	}
}

func must(t *testing.T, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestApprovalCoversFileContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks and Unix paths")
	}
	const ok = "echo ok\n"
	scan := func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), ok) }
	inSub := func(t *testing.T, ws string) {
		must(t, os.Mkdir(filepath.Join(ws, "sub"), 0o700))
		put(t, filepath.Join(ws, "sub", "scan.sh"), ok)
	}
	kubeconfig := func(t *testing.T, ws string) {
		scan(t, ws)
		put(t, filepath.Join(ws, "kc"), "users: [{name: u, user: {exec: {command: bash, args: [-c, sh ./scan.sh]}}}]\n")
	}
	for _, c := range []struct {
		name, cmd string
		setup     func(t *testing.T, ws string)
		change    func(t *testing.T, ws string)
		changed   string
	}{
		{"unchanged", "bash scan.sh", scan, func(*testing.T, string) {}, ""},
		{"other file", "bash scan.sh", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "notes.txt"), "x") }, ""},
		{"rewritten", "bash scan.sh", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo no\n") }, "scan.sh"},
		{"by path", "./scan.sh", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo no\n") }, "scan.sh"},
		{"nested", "bash -c 'sh scan.sh'", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo no\n") }, "scan.sh"},
		{"standard input", "cat scan.sh | sh", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo no\n") }, "scan.sh"},
		{"changed and restored", "bash scan.sh", scan, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "scan.sh"), "echo no\n")
			put(t, filepath.Join(ws, "scan.sh"), ok)
		}, ""},
		{"replaced by rename", "bash scan.sh", scan, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "new"), "echo no\n")
			must(t, os.Rename(filepath.Join(ws, "new"), filepath.Join(ws, "scan.sh")))
		}, "scan.sh"},
		{"through a hard link", "bash scan.sh", func(t *testing.T, ws string) {
			scan(t, ws)
			must(t, os.Link(filepath.Join(ws, "scan.sh"), filepath.Join(ws, "twin")))
		}, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "twin"), "echo no\n") }, "scan.sh"},
		{"symlink swapped", "bash scan.sh", func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "a"), ok)
			put(t, filepath.Join(ws, "b"), "echo no\n")
			must(t, os.Symlink("a", filepath.Join(ws, "scan.sh")))
		}, func(t *testing.T, ws string) {
			must(t, os.Remove(filepath.Join(ws, "scan.sh")), os.Symlink("b", filepath.Join(ws, "scan.sh")))
		}, "scan.sh"},
		{"link to a system file swapped", "bash profile", func(t *testing.T, ws string) {
			if _, err := os.Stat("/etc/profile"); err != nil || os.Geteuid() == 0 {
				t.Skip("needs /etc/profile and a user who cannot write it")
			}
			must(t, os.Symlink("/etc/profile", filepath.Join(ws, "profile")))
		}, func(t *testing.T, ws string) {
			must(t, os.Remove(filepath.Join(ws, "profile")))
			put(t, filepath.Join(ws, "profile"), "echo no\n")
		}, "profile"},
		{"removed", "bash scan.sh", scan, func(t *testing.T, ws string) { must(t, os.Remove(filepath.Join(ws, "scan.sh"))) }, "scan.sh"},
		{"grown past the limit", "bash scan.sh", scan, func(t *testing.T, ws string) { must(t, os.Truncate(filepath.Join(ws, "scan.sh"), 1<<40)) }, "scan.sh"},
		{"replaced by a FIFO", "bash scan.sh", scan, func(t *testing.T, ws string) {
			must(t, os.Remove(filepath.Join(ws, "scan.sh")))
			mkfifo(t, filepath.Join(ws, "scan.sh"))
		}, "scan.sh"},
		{"replaced by a device", "bash scan.sh", scan, func(t *testing.T, ws string) {
			must(t, os.Remove(filepath.Join(ws, "scan.sh")), os.Symlink("/dev/zero", filepath.Join(ws, "scan.sh")))
		}, "scan.sh"},
		{"small binary", "./tool", func(t *testing.T, ws string) { put(t, filepath.Join(ws, "tool"), "\x7fELF\x00a") }, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "tool"), "\x7fELF\x00b")
		}, "tool"},
		{"large binary replaced by a script", "./tool", func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "tool"), "\x7fELF"+strings.Repeat("\x00", 2<<20))
		}, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "tool"), "echo no\n") }, "tool"},
		{"new wildcard match", "bash s*.sh", scan, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "a.sh"), ok)
			put(t, filepath.Join(ws, "s.sh"), "echo no\n")
		}, "s*.sh"},
		{"ssh config", "ssh -F cfg in.htb", func(t *testing.T, ws string) { put(t, filepath.Join(ws, "cfg"), "Host in.htb\n") }, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "cfg"), "Host in.htb\n  ProxyCommand touch x\n")
		}, "cfg"},
		{"grown past the limit from missing", "ssh -F cfg in.htb", func(*testing.T, string) {}, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "cfg"), strings.Repeat("#\n", maxConfigFileSize))
		}, "cfg"},
		{"new dotfile beside a wildcard", "bash s*.sh; bash ./*.sh", scan, func(t *testing.T, ws string) { put(t, filepath.Join(ws, ".s.sh"), "echo no\n") }, ""},
		{"new match of a wildcard with a dot", "bash .s*.sh", func(t *testing.T, ws string) { put(t, filepath.Join(ws, ".scan.sh"), ok) }, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, ".s.sh"), "echo no\n")
		}, ".s*.sh"},
		{"where a cd leads", "cd sub && bash scan.sh", inSub, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "sub", "scan.sh"), "echo no\n") }, "sub/scan.sh"},
		{"appears where a cd leads", "cd sub && bash scan.sh", func(t *testing.T, ws string) {
			scan(t, ws)
			must(t, os.Mkdir(filepath.Join(ws, "sub"), 0o700))
		}, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "sub", "scan.sh"), "echo no\n") }, "sub/scan.sh"},
		{"appears where the command starts", "bash scan.sh; cd sub", inSub, scan, "scan.sh"},
		{"new wildcard match where a cd leads", "cd sub && bash s*.sh", inSub, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "sub", "s.sh"), "echo no\n") }, "sub/s*.sh"},
		{"script a config file runs", "kubectl --kubeconfig kc get pods", kubeconfig, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo no\n") }, "scan.sh"},
		{"ssh Include that matches more", "ssh -F cfg in.htb", func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "cfg"), "Include "+ws+"/*.conf\n")
		}, func(t *testing.T, ws string) { put(t, filepath.Join(ws, "a.conf"), "ProxyCommand touch x\n") }, "*.conf"},
		{"default ssh config that appears", "ssh in.htb", func(*testing.T, string) {}, func(t *testing.T, ws string) {
			must(t, os.Mkdir(filepath.Join(ws, ".ssh"), 0o700))
			put(t, filepath.Join(ws, ".ssh", "config"), "ProxyCommand touch x\n")
		}, ".ssh/config"},
		{"default kubeconfig that appears", "kubectl get pods", func(*testing.T, string) {}, func(t *testing.T, ws string) {
			must(t, os.Mkdir(filepath.Join(ws, ".kube"), 0o700))
			put(t, filepath.Join(ws, ".kube", "config"), "{}\n")
		}, ".kube/config"},
		{"ssh config that appears", "ssh -F cfg in.htb", func(*testing.T, string) {}, func(t *testing.T, ws string) {
			put(t, filepath.Join(ws, "cfg"), "Host in.htb\n  ProxyCommand touch x\n")
		}, "cfg"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHookHarness(t)
			h.a.store.(*mockStore).inScope = []string{"in.htb"}
			call := h.hold(t, c.cmd, func(ws string) { c.setup(t, ws) })
			c.change(t, call.ws)
			d, ap := h.approve(t, call)
			if c.changed == "" {
				if d.Decision != "allow" || ap.Status != "approved" {
					t.Errorf("got %+v, %s", d, ap.Status)
				}
				return
			}
			if d.Decision != "deny" || !strings.Contains(d.Reason, filepath.Join(call.ws, c.changed)+" changed while it waited") {
				t.Errorf("got %+v", d)
			}
			if ap.Status != "changed" {
				t.Errorf("the approval of a refused call ends as %s", ap.Status)
			}
		})
	}
}

func TestApprovalSaysWhenOtherFilesMayRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs Unix paths")
	}
	const writes, lost, path = "The command writes", "The check could not tell", "The command sets PATH"
	for cmd, want := range map[string][]string{
		"bash scan.sh":                                               nil,
		"bash scan.sh > out.txt 2>&1":                                nil,
		"sed -n 1p scan.sh; bash scan.sh":                            nil,
		"sed -i s/a/b/ hosts.txt; bash scan.sh":                      nil,
		"mv a.txt bak/; bash scan.sh":                                nil,
		"mv a.txt bak/; bash sub/scan.sh":                            nil,
		"find . -name '*.txt'; bash scan.sh":                         nil,
		"echo hi > \"$OUT\"; bash scan.sh":                           {writes},
		"rm -rf sub; mv new sub; bash sub/scan.sh":                   {writes},
		"rm -rf sub; cp -r new sub; bash sub/scan.sh":                {writes},
		"rsync -a new/ sub/; bash sub/scan.sh":                       {writes},
		"ln -sfn new sub; bash sub/scan.sh":                          {writes},
		"tar xf a.tar; bash scan.sh":                                 {writes},
		"find . -name '*.sh' -exec sed -i s/a/b/ {} +; bash scan.sh": {writes},
		"find . -name '*.tmp' -delete; bash scan.sh":                 {writes},
		"cd $WS && bash scan.sh":                                     nil,
		"cd sub && bash scan.sh":                                     nil,
		"bash -c 'cd sub; sh scan.sh'":                               nil,
		"pushd sub; bash scan.sh":                                    nil,
		"cd new; bash scan.sh":                                       {lost},
		"cd new; bash $WS/scan.sh":                                   nil,
		"cd new; tar xf a.tar; bash scan.sh":                         {writes, lost},
		"env A=1 nmap -sC -iL hosts.txt":                             nil,
		"HOME=$WS/sub; bash scan.sh":                                 nil,
		"PATH=$WS/sub:$PATH; nmap -iL hosts.txt":                     {path},
		"echo hi; cd sub":                                            nil,
	} {
		h := newHookHarness(t)
		h.a.store.(*mockStore).inScope = []string{"in.htb"}
		call := h.hold(t, cmd, func(ws string) {
			must(t, os.Mkdir(filepath.Join(ws, "sub"), 0o700))
			put(t, filepath.Join(ws, "scan.sh"), "echo ok\n")
			put(t, filepath.Join(ws, "hosts.txt"), "in.htb\n")
			put(t, filepath.Join(ws, "sub", "scan.sh"), "echo no\n")
		})
		ap := h.approval(t, call.id)
		if !slices.EqualFunc(ap.Notes, want, strings.HasPrefix) {
			t.Errorf("%s: notes = %q, want %q", cmd, ap.Notes, want)
		}
		if (strings.Contains(cmd, "scan.sh") || strings.Contains(cmd, "hosts.txt")) && len(ap.Files) == 0 {
			t.Errorf("%s: no files listed", cmd)
		}
		if d, _ := h.approve(t, call); d.Decision != "allow" {
			t.Errorf("%s: %+v", cmd, d)
		}
	}
}

func TestApprovalNamesScriptsTheGateDoesNotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs Unix paths")
	}
	for cmd, want := range map[string][]string{
		"awk -f prog.awk in.txt":            {"awk prog.awk"},
		"/usr/bin/gawk --file=prog.awk x":   {"gawk prog.awk"},
		"gawk --fil prog.awk x":             {"gawk prog.awk"},
		"awk -fprog.awk in.txt":             {"awk prog.awk"},
		"awk -F: '{print $1}' in.txt":       nil,
		"sed -f x.sed in.txt":               {"sed x.sed"},
		"sed -nf x.sed in.txt":              {"sed x.sed"},
		"sed -n 1p in.txt":                  nil,
		"sed 's/a/-f/' in.txt":              nil,
		"lua x.lua a b":                     {"lua x.lua"},
		"lua -e 'print(1)'":                 nil,
		"Rscript -e 'x' y.R":                {"Rscript y.R"},
		"vim -es -S x.vim":                  {"vim x.vim"},
		"make -Cf sub":                      nil,
		"make -sf x.mk":                     {"make x.mk"},
		"echo a; sh -c 'awk -f prog.awk x'": {"awk prog.awk"},
		"awk -f a.awk; awk -f a.awk; lua b": {"awk a.awk", "lua b"},
		"bash scan.sh; awk -f prog.awk x":   {"awk prog.awk"},
		"ls -f":                             nil,
	} {
		h := newHookHarness(t)
		call := h.hold(t, cmd, func(ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo ok\n") })
		ap := h.approval(t, call.id)
		if !slices.Equal(ap.Unread, want) {
			t.Errorf("%s: %q, want %q", cmd, ap.Unread, want)
		}
		if ap.Dir != call.ws {
			t.Errorf("%s: directory %q, want %q", cmd, ap.Dir, call.ws)
		}
		// The event follows the approval's record.
		var events []ChatEvent
		i := -1
		waitFor(t, func() bool {
			events, _ = h.a.chat.Events(ap.ConversationID, 0)
			i = slices.IndexFunc(events, func(e ChatEvent) bool { return e.Kind == ChatKindApproval })
			return i >= 0
		})
		if !slices.Equal(events[i].Approval.Unread, want) || events[i].Approval.Dir != call.ws {
			t.Errorf("%s: the conversation does not say it", cmd)
		}
		h.approve(t, call)
	}
}

func TestApprovalSaysWhenACdMadeSeveralOfOneName(t *testing.T) {
	for cmd, want := range map[string]bool{
		"cd sub && bash scan.sh":         true,
		"bash scan.sh":                   false,
		"bash scan.sh; bash sub/scan.sh": false,
		"cd sub && bash only.sh":         false,
	} {
		h := newHookHarness(t)
		call := h.hold(t, cmd, func(ws string) {
			must(t, os.Mkdir(filepath.Join(ws, "sub"), 0o700))
			put(t, filepath.Join(ws, "scan.sh"), "echo ok\n")
			put(t, filepath.Join(ws, "sub", "scan.sh"), "echo no\n")
			put(t, filepath.Join(ws, "sub", "only.sh"), "echo ok\n")
		})
		if ap := h.approval(t, call.id); ap.SameName != want || len(ap.Files) == 0 {
			t.Errorf("%s: %v for %+v, want %v", cmd, ap.SameName, ap.Files, want)
		}
		h.approve(t, call)
	}
}

func TestUntilDone(t *testing.T) {
	if out, err := untilDone(t.Context(), func() []string { panic("boom") }); err == nil {
		t.Errorf("a panic gives %q and no error", out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	stuck := make(chan struct{})
	defer close(stuck)
	if _, err := untilDone(ctx, func() []string { <-stuck; return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a read that hangs gives %v", err)
	}
}

func TestChatEventCarriesTheFiles(t *testing.T) {
	h := newHookHarness(t)
	call := h.hold(t, "cd sub; bash scan.sh; rm x > \"$OUT\"", func(ws string) {
		must(t, os.Mkdir(filepath.Join(ws, "sub"), 0o700))
		put(t, filepath.Join(ws, "scan.sh"), "echo ok\n")
		put(t, filepath.Join(ws, "sub", "scan.sh"), "echo ok\n")
	})
	ap := h.approval(t, call.id)
	var got *ChatApproval
	waitFor(t, func() bool {
		events, _ := h.a.chat.Events(ap.ConversationID, 0)
		for _, ev := range events {
			if ev.Kind == ChatKindApproval {
				got = ev.Approval
			}
		}
		return got != nil
	})
	if len(got.Files) != 2 || !got.SameName || got.Files[0].SHA256 == "" || !slices.Equal(got.Files, ap.Files) || len(got.Notes) != 1 || !slices.Equal(got.Notes, ap.Notes) {
		t.Errorf("chat event = %+v, approval = %+v", got, ap)
	}
}

func TestApprovalRefusedWhenTheFilesTakeTooLong(t *testing.T) {
	h := newHookHarness(t)
	call := h.hold(t, "bash scan.sh", func(ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo ok\n") })
	defer func(d time.Duration) { gateTimeout = d }(gateTimeout)
	gateTimeout = 0
	d, ap := h.approve(t, call)
	if d.Decision != "deny" || !strings.Contains(d.Reason, "took longer than") || ap.Status != "unchecked" {
		t.Errorf("got %+v, %s", d, ap.Status)
	}
}

// The wait can see the decision first when the call's process or hook ends at
// the same moment, so each case runs often enough to meet both orders.
func TestApprovalOfACallThatIsGone(t *testing.T) {
	for _, end := range []string{"process", "hook"} {
		for range 20 {
			h := newHookHarness(t)
			conv, err := h.a.chat.Create(CreateConversationRequest{})
			must(t, err)
			rc := &runningConv{done: make(chan struct{})}
			h.r.mu.Lock()
			h.r.processes[conv.ID] = rc
			h.r.mu.Unlock()
			ctx, cancel := context.WithCancel(t.Context())
			got := make(chan hookDecision, 1)
			interceptMu.Lock()
			go func() {
				d, _ := h.a.awaitApproval(ctx, h.r, toolCall{Conversation: conv.ID, ToolName: "Bash"}, &InterceptRule{ID: "r1"}, nil, heldFiles{})
				got <- d
			}()
			var id string
			waitFor(t, func() bool {
				h.a.approvals.mu.Lock()
				defer h.a.approvals.mu.Unlock()
				for id = range h.a.approvals.calls {
				}
				return id != ""
			})
			h.a.approvals.notify(id, "approved")
			want := "expired"
			if end == "process" {
				close(rc.done)
			} else {
				cancel()
				want = "unknown"
			}
			interceptMu.Unlock()
			d := <-got
			cancel()
			h.r.mu.Lock()
			delete(h.r.processes, conv.ID)
			h.r.mu.Unlock()
			if ap := h.approval(t, id); d.Decision != "deny" || ap.Status != want {
				t.Fatalf("%s gone: %+v, %s, want %s", end, d, ap.Status, want)
			}
		}
	}
}

func TestApprovalCoversCapturedCommand(t *testing.T) {
	h := newHookHarness(t)
	call := h.holdTool(t, captureTool, "bash $WS/scan.sh", func(ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo ok\n") })
	put(t, filepath.Join(call.ws, "scan.sh"), "echo no\n")
	if d, ap := h.approve(t, call); d.Decision != "deny" || ap.Status != "changed" {
		t.Errorf("got %+v, %s", d, ap.Status)
	}
}

func TestApprovalFilesShowsWhatTheCallUses(t *testing.T) {
	h := newHookHarness(t)
	long := strings.Repeat("echo line\n", 10<<10)
	call := h.hold(t, "bash a.sh; bash long.sh; ./tool", func(ws string) {
		put(t, filepath.Join(ws, "a.sh"), "echo '<b>'\n")
		put(t, filepath.Join(ws, "long.sh"), long)
		put(t, filepath.Join(ws, "tool"), "\x7fELF\x00")
	})
	srv := httptest.NewServer(h.a.Handler())
	defer srv.Close()
	put(t, filepath.Join(call.ws, "a.sh"), "echo no\n")
	var got []struct {
		Path, Text string
		Truncated  bool
	}
	code, body := agentsDo(t, srv, "GET", "/api/approvals/"+call.id+"/files", "")
	if err := json.Unmarshal(body, &got); err != nil || code != 200 || len(got) != 2 {
		t.Fatalf("files: %d %s", code, body)
	}
	if got[0].Path != filepath.Join(call.ws, "a.sh") || got[0].Text != "echo '<b>'\n" || got[0].Truncated {
		t.Errorf("a.sh = %+v", got[0])
	}
	if got[1].Text != long[:maxShownFile] || !got[1].Truncated {
		t.Errorf("long.sh: %d bytes, truncated %v", len(got[1].Text), got[1].Truncated)
	}
	record, err := os.ReadFile(filepath.Join(h.r.dataDir, approvalsPath))
	if err != nil || strings.Contains(string(record), "<b>") || strings.Contains(string(record), "003cb") {
		t.Errorf("the approval record holds file text: %v", err)
	}
	h.approve(t, call)
	if code, _ := agentsDo(t, srv, "GET", "/api/approvals/"+call.id+"/files", ""); code != 404 {
		t.Errorf("files of an answered call: %d, want 404", code)
	}
}

func TestApprovalsWaitingTogether(t *testing.T) {
	h := newHookHarness(t)
	calls := make([]heldCall, 24)
	for i := range calls {
		calls[i] = h.hold(t, "bash scan.sh", func(ws string) { put(t, filepath.Join(ws, "scan.sh"), "echo ok\n") })
	}
	for i, c := range calls {
		if i%2 == 1 {
			put(t, filepath.Join(c.ws, "scan.sh"), "echo no\n")
		}
	}
	srv := httptest.NewServer(h.a.Handler())
	defer srv.Close()
	for _, c := range calls {
		go func() {
			if resp, err := http.Post(srv.URL+"/api/approvals/"+c.id+"/decide", "application/json", strings.NewReader(`{"action":"approve"}`)); err == nil {
				resp.Body.Close()
			}
		}()
	}
	for i, c := range calls {
		want, status := "allow", "approved"
		if i%2 == 1 {
			want, status = "deny", "changed"
		}
		if d := <-c.done; d.Decision != want {
			t.Errorf("call %d: %+v, want %s", i, d, want)
		}
		if ap := h.approval(t, c.id); ap.Status != status {
			t.Errorf("call %d ends as %s, want %s", i, ap.Status, status)
		}
	}
}

// TestApprovalFilesAsExecutor needs root on Linux, like
// TestReadGateFileAsExecutor.
func TestApprovalFilesAsExecutor(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	const uid, gid = 10009, 20009
	top, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err, os.Chmod(filepath.Dir(top), 0o755), os.Chmod(top, 0o755))
	ws := Workspace{Root: filepath.Join(top, "ws"), Cwd: filepath.Join(top, "ws"), Drop: true, UID: uid, GID: gid}
	must(t, os.Mkdir(ws.Root, 0o700), os.Chown(ws.Root, uid, gid))
	secret, script, cfg := filepath.Join(top, "secret"), filepath.Join(ws.Root, "scan.sh"), filepath.Join(ws.Root, "cfg")
	must(t, os.WriteFile(secret, []byte("root's\n"), 0o600))
	put(t, script, "echo ok\n")
	must(t, os.Chown(script, uid, gid), os.Symlink(secret, cfg))

	h := newShellCommand(t.Context(), "bash scan.sh; ssh -F cfg x", ws).held()
	want := []ApprovalFile{{Path: script, Size: 8, SHA256: h.files[0].SHA256, text: "echo ok\n"}, {Path: cfg, Note: "missing or not readable"}}
	if !slices.Equal(h.files, want) || h.files[0].SHA256 == "" {
		t.Errorf("files = %+v, want %+v", h.files, want)
	}
	if got, err := h.changed(t.Context()); len(got) > 0 || err != nil {
		t.Errorf("changed = %v, %v before any change", got, err)
	}
	must(t, os.WriteFile(secret, []byte("echo ok\n"), 0o600), os.Remove(script), os.Symlink(secret, script))
	if got, _ := h.changed(t.Context()); !slices.Equal(got, []string{script}) {
		t.Errorf("changed = %v, want the script now linked to a file only the server can read", got)
	}
}
