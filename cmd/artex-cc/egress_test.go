package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestSetupExecEgressRefusesWhatItCannotConfine(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	dropped := tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}
	for _, tc := range []struct {
		mode  string
		pin   string
		ec    tools.ExecConfig
		proxy string
		want  string
	}{
		{"", "", tools.ExecConfig{}, "", ""},
		{"off", "bogus", tools.ExecConfig{}, "", ""},
		{"bogus", "", dropped, "127.0.0.1:8788", "must be off, proxy or scope"},
		{"scope", "bogus", dropped, "127.0.0.1:8788", "ARTEX_EXEC_EGRESS_PIN"},
		{"scope", "", tools.ExecConfig{}, "127.0.0.1:8788", "executor uids"},
		{"proxy", "", dropped, "", "--proxy"},
	} {
		t.Run(tc.mode+"/"+tc.pin, func(t *testing.T) {
			t.Setenv("ARTEX_EXEC_EGRESS", tc.mode)
			t.Setenv("ARTEX_EXEC_EGRESS_PIN", tc.pin)
			remove, err := setupExecEgress(context.Background(), tc.ec, false, tc.proxy, "", "", nil, noScope, nil, nil)
			if remove != nil {
				t.Fatal("expected no firewall")
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestSetupExecEgressWithoutSetpcap(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	dropped := tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}
	orig := canLimitExecCaps
	canLimitExecCaps = func() bool { return false }
	t.Cleanup(func() { canLimitExecCaps = orig })

	t.Setenv("ARTEX_EXEC_EGRESS", "off")
	if remove, err := setupExecEgress(context.Background(), dropped, false, "127.0.0.1:8788", "", "", nil, noScope, nil, nil); remove != nil || err != nil {
		t.Fatalf("mode off without CAP_SETPCAP: %v", err)
	}
	for _, mode := range []string{"proxy", "scope"} {
		t.Setenv("ARTEX_EXEC_EGRESS", mode)
		remove, err := setupExecEgress(context.Background(), dropped, false, "127.0.0.1:8788", "", "", nil, noScope, nil, nil)
		if remove != nil || err == nil || !strings.Contains(err.Error(), "CAP_SETPCAP") {
			t.Errorf("%s without CAP_SETPCAP: err = %v", mode, err)
		}
	}
}

func TestSetupExecEgressNeedsConfinedExec(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	origCaps, origTry := canLimitExecCaps, tryConfinedExec
	canLimitExecCaps = func() bool { return true }
	tryConfinedExec = func(context.Context, int, int) error { return errors.New("no seccomp here") }
	t.Cleanup(func() { canLimitExecCaps, tryConfinedExec = origCaps, origTry })
	for _, mode := range []string{"proxy", "scope"} {
		t.Setenv("ARTEX_EXEC_EGRESS", mode)
		remove, err := setupExecEgress(context.Background(), tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}, false, "127.0.0.1:8788", "", "", nil, noScope, nil, nil)
		if remove != nil || err == nil || !strings.Contains(err.Error(), "no seccomp here") {
			t.Errorf("%s: err = %v", mode, err)
		}
	}
}

func TestExecProxiesAddsTheSOCKS5Listener(t *testing.T) {
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no lookup expected")
	}
	for _, tc := range []struct {
		name, proxy, socks string
		want               []string
	}{
		{"none", "127.0.0.1:8788", "", nil},
		{"ipv4", "127.0.0.1:8788", "10.0.0.5:1080", []string{"10.0.0.5:1080"}},
		{"ipv6", "[fd00::5]:8788", "[fd00::5]:1080", []string{"[fd00::5]:8788", "[fd00::5]:1080"}},
		{"loopback", "127.0.0.1:8788", "127.0.0.1:1080", nil},
		{"loopback6", "127.0.0.1:8788", "[::1]:1080", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := execProxies(context.Background(), lookup, tc.proxy, tc.socks)
			if err != nil {
				t.Fatal(err)
			}
			var gotS []string
			for _, a := range got {
				gotS = append(gotS, a.String())
			}
			if !slices.Equal(gotS, tc.want) {
				t.Errorf("proxies = %v, want %v", gotS, tc.want)
			}
		})
	}
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTestChecker(update func() ([]api.EgressRepair, error), events *[]api.EgressFirewallEvent) (*egressChecker, *fakeClock) {
	clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	c := newEgressChecker(update, func(ev api.EgressFirewallEvent) { *events = append(*events, ev) })
	c.now = clock.now
	c.delay = 0
	return c, clock
}

func kinds(events []api.EgressFirewallEvent) []string {
	var out []string
	for _, ev := range events {
		out = append(out, fmt.Sprintf("%s:%d", ev.Kind, ev.Count))
	}
	return out
}

func TestEgressChecker(t *testing.T) {
	unconfined := fmt.Errorf("%w: iptables: failed", api.ErrEgressUnconfined)
	unverified := fmt.Errorf("%w: iptables: failed", api.ErrEgressUnverified)
	restored := []api.EgressRepair{{Kind: api.EgressRestored, Detail: "iptables: the jump to the chain was missing"}}
	type check struct {
		results []error
		ok      bool
	}
	for _, tc := range []struct {
		name   string
		checks []check
		events []string
	}{
		{"intact", []check{{[]error{nil}, true}}, []string{"restored:1"}},
		{"scope change failed", []check{{[]error{errors.New("restore failed")}, true}}, nil},
		{"put back on a retry", []check{{[]error{unconfined, nil}, true}}, []string{"restored:1"}},
		{"cannot be put back", []check{{[]error{unconfined, unconfined, unconfined}, false}}, []string{"lost:1"}},
		{"unverified three checks in a row", []check{{[]error{unverified}, true}, {[]error{unverified}, true}, {[]error{unverified}, false}}, []string{"unverified:1", "lost:1"}},
		{"unverified streak broken", []check{{[]error{unverified}, true}, {[]error{unverified}, true}, {[]error{nil}, true}, {[]error{unverified}, true}, {[]error{unverified}, true}}, []string{"unverified:1", "restored:1"}},
		{"unconfined and unverified at once", []check{{[]error{errors.Join(unverified, unconfined), errors.Join(unverified, unconfined), errors.Join(unverified, unconfined)}, false}}, []string{"lost:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []api.EgressFirewallEvent
			var results []error
			calls := 0
			c, _ := newTestChecker(func() ([]api.EgressRepair, error) {
				err := results[calls]
				calls++
				if err == nil {
					return restored, nil
				}
				return nil, err
			}, &events)
			for i, ch := range tc.checks {
				results, calls = ch.results, 0
				if ok := c.check(context.Background()); ok != ch.ok || calls != len(ch.results) {
					t.Errorf("check %d: ok %v after %d updates, want %v after %d", i, ok, calls, ch.ok, len(ch.results))
				}
			}
			if got := kinds(events); !slices.Equal(got, tc.events) {
				t.Errorf("events %v, want %v", got, tc.events)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var events []api.EgressFirewallEvent
	calls := 0
	c, _ := newTestChecker(func() ([]api.EgressRepair, error) { calls++; return nil, unconfined }, &events)
	c.delay = time.Hour
	if !c.check(ctx) || calls != 1 || len(events) != 0 {
		t.Errorf("a canceled check kept retrying or failed closed: %d calls, %v", calls, kinds(events))
	}
}

func TestEgressCheckerThrottlesAlerts(t *testing.T) {
	var events []api.EgressFirewallEvent
	var repairs []api.EgressRepair
	c, clock := newTestChecker(func() ([]api.EgressRepair, error) { return repairs, nil }, &events)
	missing := []api.EgressRepair{{Kind: api.EgressRestored, Detail: "iptables: the jump to the chain was missing"}}
	changed := []api.EgressRepair{{Kind: api.EgressRestored, Detail: "iptables: the chain's rules were changed"}}

	for i := range execEgressContested - 1 {
		repairs = missing
		if i == 2 {
			repairs = changed
		}
		c.check(context.Background())
		clock.t = clock.t.Add(execEgressCheck)
	}
	if got := kinds(events); !slices.Equal(got, []string{"restored:1", "restored:1"}) {
		t.Fatalf("within a minute: %v", got)
	}
	repairs = missing
	c.check(context.Background())
	want := []string{"restored:1", "restored:1", fmt.Sprintf("contested:%d", execEgressContested)}
	if got := kinds(events); !slices.Equal(got, want) {
		t.Fatalf("after %d restores in a minute: %v", execEgressContested, got)
	}
	for range 7 {
		clock.t = clock.t.Add(execEgressCheck)
		c.check(context.Background())
	}
	if got := kinds(events); !slices.Equal(got, want) {
		t.Fatalf("more restores within the same minute: %v", got)
	}
	repairs = nil
	clock.t = clock.t.Add(execEgressAlertEvery)
	c.check(context.Background())
	if got := kinds(events); !slices.Equal(got[3:], []string{fmt.Sprintf("restored:%d", execEgressContested-2+7)}) {
		t.Fatalf("after the minute: %v", got)
	}
	clock.t = clock.t.Add(execEgressAlertEvery)
	c.check(context.Background())
	repairs = missing
	c.check(context.Background())
	if got := kinds(events); len(got) != 5 || got[4] != "restored:1" || len(c.throttled) != 1 {
		t.Fatalf("a quiet minute later: %v, %d held", got, len(c.throttled))
	}
}

func TestRunEgressLoopsChecksWhileRefreshBlocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := make(chan struct{})
	var once sync.Once
	checks := 0
	ok := runEgressLoops(ctx, time.Millisecond, time.Millisecond, func() bool {
		checks++
		if checks == 1 {
			select {
			case <-started:
			case <-ctx.Done():
			}
		}
		return checks < 50
	}, func(ctx context.Context) {
		once.Do(func() { close(started) })
		<-ctx.Done()
	})
	if ok || checks != 50 || ctx.Err() != nil {
		t.Errorf("ok %v after %d checks with the refresh blocked (%v)", ok, checks, ctx.Err())
	}
}

func TestBannerEgress(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop bool
		mode string
		want string
	}{
		{"drop off, mode scope", false, "scope", ""},
		{"drop off, mode off", false, "off", ""},
		{"drop on, mode scope", true, "scope", api.EgressScope},
		{"drop on, mode proxy", true, "proxy", api.EgressProxy},
		{"drop on, mode off", true, "off", api.EgressOff},
		{"drop on, mode empty", true, "", api.EgressOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(string) string { return tc.mode }
			if got := bannerEgress(tc.drop, getenv); got != tc.want {
				t.Errorf("bannerEgress(%v, %q) = %q, want %q", tc.drop, tc.mode, got, tc.want)
			}
		})
	}
}

func TestConfineExec(t *testing.T) {
	t.Cleanup(func() { tools.ExecEgress = "" })
	for _, tc := range []struct {
		drop       bool
		mode, want string
		noNewPrivs bool
	}{
		{true, "scope", "scope", true},
		{true, "proxy", "proxy", true},
		{true, "off", "off", false},
		{false, "scope", "", false},
	} {
		t.Setenv("ARTEX_EXEC_EGRESS", tc.mode)
		if cfg := confineExec(tools.ExecConfig{Drop: tc.drop}); cfg.NoNewPrivs != tc.noNewPrivs || tools.ExecEgress != tc.want {
			t.Errorf("drop %v, mode %q: NoNewPrivs = %v, ExecEgress = %q; want %v, %q", tc.drop, tc.mode, cfg.NoNewPrivs, tools.ExecEgress, tc.noNewPrivs, tc.want)
		}
	}
}

func TestExecEgressOn(t *testing.T) {
	for mode, want := range map[string]bool{"": false, "off": false, " OFF ": false, "proxy": true, "scope": true, "bogus": true} {
		t.Setenv("ARTEX_EXEC_EGRESS", mode)
		if got := execEgressOn(); got != want {
			t.Errorf("ARTEX_EXEC_EGRESS=%q: execEgressOn = %v, want %v", mode, got, want)
		}
	}
}

func TestEvidenceExecConfigRefusesInvalidSettings(t *testing.T) {
	for _, kv := range [][2]string{{"ARTEX_EXEC_UID", "root"}, {"ARTEX_EXEC_ACCOUNTS", "maybe"}, {"ARTEX_CHAT_SHELL", "sometimes"}} {
		t.Run(kv[0], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if ec, err := evidenceExecConfig(); err == nil {
				t.Fatalf("evidenceExecConfig() = %+v, nil; want an error", ec)
			}
		})
	}
}

func TestChatCommandsWithoutDrop(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("as root on Linux, commands drop to executor users")
	}
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	for mode, capture := range map[string]bool{"": false, "auto": false, "on": true, "off": false} {
		t.Setenv("ARTEX_CHAT_SHELL", mode)
		ec, err := evidenceExecConfig()
		if err != nil || ec.RefuseChat == capture {
			t.Errorf("ARTEX_CHAT_SHELL=%q: evidenceExecConfig = %+v, %v; want RefuseChat %v", mode, ec, err, !capture)
		}
		logs.Reset()
		r := api.NewRunner("no-claude", "/tmp/mcp.json", t.TempDir(), 1)
		if _, err := setupRunnerShell(r, "127.0.0.1:9400", os.Geteuid()); err != nil {
			t.Fatal(err)
		}
		if got := r.Shell(); got.Capture != capture || got.Enabled != (mode == "on") {
			t.Errorf("ARTEX_CHAT_SHELL=%q: runner shell = %+v", mode, got)
		}
		if got := strings.Contains(logs.String(), "chat agents have no command execution") && strings.Contains(logs.String(), "ARTEX_CHAT_SHELL=on"); got == capture {
			t.Errorf("ARTEX_CHAT_SHELL=%q: log = %s", mode, logs.String())
		}
		if warned := strings.Contains(logs.String(), "Bash and capture_command_output commands run as the server's own user"); warned != capture {
			t.Errorf("ARTEX_CHAT_SHELL=%q: log = %s, want the warning %v", mode, logs.String(), capture)
		}
	}
}

func TestSetupRunnerShellAsRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("commands drop to executor users only on Linux")
	}
	claude := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(claude, []byte("#!/bin/sh\necho '2.1.354 (Claude Code)'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for mode, bash := range map[string]bool{"": true, "on": true, "off": false} {
		t.Setenv("ARTEX_CHAT_SHELL", mode)
		r := api.NewRunner(claude, "/tmp/mcp.json", t.TempDir(), 1)
		got, err := setupRunnerShell(r, "127.0.0.1:9400", 0)
		if err != nil {
			t.Fatal(err)
		}
		if cfg := r.Shell(); got != bash || cfg.Enabled != bash || !cfg.Capture {
			t.Errorf("ARTEX_CHAT_SHELL=%q as root: Bash %v, runner shell %+v; want Bash %v and capture_command_output", mode, got, cfg, bash)
		}
	}
}

func TestSetupRunnerShellChecksClaude(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("commands drop to executor users only on Linux")
	}
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	for _, c := range []struct {
		mode, script  string
		bash, capture bool
		log           string
	}{
		{"", "echo '2.1.295 (Claude Code)'", true, true, ""},
		{"", "echo '2.2.0 (Claude Code)'", true, true, ""},
		{"", "echo '2.1.294 (Claude Code)'", false, false, "run claude update"},
		{"on", "echo '2.0.999 (Claude Code)'", false, false, "run claude update"},
		{"off", "echo '2.1.294 (Claude Code)'", false, false, "run claude update"},
		{"off", "echo '2.1.295 (Claude Code)'", false, true, ""},
		{"", "echo wrapper; echo '2.1.200 (Claude Code)'", false, false, "could not check that claude"},
		{"auto", "exit 1", false, false, "could not check that claude"},
		{"on", "exit 1", true, true, "could not check the claude version"},
	} {
		logs.Reset()
		t.Setenv("ARTEX_CHAT_SHELL", c.mode)
		bin := filepath.Join(t.TempDir(), "claude")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+c.script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		r := api.NewRunner(bin, "/tmp/mcp.json", t.TempDir(), 1)
		got, err := setupRunnerShell(r, "127.0.0.1:9400", 0)
		if err != nil {
			t.Fatal(err)
		}
		if cfg := r.Shell(); got != c.bash || cfg.Enabled != c.bash || cfg.Capture != c.capture {
			t.Errorf("%s %s: Bash %v, runner shell %+v; want Bash %v, capture_command_output %v", c.mode, c.script, got, cfg, c.bash, c.capture)
		}
		if out := logs.String(); !strings.Contains(out, c.log) || c.log == "" && strings.Contains(out, "2.1.295") {
			t.Errorf("%s: log = %s, want %q", c.script, out, c.log)
		}
	}
}

func TestInternalRefusals(t *testing.T) {
	scope := func(context.Context) ([]tools.ScopeRule, error) {
		return []tools.ScopeRule{{Kind: "cidr", Value: "169.254.10.0/24"}, {Kind: "domain", Value: "169.254.20.1"}, {Kind: "root_domain", Value: "example.com"}}, nil
	}
	r := internalRefusals("postgres://u:p@postgres:5432/db?sslmode=disable", []string{"localhost:9400", "0.0.0.0:8788"}, scope)
	if !slices.Equal(r.Database, []string{"postgres:5432"}) || !slices.Equal(r.OwnPorts, []int{9400, 8788}) {
		t.Errorf("database %v, own ports %v", r.Database, r.OwnPorts)
	}
	for addr, want := range map[string]bool{"169.254.10.7": true, "169.254.20.1": true, "169.254.169.254": false} {
		if got := r.InScope(context.Background(), netip.MustParseAddr(addr)); got != want {
			t.Errorf("InScope(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestClosablePorts(t *testing.T) {
	for _, tc := range []struct {
		ports  []uint16
		proxy  string
		listen []string
		want   []uint16
	}{
		{[]uint16{5432}, "127.0.0.1:8788", nil, []uint16{5432}},
		{nil, "127.0.0.1:8788", []string{"localhost:9400"}, []uint16{9400}},
		{nil, "127.0.0.1:8788", []string{""}, nil},
		{[]uint16{8788, 5432}, ":8788", []string{"0.0.0.0:8788"}, []uint16{5432}},
	} {
		if got := closablePorts(tc.ports, tc.proxy, tc.listen...); !slices.Equal(got, tc.want) {
			t.Errorf("closablePorts(%v, %q, %q) = %v, want %v", tc.ports, tc.proxy, tc.listen, got, tc.want)
		}
	}
}

func TestSetupExecEgressWarnsWhenShellIsUnconfined(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

	for _, tc := range []struct {
		mode  string
		shell bool
		want  bool
	}{
		{"", true, true},
		{"off", true, true},
		{"off", false, true},
		{"bogus", true, false},
	} {
		logs.Reset()
		t.Setenv("ARTEX_EXEC_EGRESS", tc.mode)
		_, _ = setupExecEgress(context.Background(), tools.ExecConfig{}, tc.shell, "", "", "", nil, noScope, nil, nil)
		if got := strings.Contains(logs.String(), "ARTEX_EXEC_EGRESS is off"); got != tc.want {
			t.Errorf("mode %q, shell %v: warned %v, want %v: %s", tc.mode, tc.shell, got, tc.want, logs.String())
		}
		if tc.want && !strings.Contains(logs.String(), "capture_command_output") {
			t.Errorf("mode %q, shell %v: warning does not name capture_command_output: %s", tc.mode, tc.shell, logs.String())
		}
		if tc.want && strings.Contains(logs.String(), "Bash commands") != tc.shell {
			t.Errorf("mode %q, shell %v: warning misstates the Bash tool: %s", tc.mode, tc.shell, logs.String())
		}
	}
}

func TestEgressOffWarningSaysWhatScopeNeeds(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	t.Setenv("ARTEX_EXEC_EGRESS", "off")
	dropped := tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}
	for _, tc := range []struct {
		ec    tools.ExecConfig
		proxy string
		want  []string
	}{
		{tools.ExecConfig{}, "127.0.0.1:8788", []string{"executor uids", "#executor-egress"}},
		{dropped, "", []string{"--proxy", "#executor-egress"}},
		{dropped, "127.0.0.1:8788", []string{"CAP_NET_ADMIN", "ip6tables where IPv6 is configured", "docker-compose.yml", "#executor-egress"}},
	} {
		logs.Reset()
		_, _ = setupExecEgress(context.Background(), tc.ec, true, tc.proxy, "", "", nil, noScope, nil, nil)
		for _, w := range tc.want {
			if !strings.Contains(logs.String(), w) {
				t.Errorf("drop %v, proxy %q: warning lacks %q: %s", tc.ec.Drop, tc.proxy, w, logs.String())
			}
		}
		if strings.Contains(logs.String(), "docker-compose.egress.yml") {
			t.Errorf("warning names the removed overlay: %s", logs.String())
		}
	}
}

func TestEgressOffWarningMatchesTheSetup(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	origCaps := canLimitExecCaps
	canLimitExecCaps = func() bool { return false }
	t.Cleanup(func() { canLimitExecCaps = origCaps })
	t.Setenv("ARTEX_EXEC_EGRESS", "off")
	dropped := tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}

	_, _ = setupExecEgress(context.Background(), dropped, false, "", "", "", nil, noScope, nil, nil)
	if strings.Contains(logs.String(), "recording proxy;") || strings.Contains(logs.String(), "around the recording proxy") {
		t.Errorf("warning mentions getting around a proxy that is off: %s", logs.String())
	}
	if strings.Contains(logs.String(), "chat agents") {
		t.Errorf("warning names chat agents without a chat shell: %s", logs.String())
	}

	logs.Reset()
	_, _ = setupExecEgress(context.Background(), dropped, true, "127.0.0.1:8788", "", "", nil, noScope, nil, nil)
	if !strings.Contains(logs.String(), "around the recording proxy") {
		t.Errorf("warning omits the proxy bypass: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "chat agents' Bash commands and capture_command_output's commands keep") {
		t.Errorf("CAP_SETPCAP warning omits chat agents with a chat shell: %s", logs.String())
	}
}

func TestEgressOffWarningReadsAsSentences(t *testing.T) {
	noScope := func(context.Context) ([]tools.ScopeRule, error) { return nil, nil }
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	origCaps := canLimitExecCaps
	canLimitExecCaps = func() bool { return false }
	t.Cleanup(func() { canLimitExecCaps = origCaps })
	t.Setenv("ARTEX_EXEC_EGRESS", "off")
	dropped := tools.ExecConfig{Drop: true, UID: 10001, GID: 10001}
	for _, shell := range []bool{false, true} {
		logs.Reset()
		_, _ = setupExecEgress(context.Background(), dropped, shell, "127.0.0.1:8788", "", "", nil, noScope, nil, nil)
		out := logs.String()
		for _, w := range []string{"ARTEX_EXEC_EGRESS is off, so nothing confines what ", ". The scope gate reads only", ". Set ARTEX_EXEC_EGRESS=scope", ". See https://"} {
			if !strings.Contains(out, w) {
				t.Errorf("shell %v: warning lacks %q: %s", shell, w, out)
			}
		}
		if strings.Contains(out, "runs commands and ARTEX_EXEC_EGRESS") {
			t.Errorf("shell %v: warning chains two ands: %s", shell, out)
		}
		if !strings.Contains(out, "capture_command_output's commands") {
			t.Errorf("shell %v: CAP_SETPCAP warning has no plural subject for them: %s", shell, out)
		}
	}
}
