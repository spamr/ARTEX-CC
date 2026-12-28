package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/oob"
	"github.com/SREsAreHumanToo/ARTEX-CC/oob/oobtest"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestNewOOBClientOffWhenUnset(t *testing.T) {
	t.Setenv("ARTEX_OOB_URL", "")
	c, err := newOOBClient(context.Background(), t.TempDir(), "")
	if err != nil || c != nil {
		t.Fatalf("newOOBClient with no server = %v, %v; want nil, nil", c, err)
	}
}

func TestNewOOBClientRefusesPublicServer(t *testing.T) {
	t.Setenv("ARTEX_OOB_HOSTED_OK", "")
	for _, tc := range []struct{ name, url, domain string }{
		{"public host", "https://oast.pro", ""},
		{"scheme-less public host", "oast.pro", ""},
		{"public domain", "https://127.0.0.1:1", "sub.oast.fun"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_OOB_DOMAIN", tc.domain)
			if _, err := newOOBClient(context.Background(), t.TempDir(), tc.url); err == nil || !strings.Contains(err.Error(), "ARTEX_OOB_HOSTED_OK") {
				t.Fatalf("refusal error = %v, want it to mention ARTEX_OOB_HOSTED_OK", err)
			}
		})
	}
}

// oobMemStore keeps callbacks in memory for the one token it knows.
type oobMemStore struct {
	tools.Store
	token  *tools.OOBToken
	stored []tools.OOBInteraction
	logged []string
	keep   int
	before time.Time
}

func (s *oobMemStore) CreateOOBToken(_ context.Context, taskID int64, subdomain, domain, _ string, _ int64) (*tools.OOBToken, error) {
	s.token = &tools.OOBToken{ID: 1, TaskID: taskID, Subdomain: subdomain, Domain: domain}
	return s.token, nil
}

func (s *oobMemStore) OOBTokenTask(_ context.Context, uniqueID string) (int64, error) {
	if s.token != nil && s.token.Subdomain == uniqueID {
		return s.token.TaskID, nil
	}
	return 0, nil
}

func (s *oobMemStore) IsInScope(context.Context, int64, string) (bool, string, string, error) {
	return true, "", "", nil
}

func (s *oobMemStore) RecordOOBInteraction(_ context.Context, _ int64, in tools.OOBInteraction) (tools.OOBInteraction, error) {
	in.ID = int64(len(s.stored) + 1)
	s.stored = append(s.stored, in)
	return in, nil
}

func (s *oobMemStore) LogTaskActivity(_ context.Context, taskID int64, entry tools.ActivityEntry) error {
	s.logged = append(s.logged, fmt.Sprintf("%d %s", taskID, entry.Kind))
	return nil
}

func (s *oobMemStore) ListOOBInteractions(context.Context, int64, tools.OOBInteractionFilter) ([]tools.OOBInteraction, error) {
	return s.stored, nil
}

func (s *oobMemStore) OldestOOBToken(context.Context, int64, string) (time.Time, error) {
	return time.Time{}, nil
}

func (s *oobMemStore) DroppedOOBInteractions(context.Context, int64, string) ([]tools.OOBDropped, error) {
	return nil, nil
}

func (s *oobMemStore) OwnOOBSubdomains(_ context.Context, taskID int64, subdomains []string) ([]string, error) {
	if s.token != nil && s.token.TaskID == taskID && slices.Contains(subdomains, s.token.Subdomain) {
		return []string{s.token.Subdomain}, nil
	}
	return nil, nil
}

func (s *oobMemStore) PruneOOBInteractions(_ context.Context, _ int64, keep int, before time.Time) (int64, error) {
	s.keep, s.before = keep, before
	return 0, nil
}

func clearOOBEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ARTEX_OOB_URL", "ARTEX_OOB_TOKEN", "ARTEX_OOB_RETENTION", "ARTEX_OOB_MAX", "ARTEX_OOB_HOSTED_OK"} {
		t.Setenv(name, "")
	}
	t.Setenv("ARTEX_OOB_DOMAIN", oobtest.Domain)
}

func runTool(t *testing.T, reg *tools.Registry, name string) map[string]any {
	t.Helper()
	tool, ok := reg.Lookup(name)
	if !ok {
		t.Fatalf("%s is not registered", name)
	}
	res, err := tool.Run(context.Background(), json.RawMessage(`{}`))
	if err != nil || res.IsError {
		t.Fatalf("%s: %v, %s", name, err, res.Content)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// oobAudit notes the names of what is written to the audit log.
type oobAudit struct{ names []string }

func (a *oobAudit) Emit(_ audit.Stream, ev audit.Event) error {
	a.names = append(a.names, ev.Name)
	return nil
}

func (a *oobAudit) Alert(_ audit.Stream, al audit.Alert) error {
	a.names = append(a.names, al.Rule.Name)
	return nil
}

func TestStartOOB(t *testing.T) {
	clearOOBEnv(t)
	t.Setenv("ARTEX_OOB_TOKEN", "s3cret")
	srv := oobtest.New(t, "s3cret")
	st, log := &oobMemStore{}, &oobAudit{}
	reg := tools.NewRegistry()
	listener, stop, err := startOOB(context.Background(), t.TempDir(), srv.URL, reg, st, log, 7)
	if err != nil || listener == nil {
		t.Fatalf("startOOB = %v, %v", listener, err)
	}
	host, _ := runTool(t, reg, "oob_url")["host"].(string)
	if st.token == nil || st.token.TaskID != 7 {
		t.Fatalf("token = %+v, want one of engagement 7", st.token)
	}
	if !srv.Hit(t, host, oobtest.Interaction{Protocol: "dns", RemoteAddress: "203.0.113.9"}) {
		t.Fatalf("the server threw away a callback to %q", host)
	}
	srv.Hit(t, host[:20]+strings.Repeat("y", 13)+host[33:], oobtest.Interaction{Protocol: "dns"}) // never minted
	if got := runTool(t, reg, "oob_interactions"); got["count"] != 1.0 {
		t.Errorf("oob_interactions = %v, want the callback", got)
	}
	if s := st.stored; len(s) != 1 || s[0].InScopeSource == nil || !*s[0].InScopeSource {
		t.Errorf("stored %+v, want the sender marked in scope", s)
	}
	if !slices.Equal(log.names, []string{audit.EventOOB, "oob.unmatched"}) {
		t.Errorf("audited %v, want the callback and the one no token matched", log.names)
	}
	if !slices.Equal(st.logged, []string{"7 callback"}) {
		t.Errorf("activity log = %v, want one entry of engagement 7", st.logged)
	}
	stop(time.Second)
	if !srv.Hit(t, host, oobtest.Interaction{Protocol: "dns"}) {
		t.Error("stopping gave up the registration, so the next run misses callbacks and what was lost")
	}
	if err := listener.Sync(context.Background(), 7); !errors.Is(err, oob.ErrClosed) {
		t.Errorf("Sync after stop: %v", err)
	}
}

func TestStartOOBOffWhenUnset(t *testing.T) {
	clearOOBEnv(t)
	reg := tools.NewRegistry()
	listener, stop, err := startOOB(context.Background(), t.TempDir(), "", reg, &oobMemStore{}, nil, 7)
	if err != nil || listener != nil || stop != nil || len(reg.Tools()) != 0 {
		t.Errorf("startOOB with no server = %v, %v and %d tools", listener, err, len(reg.Tools()))
	}
}

func TestOOBLimitsReachTheStore(t *testing.T) {
	for _, tc := range []struct {
		name, retention, max string
		keep                 int
		age                  time.Duration
	}{
		{"defaults", "", "", 10000, 30 * 24 * time.Hour},
		{"set", "2d", "7", 7, 48 * time.Hour},
		{"no age limit", "0", "7", 7, 0},
		{"no cap", "1h", "0", 0, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearOOBEnv(t)
			t.Setenv("ARTEX_OOB_RETENTION", tc.retention)
			t.Setenv("ARTEX_OOB_MAX", tc.max)
			st := &oobMemStore{keep: -1}
			listener, _, err := startOOB(context.Background(), t.TempDir(), oobtest.New(t, "").URL, tools.NewRegistry(), st, nil, 7)
			if err != nil {
				t.Fatal(err)
			}
			if err := listener.Sync(context.Background(), 7); err != nil {
				t.Fatal(err)
			}
			if st.keep != tc.keep {
				t.Errorf("kept %d callbacks, want %d", st.keep, tc.keep)
			}
			if tc.age == 0 {
				if !st.before.IsZero() {
					t.Errorf("pruned before %v, want no age limit", st.before)
				}
			} else if off := time.Since(st.before) - tc.age; off < 0 || off > time.Minute {
				t.Errorf("pruned before %v, want %v ago", st.before, tc.age)
			}
		})
	}
}

// serve itself has to register the tools, for the engagement it starts with and
// again on switch_engagement, and store the callbacks it still holds before it
// exits: the server has dropped them.
func TestServeOOB(t *testing.T) {
	if args := os.Getenv("ARTEX_TEST_OOB_SERVE_ARGS"); args != "" {
		cmdServe(strings.Fields(args))
		os.Exit(0)
	}
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	clearOOBEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	first, exp, err := s.CreateEngagement(ctx, "oob first", "")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := s.CreateEngagement(ctx, "oob second", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := config.SaveEngagement(dir, config.EngagementConfig{TaskID: first, ExplorationID: exp, Goal: "oob first"}); err != nil {
		t.Fatal(err)
	}

	srv := oobtest.New(t, "")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeOOB$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_OOB_SERVE_ARGS=--stdio --no-plugins --oob "+srv.URL+" --pg "+dsn+" --data "+dir)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	replies := bufio.NewScanner(stdout)
	replies.Buffer(nil, 1<<20)
	id := 0
	request := func(method, params string) string {
		t.Helper()
		id++
		if _, err := fmt.Fprintf(stdin, `{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, params); err != nil {
			t.Fatal(err)
		}
		for replies.Scan() {
			var msg struct {
				ID     int             `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			if json.Unmarshal(replies.Bytes(), &msg) != nil || msg.ID != id {
				continue
			}
			if msg.Error != nil {
				t.Fatalf("%s %s: %s", method, params, msg.Error)
			}
			return string(msg.Result)
		}
		t.Fatalf("serve ended before answering %s: %v", method, replies.Err())
		return ""
	}
	call := func(name, args string) string {
		t.Helper()
		var res struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		}
		out := request("tools/call", `{"name":"`+name+`","arguments":`+args+`}`)
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.IsError || len(res.Content) == 0 {
			t.Fatalf("%s: %s", name, out)
		}
		return res.Content[0].Text
	}
	mint := func() string {
		t.Helper()
		var out struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal([]byte(call("oob_url", `{}`)), &out); err != nil {
			t.Fatal(err)
		}
		return out.Host
	}

	request("initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}`)
	hosts := map[int64]string{first: mint()}
	call("switch_engagement", fmt.Sprintf(`{"task_id":%d}`, second))
	hosts[second] = mint()
	for _, host := range hosts {
		if !srv.Hit(t, host, oobtest.Interaction{Protocol: "dns", RemoteAddress: "203.0.113.9"}) {
			t.Fatalf("the server threw away a callback to %q", host)
		}
	}
	call("oob_interactions", `{}`)
	check := func(task int64, want int) {
		t.Helper()
		got, err := s.ListOOBInteractions(ctx, task, tools.OOBInteractionFilter{})
		if err != nil || len(got) != want {
			t.Fatalf("engagement %d has %+v, %v; want %d callbacks", task, got, err, want)
		}
		for _, in := range got {
			if in.QueryName != hosts[task] {
				t.Errorf("engagement %d has a callback to %s, want %s", task, in.QueryName, hosts[task])
			}
		}
	}
	check(first, 1)
	check(second, 1)

	// The database refuses a callback for a while; serve holds it.
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	refuse := fmt.Sprintf("oob_test_refuse_%d", first)
	if _, err := db.Exec(ctx, fmt.Sprintf("ALTER TABLE oob_interactions ADD CONSTRAINT %s CHECK (task_id <> %d) NOT VALID", refuse, first)); err != nil {
		t.Fatal(err)
	}
	accept := func(ctx context.Context) error {
		_, err := db.Exec(ctx, "ALTER TABLE oob_interactions DROP CONSTRAINT IF EXISTS "+refuse)
		return err
	}
	t.Cleanup(func() { _ = accept(context.Background()) })
	srv.Hit(t, hosts[first], oobtest.Interaction{Protocol: "dns", RemoteAddress: "203.0.113.9"})
	if got := call("oob_interactions", `{}`); strings.Contains(got, "warnings") {
		t.Errorf("the second engagement's oob_interactions = %s; the callback held is not its own", got)
	}
	call("switch_engagement", fmt.Sprintf(`{"task_id":%d}`, first))
	if got := call("oob_interactions", `{}`); !strings.Contains(got, "1 fetched callbacks are not stored yet") {
		t.Errorf("oob_interactions = %s, want a warning about the held callback", got)
	}
	check(first, 1)
	if err := accept(ctx); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Errorf("serve: %v", err)
	}
	check(first, 2)
}

// A target floods one name to push the callback to another out of the cap. The
// list for that one is then empty, and must say why, in a later run too.
func TestOOBFloodIsReported(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	clearOOBEnv(t)
	t.Setenv("ARTEX_OOB_MAX", "20")
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	task, _, err := s.CreateEngagement(ctx, "oob flood", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, dir := oobtest.New(t, ""), t.TempDir()
	start := func() (call func(name, args string) string, stop func(time.Duration)) {
		t.Helper()
		reg := tools.NewRegistry()
		_, stop, err := startOOB(ctx, dir, srv.URL, reg, s, nil, task)
		if err != nil {
			t.Fatal(err)
		}
		return func(name, args string) string {
			t.Helper()
			tool, _ := reg.Lookup(name)
			res, err := tool.Run(ctx, json.RawMessage(args))
			if err != nil || res.IsError {
				t.Fatalf("%s: %v, %s", name, err, res.Content)
			}
			return res.Content
		}, stop
	}
	call, stop := start()
	var hosts [3]string
	for i := range hosts {
		var out struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal([]byte(call("oob_url", `{}`)), &out); err != nil {
			t.Fatal(err)
		}
		hosts[i] = out.Host
	}
	real, flooded, quiet := hosts[0], hosts[1], hosts[2]
	hit := func(host string, n int) {
		t.Helper()
		for range n {
			if !srv.Hit(t, host, oobtest.Interaction{Protocol: "dns", RemoteAddress: "203.0.113.9"}) {
				t.Fatalf("the server threw away a callback to %q", host)
			}
		}
	}
	hit(real, 1)
	hit(flooded, 20)
	for _, run := range []string{"this run", "the next run"} {
		got := call("oob_interactions", `{"subdomain":"`+real+`"}`)
		if name, _, _ := strings.Cut(real, "."); !strings.Contains(got, `"count":0`) || !strings.Contains(got, name+" (1, the last deleted at") {
			t.Errorf("%s: %s; want no callbacks and a warning that one was deleted", run, got)
		}
		if got := call("oob_interactions", `{"subdomain":"`+quiet+`"}`); strings.Contains(got, "warnings") {
			t.Errorf("%s: %s; want no warning for a domain that lost nothing", run, got)
		}
		stop(time.Second)
		call, stop = start()
	}
	stop(time.Second)
}

func TestStartOOBValidatesLimits(t *testing.T) {
	for name, value := range map[string]string{"ARTEX_OOB_RETENTION": "nonsense", "ARTEX_OOB_MAX": "-5"} {
		t.Run(name, func(t *testing.T) {
			clearOOBEnv(t)
			t.Setenv(name, value)
			_, _, err := startOOB(context.Background(), t.TempDir(), oobtest.New(t, "").URL, tools.NewRegistry(), &oobMemStore{}, nil, 7)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%s: err = %v", name, value, err)
			}
		})
	}
}
