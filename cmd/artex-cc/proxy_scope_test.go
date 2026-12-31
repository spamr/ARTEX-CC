package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// Under block the proxy refuses the request before resolving its name.
func TestConfigureEgress(t *testing.T) {
	env := map[string]string{"ARTEX_EGRESS_POLICY": "block", "ARTEX_EGRESS_ALLOW": "ok.example", "ARTEX_EXFIL_DOMAINS": "-*, drop.example"}
	getenv := func(k string) string { return env[k] }
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	dir := t.TempDir()
	log, err := openAudit(dir, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr.SetAudit(log)
	policy, allow, err := configureEgress(tr, getenv)
	if err != nil || policy != traffic.EgressBlock || !slices.Equal(allow, []string{"ok.example"}) {
		t.Fatalf("configureEgress = %v, %v, %v", policy, allow, err)
	}
	go func() { _ = tr.Start() }()
	proxy, _ := url.Parse("http://" + tr.Addr())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	res, err := client.Get("http://drop.example/x")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("GET = %d, want 403", res.StatusCode)
	}
	b, err := os.ReadFile(filepath.Join(dir, "target.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"scope.out", "dest.exfil"} {
		if !strings.Contains(string(b), `"security_rule.name":"`+rule+`"`) {
			t.Errorf("no %s alert in %s", rule, b)
		}
	}
	for _, name := range []string{"ARTEX_EGRESS_POLICY", "ARTEX_EGRESS_ALLOW", "ARTEX_EXFIL_DOMAINS"} {
		_, _, err := configureEgress(tr, func(k string) string {
			if k == name {
				return "*."
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a bad %s: err = %v, want one naming it", name, err)
		}
	}
}

func TestScopeChange(t *testing.T) {
	for tool, want := range map[string]bool{
		"add_task_scope":    true,
		"add_company_scope": true,
		"approve_scope":     true,
		"switch_engagement": true,
		"import_engagement": true,
		"delete_engagement": true,
		"insert_assets":     false,
		"report_finding":    false,
	} {
		if scopeChange(tool) != want {
			t.Errorf("scopeChange(%q) = %v, want %v", tool, !want, want)
		}
	}
}

// Under block the proxy refuses an address with a zone, whatever the zone ends
// in and whether or not an IP rule names the address.
func TestProxyScopeZonedAddress(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	taskID, _, err := s.CreateEngagement(ctx, "proxy-zone goal", "proxy-zone description")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "client.example", "", "manual"); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tr.Start()
	t.Cleanup(func() {
		_ = tr.Shutdown(context.Background())
		tr.Close()
	})
	tr.SetEgressPolicy(traffic.EgressBlock, nil)
	p := newProxyScope(tr.SetScope, s.LoadScope, func() int64 { return taskID })
	get := func(ip string) string {
		t.Helper()
		if err := p.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", tr.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		// Written raw, since Go's HTTP client drops the zone.
		host := "[" + ip + "]:" + strings.TrimPrefix(target.URL, "http://127.0.0.1:")
		_, _ = fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host, host)
		b, _ := io.ReadAll(c)
		line, _, _ := strings.Cut(string(b), "\r\n")
		return line
	}
	const zoned = "::ffff:127.0.0.1%25.client.example"
	if got := get(zoned); !strings.Contains(got, "403") {
		t.Errorf("out of scope: %q, want 403", got)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "ip", "127.0.0.1", "", "manual"); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{zoned, "::ffff:127.0.0.1%25lo"} {
		if got := get(ip); !strings.Contains(got, "403") || hits.Load() != 0 {
			t.Errorf("%s with an IP rule: %q, %d requests to the target, want 403 and none", ip, got, hits.Load())
		}
	}
	if got := get("::ffff:127.0.0.1"); !strings.Contains(got, "200") || hits.Load() != 1 {
		t.Errorf("without a zone: %q, %d requests to the target, want 200 and one", got, hits.Load())
	}
}

// Scope added while the proxy runs lets a blocked host through once the
// proxy hears of it: from this process, from another one through the change
// channel, or at the next periodic refresh.
func TestProxyScopeFollowsChanges(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tr.Start()
	t.Cleanup(func() {
		_ = tr.Shutdown(context.Background())
		tr.Close()
	})
	tr.SetEgressPolicy(traffic.EgressBlock, nil)
	proxyURL, _ := url.Parse("http://" + tr.Addr())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	status := func() int {
		res, err := client.Get(target.URL)
		if err != nil {
			return 0
		}
		res.Body.Close()
		return res.StatusCode
	}
	eventually := func(what string, want int, nudge func()) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for status() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: proxy never answered %d", what, want)
			}
			nudge()
			time.Sleep(50 * time.Millisecond)
		}
	}

	for _, via := range []string{"this process", "another process", "the periodic refresh"} {
		taskID, expID, err := s.CreateEngagement(ctx, "proxy-scope goal", "proxy-scope description")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "proxy-scope.example", "", "manual"); err != nil {
			t.Fatal(err)
		}
		p := newProxyScope(tr.SetScope, s.LoadScope, func() int64 { return taskID })
		if err := p.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if got := status(); got != http.StatusForbidden {
			t.Fatalf("%s: out-of-scope GET = %d, want 403", via, got)
		}
		every := time.Hour
		if via == "the periodic refresh" {
			every = 100 * time.Millisecond
		}
		runCtx, stop := context.WithCancel(ctx)
		go p.run(runCtx, every)
		if via == "another process" {
			go store.ListenChanges(runCtx, dsn, "proxy-scope-test", func() int64 { return expID }, func(c store.Change) {
				if scopeChange(c.Tool) {
					p.changed()
				}
			})
		}

		if _, err := s.AddTaskScope(ctx, taskID, "ip", "127.0.0.1", "", "manual"); err != nil {
			t.Fatal(err)
		}
		nudge := func() {}
		switch via {
		case "this process":
			p.changed()
		case "another process":
			// Published until heard, since the listener may not be connected yet.
			nudge = func() {
				if err := s.PublishChange(ctx, store.NewChange("other", "add_task_scope", taskID, expID, nil)); err != nil {
					t.Fatal(err)
				}
			}
		}
		eventually(via, http.StatusOK, nudge)
		stop()
	}

	taskID, _, err := s.CreateEngagement(ctx, "proxy-scope goal", "proxy-scope description")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "ip", "127.0.0.1", "", "manual"); err != nil {
		t.Fatal(err)
	}
	p := newProxyScope(tr.SetScope, s.LoadScope, func() int64 { return taskID })
	if err := p.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	go p.run(ctx, time.Hour)
	eventually("before delete_engagement", http.StatusOK, func() {})
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	p.changed()
	eventually("after delete_engagement", http.StatusForbidden, func() {})
}

// The snapshot is stale from the moment the active engagement changes until
// the new engagement's scope is read, a failed read included, and open for
// an engagement with no host scope or none at all.
func TestProxyScopeEngagementSwitch(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	scoped, _, err := s.CreateEngagement(ctx, "switch goal", "switch description")
	if err != nil {
		t.Fatal(err)
	}
	for kind, value := range map[string]string{"ip": "127.0.0.1", "subdomain": "app.switch.example"} {
		if _, err := s.AddTaskScope(ctx, scoped, kind, value, "", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	empty, _, err := s.CreateEngagement(ctx, "switch goal", "switch description")
	if err != nil {
		t.Fatal(err)
	}

	var fn traffic.ScopeFunc
	var active atomic.Int64
	failing := false
	load := func(ctx context.Context, id int64) (*store.Scope, error) {
		if failing {
			return nil, errors.New("database unavailable")
		}
		return s.LoadScope(ctx, id)
	}
	p := newProxyScope(func(f traffic.ScopeFunc) { fn = f }, load, active.Load)
	check := func(what string, want traffic.ScopeCheck) {
		t.Helper()
		got := fn("127.0.0.1")
		got.Rule = ""
		if got != want {
			t.Errorf("%s: 127.0.0.1 = %+v, want %+v", what, got, want)
		}
	}
	refresh := func() {
		t.Helper()
		if err := p.refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}

	active.Store(scoped)
	refresh()
	check("scoped engagement", traffic.ScopeCheck{InScope: true, Engagement: scoped})
	if got := fn("cdn.switch.example"); got != (traffic.ScopeCheck{Near: "app.switch.example", Engagement: scoped}) {
		t.Errorf("a host sharing a domain with the scope = %+v", got)
	}
	active.Store(empty)
	check("switched, not read yet", traffic.ScopeCheck{Stale: true})
	failing = true
	if err := p.refresh(ctx); err == nil {
		t.Fatal("refresh did not fail")
	}
	check("switched, read failed", traffic.ScopeCheck{Stale: true})
	failing = false
	refresh()
	check("engagement with no host scope", traffic.ScopeCheck{InScope: true, Open: true, Engagement: empty})
	active.Store(0)
	check("switched to none, not read yet", traffic.ScopeCheck{Stale: true})
	refresh()
	check("no engagement", traffic.ScopeCheck{InScope: true, Open: true})
}

// An agent's first scope call opens every host it names, except where the
// proxy blocks hosts that are not in scope, or the policy cannot be read.
func TestFirstScopeCallFollowsEgressPolicy(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(target.Close)
	port := target.URL[strings.LastIndex(target.URL, ":")+1:]

	for _, tc := range []struct {
		env           string
		invalid       bool
		before, after int
		held          bool
	}{
		{env: "", before: http.StatusOK, after: http.StatusOK},
		{env: "observe", before: http.StatusOK, after: http.StatusOK},
		{env: " Block ", before: http.StatusForbidden, after: http.StatusForbidden, held: true},
		{env: "blocked", invalid: true, held: true},
	} {
		s, err := store.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := applyEgressPolicyToScope(s, tc.env); (err != nil) != tc.invalid {
			t.Errorf("policy %q: err = %v", tc.env, err)
		}
		taskID, _, err := s.CreateEngagement(ctx, "first-scope-call goal", "first-scope-call description")
		if err != nil {
			t.Fatal(err)
		}
		reg := tools.NewRegistry()
		tools.RegisterAssetTools(reg, s, taskID)
		add, _ := reg.Lookup("add_task_scope")
		scope := newProxyScope(nil, s.LoadScope, func() int64 { return taskID })
		get := func(host string) int { return 0 }
		if !tc.invalid {
			tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go tr.Start() //nolint:errcheck // ends with Close
			t.Cleanup(func() { tr.Close() })
			if _, _, err := configureEgress(tr, func(k string) string {
				return map[string]string{"ARTEX_EGRESS_POLICY": tc.env}[k]
			}); err != nil {
				t.Fatal(err)
			}
			scope.set = tr.SetScope
			proxyURL, _ := url.Parse("http://" + tr.Addr())
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
			get = func(host string) int {
				t.Helper()
				if err := scope.refresh(ctx); err != nil {
					t.Fatal(err)
				}
				res, err := client.Get("http://" + host + ":" + port + "/")
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				return res.StatusCode
			}
		}
		if got := get("127.0.0.1"); got != tc.before {
			t.Errorf("policy %q, no scope entries: GET = %d, want %d", tc.env, got, tc.before)
		}
		r, err := add.Run(ctx, []byte(`{"entries":[{"kind":"root_domain","value":"com"},{"kind":"ip","value":"203.0.113.9"},{"kind":"ip","value":"127.0.0.1"}]}`))
		if err != nil || r.IsError {
			t.Fatalf("add_task_scope: %v %s", err, r.Content)
		}
		if held := strings.Contains(r.Content, "ARTEX_EGRESS_POLICY=block"); held != tc.held {
			t.Errorf("policy %q: %s, want held %v", tc.env, r.Content, tc.held)
		}
		for ip, want := range map[string]bool{"203.0.113.9": true, "127.0.0.1": !tc.held} {
			if ok, why, _, err := s.IsInScope(ctx, taskID, ip); err != nil || ok != want {
				t.Errorf("policy %q: %s in scope = %v (%s), %v, want %v", tc.env, ip, ok, why, err, want)
			}
		}
		if got := get("127.0.0.1"); got != tc.after {
			t.Errorf("policy %q, after the call: GET = %d, want %d", tc.env, got, tc.after)
		}
	}
}
