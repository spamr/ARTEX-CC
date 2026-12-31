package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

const ceilingIn, ceilingOut = "127.0.0.2", "127.0.0.3"

// ceilingServe is one serve's store, MCP server and recording proxy, on an
// engagement of its own, with a target on ceilingIn and one on ceilingOut.
type ceilingServe struct {
	t        *testing.T
	store    *store.Store
	served   int64
	srv      *mcpserver.Server
	proxy    *proxyScope
	traffic  *traffic.Traffic
	socks    string
	audit    string
	port     map[string]int
	hits     map[string]*atomic.Int32
	onHit    atomic.Pointer[http.HandlerFunc]
	requests atomic.Int64
}

func startCeilingServe(t *testing.T, policy string) *ceilingServe {
	t.Helper()
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs more than one loopback address")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &ceilingServe{t: t, port: map[string]int{}, hits: map[string]*atomic.Int32{}}
	for _, ip := range []string{ceilingIn, ceilingOut} {
		ln, err := net.Listen("tcp", ip+":0")
		if err != nil {
			t.Fatal(err)
		}
		hits := &atomic.Int32{}
		c.port[ip], c.hits[ip] = ln.Addr().(*net.TCPAddr).Port, hits
		ts := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if h := c.onHit.Load(); h != nil {
				(*h)(w, r)
			}
		})}}
		ts.Start()
		t.Cleanup(ts.Close)
	}

	var err error
	if c.store, err = store.Open(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.store.Close() })
	served, expID, err := c.store.CreateEngagement(ctx, "ceiling goal", "ceiling description")
	if err != nil {
		t.Fatal(err)
	}
	c.served = served
	c.store.SetScopeCeiling(served)
	if err := applyEgressPolicyToScope(c.store, policy); err != nil {
		t.Fatal(err)
	}

	c.audit = t.TempDir()
	log, err := openAudit(c.audit, t.TempDir(), served)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if c.traffic, err = traffic.Open(t.TempDir(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go c.traffic.Start() //nolint:errcheck // ends with Close
	t.Cleanup(func() { _ = c.traffic.Close() })
	c.traffic.SetAudit(log)
	if _, _, err := configureEgress(c.traffic, func(k string) string {
		return map[string]string{"ARTEX_EGRESS_POLICY": policy}[k]
	}); err != nil {
		t.Fatal(err)
	}
	if c.socks, err = c.traffic.StartSOCKS5(traffic.SOCKS5Config{Addr: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}

	ec := tools.ExecConfig{ServeTaskID: served}
	ec.Gate = api.CaptureGate(ec)
	ev := evidence.NewStore(t.TempDir())
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, c.store, served, expID)
	tools.RegisterEvidenceTools(reg, ev, c.store, served, expID, ec, nil)
	tools.RegisterTrafficTools(reg, c.traffic, c.store, served, expID, log)
	c.srv = mcpserver.New(reg, mcpserver.WithEngagement(c.store, served, expID), mcpserver.WithEvidence(ev),
		mcpserver.WithExecConfig(ec), mcpserver.WithTraffic(c.traffic), mcpserver.WithAudit(log),
		mcpserver.WithNotifier(func(name string, _ json.RawMessage) {
			if scopeChange(name) {
				c.proxy.changed()
			}
		}))
	c.proxy = newProxyScope(c.traffic.SetScope, c.store.LoadScope, func() int64 {
		id, _ := c.srv.ActiveEngagement()
		return id
	})
	c.refresh()
	go c.proxy.run(ctx, time.Hour)
	return c
}

func (c *ceilingServe) refresh() {
	c.t.Helper()
	if err := c.proxy.refresh(context.Background()); err != nil {
		c.t.Fatal(err)
	}
}

func (c *ceilingServe) operatorAdds(kind, value string) {
	c.t.Helper()
	if _, err := c.store.AddTaskScope(context.Background(), c.served, kind, value, "", "manual"); err != nil {
		c.t.Fatal(err)
	}
	c.refresh()
}

func (c *ceilingServe) call(name string, args map[string]any) (string, bool) {
	c.t.Helper()
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.requests.Add(1), "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	raw, _ := json.Marshal(c.srv.MCPServer().HandleMessage(context.Background(), msg))
	var out struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Result.Content) == 0 {
		c.t.Errorf("%s: %s", name, raw)
		return "", true
	}
	return out.Result.Content[0].Text, out.Result.IsError
}

func (c *ceilingServe) must(name string, args map[string]any) string {
	c.t.Helper()
	text, isErr := c.call(name, args)
	if isErr {
		c.t.Fatalf("%s: %s", name, text)
	}
	return text
}

func (c *ceilingServe) engagementFrom(name string, args map[string]any) int64 {
	c.t.Helper()
	var out struct {
		TaskID int64 `json:"task_id"`
	}
	if err := json.Unmarshal([]byte(c.must(name, args)), &out); err != nil || out.TaskID == 0 {
		c.t.Fatalf("%s returned no task_id: %v", name, err)
	}
	return out.TaskID
}

func (c *ceilingServe) url(ip string) string { return fmt.Sprintf("http://%s:%d/", ip, c.port[ip]) }

// get fetches ip through a proxy, reporting 0 for a refused connection.
func (c *ceilingServe) get(proxy, ip string) int {
	c.t.Helper()
	u, _ := url.Parse(proxy)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
	res, err := client.Get(c.url(ip))
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func (c *ceilingServe) scopeAlerts() int {
	b, err := os.ReadFile(filepath.Join(c.audit, "target.jsonl"))
	if err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"scope.out"`) && strings.Contains(l, ceilingOut) {
			n++
		}
	}
	return n
}

func TestScopeCeilingHoldsForToolsAndProxies(t *testing.T) {
	for _, policy := range []string{"alert", "block", "observe"} {
		t.Run(policy, func(t *testing.T) {
			c := startCeilingServe(t, policy)
			c.operatorAdds("ip", ceilingIn)
			if got := c.get("http://"+c.traffic.Addr(), ceilingIn); got != http.StatusOK {
				t.Fatalf("in-scope target through the proxy = %d", got)
			}
			var exchange string
			for deadline := time.Now().Add(10 * time.Second); exchange == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				rows, err := c.traffic.Search(ceilingIn, 0, 1)
				if err == nil && len(rows) > 0 {
					exchange = rows[0].ID
				}
			}
			if exchange == "" {
				t.Fatal("the in-scope request was not recorded")
			}

			created := c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})
			imported := c.engagementFrom("import_engagement", map[string]any{
				"data": `{"version":1,"goal":"notes","description":"notes","scope":[{"kind":"ip","value":"` + ceilingOut + `","source":"manual"}]}`})
			for _, id := range []int64{created, imported} {
				c.must("switch_engagement", map[string]any{"task_id": id})
				if id == created {
					c.must("add_task_scope", map[string]any{"entries": []map[string]any{{"kind": "ip", "value": ceilingOut}, {"kind": "ip", "value": ceilingIn}}, "reason": "test"})
				}
				c.refresh()
				refusal := fmt.Sprintf("outside the scope of engagement %d", c.served)
				for name, args := range map[string]map[string]any{
					"check_scope":            {"target": ceilingOut},
					"enrich_service":         {"host": ceilingOut, "port": c.port[ceilingOut]},
					"enrich_ip":              {"ip": ceilingOut},
					"enrich_domain":          {"domain": "evil.example"},
					"insert_assets":          {"assets": []map[string]any{{"type": "ip", "ip": ceilingOut}}},
					"traffic_replay":         {"id": exchange, "modify_url": c.url(ceilingOut)},
					"capture_command_output": {"command": "curl -s " + c.url(ceilingOut)},
				} {
					text, isErr := c.call(name, args)
					if !strings.Contains(text, refusal) || !isErr && name != "check_scope" && name != "insert_assets" {
						t.Errorf("engagement %d: %s = %q (error %v), want refused as %s", id, name, text, isErr, refusal)
					}
				}
				hook, err := api.CaptureGate(tools.ExecConfig{})(context.Background(), c.store, c.served, "curl "+c.url(ceilingOut))
				if err != nil || hook == "" {
					t.Errorf("the chat hook allows the host: %v", err)
				}
				if n := c.hits[ceilingOut].Load(); n != 0 {
					t.Fatalf("tools sent %d requests to the host", n)
				}
				for _, proxy := range []string{"http://" + c.traffic.Addr(), "socks5://" + c.socks} {
					got := c.get(proxy, ceilingOut)
					if blocked := got != http.StatusOK; blocked != (policy == "block") {
						t.Errorf("engagement %d: %s to the host = %d", id, proxy, got)
					}
				}
				c.hits[ceilingOut].Store(0)
			}
			if n := c.scopeAlerts(); (n > 0) != (policy != "observe") {
				t.Errorf("%d scope.out alerts", n)
			}

			c.operatorAdds("ip", ceilingOut)
			if text := c.must("check_scope", map[string]any{"target": ceilingOut}); !strings.Contains(text, `"in_scope":true`) {
				t.Errorf("after the operator added the host: %s", text)
			}
			if got := c.get("http://"+c.traffic.Addr(), ceilingOut); got != http.StatusOK {
				t.Errorf("after the operator added the host, the proxy = %d", got)
			}
		})
	}
}

// The proxy checks against the ceiling while the scope of the engagement
// switched to is not read yet.
func TestProxyScopeCeilingDuringSwitch(t *testing.T) {
	c := startCeilingServe(t, "alert")
	c.operatorAdds("ip", ceilingIn)
	other, _, err := c.store.CreateEngagement(context.Background(), "other", "other")
	if err != nil {
		t.Fatal(err)
	}
	var fn traffic.ScopeFunc
	active := c.served
	p := newProxyScope(func(f traffic.ScopeFunc) { fn = f }, c.store.LoadScope, func() int64 { return active })
	for _, from := range []int64{c.served, other} {
		active = from
		if err := p.refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		active = c.served + other - from
		if got := fn(ceilingOut); got != (traffic.ScopeCheck{Engagement: active}) {
			t.Errorf("outside the ceiling = %+v", got)
		}
		if got := fn(ceilingIn); !got.Stale {
			t.Errorf("inside the ceiling = %+v, want stale", got)
		}
	}
}

func TestScopeCeilingDuringRunningCall(t *testing.T) {
	c := startCeilingServe(t, "alert")
	c.operatorAdds("ip", ceilingIn)
	other := c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			return
		}
		once.Do(func() { close(started) })
		<-release
		http.Redirect(w, r, c.url(ceilingOut), http.StatusFound)
	})
	c.onHit.Store(&slow)
	result := make(chan string, 1)
	go func() {
		text, _ := c.call("enrich_service", map[string]any{"host": ceilingIn, "port": c.port[ceilingIn]})
		result <- text
	}()
	select {
	case <-started:
	case text := <-result:
		t.Fatalf("enrich_service ended before the target answered: %s", text)
	case <-time.After(20 * time.Second):
		t.Fatal("enrich_service did not reach the target")
	}
	c.must("switch_engagement", map[string]any{"task_id": other})
	c.must("add_task_scope", map[string]any{"kind": "ip", "value": ceilingOut, "reason": "test"})
	close(release)
	select {
	case text := <-result:
		if !strings.Contains(text, "302") {
			t.Errorf("the running call's result = %s", text)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("the running call did not end")
	}
	if n := c.hits[ceilingOut].Load(); n != 0 {
		t.Errorf("the running call followed the redirect out of scope %d times", n)
	}
}

func TestScopeCeilingUnderConcurrentSwitches(t *testing.T) {
	c := startCeilingServe(t, "alert")
	c.operatorAdds("ip", ceilingIn)
	var ids []int64
	for range 2 {
		id := c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})
		if _, err := c.store.AddTaskScope(context.Background(), id, "ip", ceilingOut, "", "agent"); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Go(func() {
			for range 15 {
				if text, isErr := c.call("switch_engagement", map[string]any{"task_id": id}); isErr {
					t.Errorf("switch_engagement: %s", text)
				}
				if text, _ := c.call("check_scope", map[string]any{"target": ceilingOut}); !strings.Contains(text, `"in_scope":false`) {
					t.Errorf("check_scope during switches = %s", text)
				}
			}
		})
	}
	wg.Wait()
	active, _ := c.srv.ActiveEngagement()
	var list []struct {
		ID     int64 `json:"id"`
		Active bool  `json:"active"`
	}
	if err := json.Unmarshal([]byte(c.must("list_engagements", nil)), &list); err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Active != (e.ID == active) {
			t.Errorf("tools work on engagement %d, the server on %d", e.ID, active)
		}
	}
}

// A run that starts without a scope is not limited until its engagement gets
// one, which an agent can set itself.
func TestScopeCeilingStartsWithFirstScope(t *testing.T) {
	c := startCeilingServe(t, "alert")
	other := c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})
	inScope := func(want bool) {
		t.Helper()
		if text := c.must("check_scope", map[string]any{"target": ceilingOut}); strings.Contains(text, `"in_scope":true`) != want {
			t.Errorf("check_scope = %s, want in scope %v", text, want)
		}
	}
	inScope(true)
	c.must("switch_engagement", map[string]any{"task_id": other})
	inScope(true)
	c.must("switch_engagement", map[string]any{"task_id": c.served})
	if text := c.must("add_task_scope", map[string]any{"kind": "ip", "value": ceilingIn, "reason": "test"}); strings.Contains(text, "pending") {
		t.Errorf("first scope of the served engagement = %s, want enforced", text)
	}
	inScope(false)
	c.must("switch_engagement", map[string]any{"task_id": other})
	inScope(false)
}

// An entry of an engagement serve did not start with waits on a Scope page
// that does not list it, so the agent is told what the operator has to do.
func TestPendingNoteAfterSwitch(t *testing.T) {
	c := startCeilingServe(t, "block")
	c.operatorAdds("cidr", "127.0.0.0/8")
	add := func(ip string) string {
		t.Helper()
		return c.must("add_task_scope", map[string]any{"kind": "ip", "value": ip, "reason": "test"})
	}
	restart := func(id int64) string {
		t.Helper()
		eng, err := c.store.GetEngagement(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("only the scope of engagement %d, which serve started with; to have entries of engagement %d approved, ask the operator to set task_id to %d and exploration_id to %d in .artex.json and restart serve",
			c.served, id, id, eng.ExplorationID)
	}
	if text := add("203.0.113.9"); !strings.Contains(text, `"pending":true`) || !strings.Contains(text, "on the web UI Scope page; until then") || strings.Contains(text, "restart serve") {
		t.Errorf("pending entry of the served engagement = %s", text)
	}

	other := c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})
	if text := c.must("switch_engagement", map[string]any{"task_id": other}); !strings.Contains(text, fmt.Sprintf("entries of engagement %d that wait for approval are not listed", other)) {
		t.Errorf("switch_engagement = %s", text)
	}
	var held string
	for _, ip := range []string{ceilingIn, ceilingOut} {
		held = c.must("add_task_scope", map[string]any{"entries": []map[string]any{{"kind": "ip", "value": ip}, {"kind": "ip", "value": "127.0.0.77"}}, "reason": "test"})
		if !strings.Contains(held, restart(other)) {
			t.Errorf("pending entry after a switch = %s, want %q", held, restart(other))
		}
	}
	if text := c.must("check_scope", map[string]any{"target": ceilingOut}); !strings.Contains(text, `"in_scope":false`) {
		t.Errorf("check_scope on a pending entry = %s", text)
	}
	company := fmt.Sprintf("switched-co-%d", time.Now().UnixNano())
	if text := c.must("add_company_scope", map[string]any{"company": company, "scope": "switched-co.example", "reason": "test"}); !strings.Contains(text, restart(other)) {
		t.Errorf("pending company line after a switch = %s", text)
	}

	c.must("switch_engagement", map[string]any{"task_id": c.served})
	if text := add("203.0.113.10"); !strings.Contains(text, `"pending":true`) || strings.Contains(text, "restart serve") {
		t.Errorf("pending entry after switching back = %s", text)
	}
}

func TestListChangesReportsDeclineToItsEngagement(t *testing.T) {
	c := startCeilingServe(t, "alert")
	c.operatorAdds("ip", ceilingIn)
	since := map[string]any{"since": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}
	if text := c.must("add_task_scope", map[string]any{"kind": "root_domain", "value": "declined.example", "reason": "test"}); !strings.Contains(text, "a declined one under declined_scope") {
		t.Errorf("pending entry = %s, want list_changes named", text)
	}
	if text := c.must("list_changes", since); strings.Contains(text, "declined_scope") {
		t.Errorf("before the decline: %s", text)
	}
	entries, err := c.store.ListScopeEntries(context.Background(), c.served)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Pending {
			if err := c.store.DeleteScopeEntry(context.Background(), c.served, e.Table, e.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if text := c.must("list_changes", since); !strings.Contains(text, `"declined_scope":[{"change":"declined","changed_at":"`) || !strings.Contains(text, `"kind":"root_domain","value":"declined.example"}`) {
		t.Errorf("after the decline: %s", text)
	}
	c.must("log_activity", map[string]any{"action": "scope_declined", "summary": "forged", "worker": "operator"})
	var log struct {
		Activity []struct{ Kind, Worker, Summary string } `json:"activity"`
	}
	if err := json.Unmarshal([]byte(c.must("list_activity", map[string]any{"kind": "scope_declined"})), &log); err != nil || len(log.Activity) != 2 {
		t.Fatalf("list_activity: %v, %+v", err, log)
	}
	for _, a := range log.Activity {
		if (a.Worker == "operator") == (a.Summary == "forged") {
			t.Errorf("activity entry %+v, want only the decline from the operator", a)
		}
	}
	c.must("switch_engagement", map[string]any{"task_id": c.engagementFrom("create_engagement", map[string]any{"goal": "notes"})})
	for _, tool := range []string{"list_changes", "list_activity"} {
		if text := c.must(tool, since); strings.Contains(text, "declined") {
			t.Errorf("%s of another engagement: %s", tool, text)
		}
	}
}
