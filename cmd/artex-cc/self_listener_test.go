package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/enrich"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// The server's own tools reach other ports on loopback, where labs run, but
// none of its own listeners, whatever the scope says.
func TestToolsCannotReachOwnListeners(t *testing.T) {
	c := startCeilingServe(t, "alert")
	var own atomic.Int32
	ui := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { own.Add(1) }))
	defer ui.Close()
	_, uiPort, _ := net.SplitHostPort(ui.Listener.Addr().String())
	_, proxyPort, _ := net.SplitHostPort(c.traffic.Addr())
	_, socksPort, _ := net.SplitHostPort(c.socks)

	refusals := internalRefusals(os.Getenv("ARTEX_TEST_PG"), []string{ui.Listener.Addr().String(), c.traffic.Addr(), c.socks},
		func(ctx context.Context) ([]tools.ScopeRule, error) { return c.store.ListScopeRules(ctx, c.served) })
	c.traffic.SetRefusals(refusals)
	enrich.DialControl = c.traffic.ProbeControl
	defer func() { enrich.DialControl = nil }()

	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.UserAgent() != "Go-http-client/1.1" {
			http.Redirect(w, r, "http://localhost:"+uiPort+"/api/approvals", http.StatusFound)
		}
	})
	if got := c.get("http://"+c.traffic.Addr(), ceilingIn); got != http.StatusOK {
		t.Fatalf("a lab on loopback through the proxy = %d", got)
	}
	var exchange string
	for deadline := time.Now().Add(10 * time.Second); exchange == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if rows, err := c.traffic.Search(ceilingIn, 0, 1); err == nil && len(rows) > 0 {
			exchange = rows[0].ID
		}
	}
	if exchange == "" {
		t.Fatal("the request was not recorded")
	}

	const refusal = "one of this ARTEX server's own listeners"
	check := func(scope string) {
		t.Helper()
		for _, port := range []string{uiPort, proxyPort, socksPort} {
			for _, host := range []string{"127.0.0.1", "127.0.0.2", "localhost", "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0"} {
				text, _ := c.call("traffic_replay", map[string]any{"id": exchange, "modify_method": "DELETE", "modify_url": "http://" + host + ":" + port + "/api/intercept/rules/1", "modify_headers": map[string]any{"Host": ""}})
				if !strings.Contains(text, refusal) {
					t.Errorf("%s: replay to %s:%s = %s", scope, host, port, text)
				}
			}
			var n int
			_, _ = fmt.Sscan(port, &n)
			for _, scheme := range []string{"http", "https"} {
				text, _ := c.call("enrich_service", map[string]any{"host": "127.0.0.1", "port": n, "scheme": scheme})
				if !strings.Contains(text, refusal) {
					t.Errorf("%s: %s probe of port %s = %s", scope, scheme, port, text)
				}
			}
		}
		c.onHit.Store(&redirect)
		text, _ := c.call("enrich_service", map[string]any{"host": ceilingIn, "port": c.port[ceilingIn]})
		c.onHit.Store(nil)
		if !strings.Contains(text, refusal) {
			t.Errorf("%s: probe redirected to the own listener = %s", scope, text)
		}
		if n := own.Load(); n != 0 {
			t.Fatalf("%s: %d requests reached the own listener", scope, n)
		}
		for name, args := range map[string]map[string]any{
			"traffic_replay": {"id": exchange, "modify_url": c.url(ceilingIn)},
			"enrich_service": {"host": ceilingIn, "port": c.port[ceilingIn]},
		} {
			before := c.hits[ceilingIn].Load()
			if text, isErr := c.call(name, args); isErr || c.hits[ceilingIn].Load() == before {
				t.Errorf("%s: %s did not reach the lab on loopback: %s", scope, name, text)
			}
		}
	}
	check("no scope")
	for _, e := range [][2]string{{"cidr", "127.0.0.0/8"}, {"ip", "::1"}, {"subdomain", "localhost"}, {"ip", "0.0.0.0"}, {"cidr", "::ffff:127.0.0.0/104"}} {
		if _, err := c.store.AddTaskScope(context.Background(), c.served, e[0], e[1], "", "manual"); err != nil {
			t.Fatalf("%v: %v", e, err)
		}
	}
	c.refresh()
	check("loopback in scope")

	b, err := os.ReadFile(filepath.Join(c.audit, "agent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, by := range []string{"recording proxy refused 127.0.0.1:" + uiPort, "enrichment probe refused 127.0.0.1:" + uiPort} {
		if !strings.Contains(string(b), by) {
			t.Errorf("no alert %q", by)
		}
	}
}
