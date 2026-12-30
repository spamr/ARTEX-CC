package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestScopeRoutesApprovePendingEntry(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-scope goal", "api-scope description")
	if err != nil {
		t.Fatal(err)
	}
	changed := 0
	h := New(s, nil, taskID, expID, WithScopeChanged(func() { changed++ })).Handler()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := do(http.MethodPost, "/api/scope", `{"kind":"root_domain","value":"api-scope.example","reason":"rules of engagement"}`); rec.Code != http.StatusOK {
		t.Fatalf("add: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/scope", `{"kind":"cidr","value":"not-a-cidr"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid add: %d, want 400", rec.Code)
	}
	if pending, err := s.AddTaskScope(ctx, taskID, "root_domain", "api-scope-extra.example", "agent proposal", "agent"); err != nil || !pending {
		t.Fatalf("agent widening: pending=%v err=%v, want pending", pending, err)
	}

	rec := do(http.MethodGet, "/api/scope", "")
	var got struct {
		Entries []tools.ScopeEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var proposal tools.ScopeEntry
	for _, e := range got.Entries {
		switch e.Value {
		case "api-scope.example":
			if e.Pending || e.Source != "manual" {
				t.Errorf("operator entry = %+v, want enforced manual", e)
			}
		case "api-scope-extra.example":
			proposal = e
		}
	}
	if !proposal.Pending {
		t.Fatalf("entries = %+v, want the agent entry pending", got.Entries)
	}

	if rec := do(http.MethodPost, "/api/scope/bogus/1/approve", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad table: %d, want 400", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/scope/task/999999999/approve", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown id: %d, want 404", rec.Code)
	}
	if ok, _, _, _ := s.IsInScope(ctx, taskID, "www.api-scope-extra.example"); ok {
		t.Fatal("pending entry is enforced before approval")
	}
	path := "/api/scope/task/" + strconv.FormatInt(proposal.ID, 10)
	if rec := do(http.MethodPost, path+"/approve", ""); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	if ok, _, _, _ := s.IsInScope(ctx, taskID, "www.api-scope-extra.example"); !ok {
		t.Error("approved entry is not enforced")
	}
	if rec := do(http.MethodDelete, path, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if ok, _, _, _ := s.IsInScope(ctx, taskID, "www.api-scope-extra.example"); ok {
		t.Error("deleted entry is still enforced")
	}
	if changed != 3 {
		t.Errorf("scope change callback ran %d times, want 3: add, approve and delete, not the failed calls", changed)
	}
}

func TestScopeRoutesMarkBroadEntryIgnored(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-scope-broad goal", "api-scope-broad description")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `INSERT INTO task_scope (task_id, kind, net, source) VALUES ($1, 'cidr', '0.0.0.0/0', 'manual')`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "api-scope-broad.example", "", "manual"); err != nil {
		t.Fatal(err)
	}
	h := New(s, nil, taskID, expID).Handler()
	list := func() map[string]tools.ScopeEntry {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scope", nil))
		var got struct {
			Entries []tools.ScopeEntry `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		out := map[string]tools.ScopeEntry{}
		for _, e := range got.Entries {
			out[e.Value] = e
		}
		return out
	}

	entries := list()
	broad, ok := entries["0.0.0.0/0"]
	if !ok || !strings.Contains(broad.Ignored, "too broad") {
		t.Fatalf("broad entry = %+v, want ignored as too broad", broad)
	}
	if e := entries["api-scope-broad.example"]; e.Ignored != "" {
		t.Errorf("narrow entry ignored: %q", e.Ignored)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/scope/task/"+strconv.FormatInt(broad.ID, 10), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := list()["0.0.0.0/0"]; ok {
		t.Error("ignored entry still listed after removal")
	}
}

func TestScopeRouteReportsMissingEngagement(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-scope-missing goal", "api-scope-missing description")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "api-scope-missing.example", "", "manual"); err != nil {
		t.Fatal(err)
	}
	get := func(h http.Handler) (int, map[string]json.RawMessage) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scope", nil))
		var body map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return rec.Code, body
	}

	h := New(s, nil, taskID, expID).Handler()
	code, body := get(h)
	var entries []tools.ScopeEntry
	if err := json.Unmarshal(body["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK || len(body) != 1 || len(entries) != 1 || entries[0].Value != "api-scope-missing.example" {
		t.Fatalf("live engagement: %d %v, want 200 with only its entries", code, body)
	}

	code, body = get(New(s, nil, 0, 0).Handler())
	if code != http.StatusOK || len(body) != 1 || string(body["entries"]) != "[]" {
		t.Fatalf("no engagement: %d %v, want 200 with no entries", code, body)
	}

	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	code, body = get(h)
	var msg string
	_ = json.Unmarshal(body["error"], &msg)
	want := "engagement " + strconv.FormatInt(taskID, 10) + " does not exist"
	if code != http.StatusNotFound || !strings.HasPrefix(msg, want) || body["entries"] != nil {
		t.Fatalf("deleted engagement: %d %v, want 404 with an error starting %q", code, body, want)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/scope", strings.NewReader(`{"kind":"root_domain","value":"api-scope-missing.example"}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not found") {
		t.Errorf("add to deleted engagement: %d %s, want 400 not found", rec.Code, rec.Body.String())
	}
}

// The scope gate on Bash and capture_command_output commands refuses an
// address with a zone, which wget and git also read as a percent-encoded
// character: ::ffff:192.0.2.5%30 is 192.0.2.50 to them.
func TestCommandGateZonedAddress(t *testing.T) {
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
	taskID, _, err := s.CreateEngagement(ctx, "gate-zone goal", "gate-zone description")
	if err != nil {
		t.Fatal(err)
	}
	for kind, value := range map[string]string{"root_domain": "client.example", "cidr": "2001:db8:1::/48", "ip": "192.0.2.5"} {
		if _, err := s.AddTaskScope(ctx, taskID, kind, value, "", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	list := filepath.Join(t.TempDir(), "urls.txt")
	if err := os.WriteFile(list, []byte("http://[::ffff:192.0.2.5%30]/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gate := CaptureGate(tools.ExecConfig{})
	check := func(task int64, cmd string, blocked bool) {
		t.Helper()
		msg, err := gate(ctx, s, task, cmd)
		if err != nil {
			t.Fatal(err)
		}
		if (msg != "") != blocked {
			t.Errorf("%s: blocked %v (%s), want %v", cmd, msg != "", msg, blocked)
		}
	}
	for _, cmd := range []string{
		"nmap -6 ::ffff:192.0.2.5",
		"curl http://www.client.example/",
		`H='::ffff:192.0.2.5'; wget -qO- "http://[$H]/"`,
	} {
		check(taskID, cmd, false)
	}
	for _, cmd := range []string{
		"nmap -6 2001:db8:1::9%eth0",
		"nmap -6 2001:db8:1::9%br-1a2b3c4d5e6f",
		"nmap -6 2001:db8:1::9%1/120",
		"nmap -6 2001:db8:1::9%1/32",
		"nmap -6 2001:db8:1::9/32",
		"nmap -6 ::ffff:192.0.2.5%1",
		"nmap -6 ::ffff:192.0.2.5%1/120",
		"nmap -6 ::ffff:192.0.2.5%eth0/104",
		"nmap -6 ::ffff:192.0.2.5%1,203.0.113.9",
		"nmap -6 ::ffff:192.0.2.5%1-203.0.113.9",
		"nmap -6 2001:db8:1::9%1-2001:db8:ffff::1",
		"nmap -6 '2001:db8:1::9%1 2001:db8:ffff::1'",
		"curl -g 'http://[2001:db8:1::9%251,2001:db8:ffff::1]/'",
		"T=::ffff:192.0.2.5%1/120; nmap -6 $T",
		"echo ::ffff:192.0.2.5%1/120 | nmap -6 -iL -",
		"curl 'http://[2001:db8:1::9%25eth0]/'",
		"curl -g 'http://[::ffff:203.0.113.9%25.client.example]/'",
		"curl -g 'http://[::ffff:203.0.113.9%.client.example]/'",
		"curl 'http://[2001:db8::9%25.client.example]:8080/x'",
		"curl '[2001:db8::9%25x.client.example]'",
		"wget 'http://[2001:db8::9%.client.example]/'",
		"ncat 2001:db8::9%.client.example 80",
		"nmap -6 2001:db8::9%.client.example",
		"ping6 2001:db8::9%x.client.example",
		"ssh 'root@2001:db8::9%.client.example'",
		"socat - 'TCP6:[2001:db8::9%.client.example]:80'",
		"T='2001:db8::9%.client.example'; ncat $T 80",
		"python3 -c 'import socket; socket.create_connection((\"2001:db8::9%.client.example\", 80))'",
		`H='::ffff:192.0.2.5%30'; wget -qO- "http://[$H]/"`,
		`H='::ffff:192.0.2.5%30'; git ls-remote "git://[$H]/x"`,
		`for H in '::ffff:192.0.2.5%30' '2001:db8:1::5%30'; do wget "http://[$H]/"; done`,
		`for i in 0 1; do wget "http://[::ffff:192.0.2.5%3$i]/"; done`,
		"wget -qO- -i " + list,
		"wget 'http://[::ffff:192.0.2.5%30]/'",
	} {
		check(taskID, cmd, true)
	}
	open, _, err := s.CreateEngagement(ctx, "gate-zone open goal", "gate-zone open description")
	if err != nil {
		t.Fatal(err)
	}
	check(open, "nmap -6 fe80::1%eth0", false)
}

func TestScopeRouteNamesActiveEngagement(t *testing.T) {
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
	served, expID, err := s.CreateEngagement(ctx, "api-scope-served goal", "d")
	if err != nil {
		t.Fatal(err)
	}
	other, otherExp, err := s.CreateEngagement(ctx, "api-scope-active goal", "d")
	if err != nil {
		t.Fatal(err)
	}
	active := served
	h := New(s, nil, served, expID, WithActiveEngagement(func() int64 { return active })).Handler()
	get := func() string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scope", nil))
		return rec.Body.String()
	}
	if body := get(); strings.Contains(body, `"active"`) {
		t.Errorf("on the served engagement: %s", body)
	}
	active = other
	want := fmt.Sprintf(`"active":{"exploration_id":%d,"goal":"api-scope-active goal","id":%d,"served":%d}`, otherExp, other, served)
	if body := get(); !strings.Contains(body, want) {
		t.Errorf("after a switch: %s, want %s", body, want)
	}
}
