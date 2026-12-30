package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func addScope(t *testing.T, s *Store, taskID int64, kind, value, source string) bool {
	t.Helper()
	pending, err := s.AddTaskScope(context.Background(), taskID, kind, value, "test", source)
	if err != nil {
		t.Fatalf("AddTaskScope(%s %s): %v", kind, value, err)
	}
	return pending
}

func scopeEntry(t *testing.T, s *Store, taskID int64, value string) tools.ScopeEntry {
	t.Helper()
	entries, err := s.ListScopeEntries(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Value == value {
			return e
		}
	}
	t.Fatalf("no scope entry %q in %+v", value, entries)
	return tools.ScopeEntry{}
}

func TestAgentScopeWideningIsPending(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "scope-pending")

	if addScope(t, s, taskID, "root_domain", "pending-own.example", "agent") {
		t.Error("first host entry on an unrestricted task is pending, want enforced")
	}
	if !addScope(t, s, taskID, "root_domain", "pending-evil.example", "agent") {
		t.Error("agent entry widening a restricted task is enforced, want pending")
	}
	if addScope(t, s, taskID, "keyword", "pending keyword", "agent") {
		t.Error("keyword entry is pending, want enforced")
	}
	assertInScope(t, s, taskID, "www.pending-own.example", true)
	assertInScope(t, s, taskID, "www.pending-evil.example", false)

	rules, err := s.ListScopeRules(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Value == "pending-evil.example" {
			t.Errorf("ListScopeRules includes the pending entry: %+v", rules)
		}
	}

	if !addScope(t, s, taskID, "root_domain", "pending-evil.example", "agent") {
		t.Error("re-adding a pending entry as an agent enforced it")
	}
	e := scopeEntry(t, s, taskID, "pending-evil.example")
	if !e.Pending || e.Table != "task" || e.Source != "agent" || e.Reason != "test" {
		t.Errorf("entry = %+v, want a pending agent task entry", e)
	}

	if err := s.ApproveScopeEntry(ctx, taskID+1000, "task", e.ID); !errors.Is(err, tools.ErrScopeEntryNotFound) {
		t.Errorf("approve under another task: err = %v, want ErrScopeEntryNotFound", err)
	}
	if err := s.ApproveScopeEntry(ctx, taskID, "task", e.ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, taskID, "www.pending-evil.example", true)

	if addScope(t, s, taskID, "cidr", "10.91.0.0/16", "manual") {
		t.Error("manual entry is pending, want enforced")
	}
	assertInScope(t, s, taskID, "10.91.1.1", true)

	if !addScope(t, s, taskID, "ip", "10.92.0.1", "agent") {
		t.Fatal("agent ip entry is enforced, want pending")
	}
	if addScope(t, s, taskID, "ip", "10.92.0.1", "manual") {
		t.Error("operator re-adding a pending entry left it pending")
	}
	assertInScope(t, s, taskID, "10.92.0.1", true)

	ip := scopeEntry(t, s, taskID, "10.92.0.1/32")
	if err := s.DeleteScopeEntry(ctx, taskID, "task", ip.ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, taskID, "10.92.0.1", false)
}

func wholeCallStore(s *Store) *Store {
	c := *s
	c.SetFirstScopeCallWhole(true)
	return &c
}

func addScopes(t *testing.T, s *Store, taskID int64, source string, kindValues ...string) []tools.ScopeResult {
	t.Helper()
	var entries []tools.ScopeInput
	for i := 0; i < len(kindValues); i += 2 {
		entries = append(entries, tools.ScopeInput{Kind: kindValues[i], Value: kindValues[i+1]})
	}
	res, err := s.AddTaskScopes(context.Background(), taskID, entries, "test", source)
	if err != nil {
		t.Fatalf("AddTaskScopes(%q): %v", kindValues, err)
	}
	if len(res) != len(entries) {
		t.Fatalf("AddTaskScopes(%q) = %d results", kindValues, len(res))
	}
	return res
}

func TestAgentFirstScopeCallTakesEffectWhole(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	taskID, _ := testEngagement(t, s, "scope-first-call")
	company := fmt.Sprintf("first-call-co-%d", time.Now().UnixNano())
	addScopedCompany(t, s, company, company+".example")

	// 10.96.1.5/24 passes validation and fails in PostgreSQL, which refuses
	// host bits in a cidr.
	res := addScopes(t, s, taskID, "agent",
		"root_domain", "com",
		"keyword", "first call",
		"root_domain", "https://first-own.example/",
		"cidr", "10.96.1.5/24",
		"ip", "10.96.0.5",
		"bogus", "x",
		"company", company,
		"company", "no such company",
		"subdomain", "app.first-two.example",
	)
	for i, wantErr := range []bool{true, false, false, true, false, true, false, true, false} {
		if (res[i].Err != nil) != wantErr || res[i].Pending {
			t.Errorf("entry %d = %+v, want error %v and not pending", i, res[i], wantErr)
		}
	}
	if res[2].Rule != "first-own.example" || res[4].Rule != "10.96.0.5/32" {
		t.Errorf("rules = %q, %q", res[2].Rule, res[4].Rule)
	}
	for _, target := range []string{"first-own.example", "10.96.0.5", company + ".example", "app.first-two.example"} {
		assertInScope(t, s, taskID, target, true)
	}
	for _, target := range []string{"first-two.example", "10.96.1.5", "10.96.0.6", "evil.example"} {
		assertInScope(t, s, taskID, target, false)
	}

	res = addScopes(t, s, taskID, "agent", "root_domain", "first-later.example", "ip", "10.96.2.5", "keyword", "later", "ip", "10.96.0.5")
	for i, want := range []bool{true, true, false, false} {
		if res[i].Err != nil || res[i].Pending != want {
			t.Errorf("second call entry %d = %+v, want pending %v", i, res[i], want)
		}
	}
	assertInScope(t, s, taskID, "first-later.example", false)
	assertInScope(t, s, taskID, "10.96.2.5", false)

	addScopes(t, s, taskID, "manual", "root_domain", "first-later.example", "ip", "10.96.2.5")
	assertInScope(t, s, taskID, "first-later.example", true)
	assertInScope(t, s, taskID, "10.96.2.5", true)
}

func TestAgentScopeCallOnRestrictedTaskIsPending(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	byOperator, _ := testEngagement(t, s, "scope-call-operator")
	addScope(t, s, byOperator, "ip", "10.97.0.1", "manual")
	byCompany, _ := testEngagement(t, s, "scope-call-company")
	if _, err := s.Exec(`UPDATE tasks SET company_id = $1 WHERE id = $2`,
		addScopedCompany(t, s, fmt.Sprintf("scope-call-co-%d", time.Now().UnixNano())), byCompany); err != nil {
		t.Fatal(err)
	}
	for _, taskID := range []int64{byOperator, byCompany} {
		for i, r := range addScopes(t, s, taskID, "agent", "root_domain", "call-a.example", "root_domain", "call-b.example") {
			if r.Err != nil || !r.Pending {
				t.Errorf("task %d entry %d = %+v, want pending", taskID, i, r)
			}
		}
		assertInScope(t, s, taskID, "call-a.example", false)
		assertInScope(t, s, taskID, "call-b.example", false)
	}

	auto := autoApproveStore(s, byOperator)
	for i, r := range addScopes(t, auto, byOperator, "agent", "root_domain", "call-c.example", "root_domain", "call-b.example") {
		if r.Err != nil || r.Pending {
			t.Errorf("auto-approved entry %d = %+v, want enforced", i, r)
		}
	}
	for _, v := range []string{"call-c.example", "call-b.example"} {
		if e := scopeEntry(t, s, byOperator, v); e.Pending || !e.AutoApproved {
			t.Errorf("entry = %+v, want enforced and auto_approved", e)
		}
	}
}

// An entry can wait for approval on a task whose enforced entries were removed.
func TestAgentFirstScopeCallKeepsWaitingEntries(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		call  []string
		waits bool
	}{
		{"after a new entry", []string{"root_domain", "wait-new.example", "root_domain", "wait-old.example"}, true},
		{"after a refused entry", []string{"root_domain", "com", "root_domain", "wait-old.example"}, false},
		{"first", []string{"root_domain", "wait-old.example", "root_domain", "wait-new.example"}, false},
	} {
		taskID, _ := testEngagement(t, s, "scope-call-waiting")
		addScope(t, s, taskID, "root_domain", "wait-gone.example", "manual")
		if !addScope(t, s, taskID, "root_domain", "wait-old.example", "agent") {
			t.Fatal("agent widening is enforced, want pending")
		}
		if err := s.DeleteScopeEntry(ctx, taskID, "task", scopeEntry(t, s, taskID, "wait-gone.example").ID); err != nil {
			t.Fatal(err)
		}
		addScopes(t, s, taskID, "agent", tc.call...)
		if e := scopeEntry(t, s, taskID, "wait-old.example"); e.Pending != tc.waits {
			t.Errorf("%s: entry = %+v, want pending %v", tc.name, e, tc.waits)
		}
	}
}

func TestConcurrentFirstScopeCalls(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	ctx := context.Background()
	for round := range 5 {
		taskID, _ := testEngagement(t, s, "scope-concurrent-first")
		const calls = 4
		results := make([][]tools.ScopeResult, calls)
		errs := make([]error, calls)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for c := range calls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				results[c], errs[c] = s.AddTaskScopes(ctx, taskID, []tools.ScopeInput{
					{Kind: "root_domain", Value: fmt.Sprintf("first-%d-a.example", c)},
					{Kind: "root_domain", Value: fmt.Sprintf("first-%d-b.example", c)},
				}, "test", "agent")
			}()
		}
		close(start)
		wg.Wait()
		enforced := 0
		for c, res := range results {
			if errs[c] != nil {
				t.Fatal(errs[c])
			}
			if res[0].Err != nil || res[1].Err != nil || res[0].Pending != res[1].Pending {
				t.Errorf("round %d call %d = %+v, want both entries decided alike", round, c, res)
			}
			if !res[0].Pending {
				enforced++
			}
		}
		if enforced != 1 {
			t.Errorf("round %d: %d calls took effect as the first, want 1", round, enforced)
		}
	}
}

// Without SetFirstScopeCallWhole a call gives what one call per entry gives:
// the first host entry takes effect and the others wait.
func TestAgentFirstScopeCallHoldsAllButOneHost(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	company := fmt.Sprintf("held-co-%d", time.Now().UnixNano())
	addScopedCompany(t, s, company, company+".example")

	for name, call := range map[string][]string{
		"hosts":             {"root_domain", "held-a.example", "ip", "10.98.0.1", "cidr", "10.98.1.0/24", "company", company},
		"company first":     {"company", company, "root_domain", "held-a.example"},
		"other kinds first": {"keyword", "acme", "icp", "1", "root_domain", "held-a.example", "keyword", "more", "subdomain", "www.held-b.example"},
		"errors between":    {"root_domain", "com", "cidr", "10.98.1.5/24", "root_domain", "held-a.example", "bogus", "x", "cidr", "10.98.1.5/24", "ip", "10.98.0.1"},
		"duplicates":        {"root_domain", "held-a.example", "root_domain", "https://www.held-a.example/", "ip", "10.98.0.1", "ip", "10.98.0.1:80", "root_domain", "held-a.example"},
		"waiting first":     {"root_domain", "wait.example", "root_domain", "held-a.example", "root_domain", "wait.example"},
		"waiting last":      {"root_domain", "held-a.example", "root_domain", "wait.example"},
		"waiting after bad": {"root_domain", "com", "root_domain", "wait.example", "ip", "10.98.0.1"},
	} {
		for _, autoApprove := range []bool{false, true} {
			result := func(batch bool) (string, []tools.ScopeResult) {
				taskID, _ := testEngagement(t, s, "scope-held")
				addScope(t, s, taskID, "root_domain", "gone.example", "manual")
				addScope(t, s, taskID, "root_domain", "wait.example", "agent")
				if err := s.DeleteScopeEntry(ctx, taskID, "task", scopeEntry(t, s, taskID, "gone.example").ID); err != nil {
					t.Fatal(err)
				}
				st := s
				if autoApprove {
					st = autoApproveStore(s, taskID)
				}
				var res []tools.ScopeResult
				if batch {
					res = addScopes(t, st, taskID, "agent", call...)
				} else {
					for i := 0; i < len(call); i += 2 {
						pending, err := st.AddTaskScope(ctx, taskID, call[i], call[i+1], "test", "agent")
						res = append(res, tools.ScopeResult{Pending: pending, Err: err})
					}
				}
				entries, err := s.ListScopeEntries(ctx, taskID)
				if err != nil {
					t.Fatal(err)
				}
				var stored []string
				for _, e := range entries {
					if e.Table == "task" {
						stored = append(stored, fmt.Sprintf("%s %s pending=%v auto=%v", e.Kind, e.Value, e.Pending, e.AutoApproved))
					}
				}
				return strings.Join(stored, "; "), res
			}
			got, gotRes := result(true)
			want, wantRes := result(false)
			if got != want {
				t.Errorf("%s, auto-approve %v:\n one call stored %s\n one each stored %s", name, autoApprove, got, want)
			}
			enforced := 0
			for i, r := range gotRes {
				if r.Pending != wantRes[i].Pending || (r.Err != nil) != (wantRes[i].Err != nil) {
					t.Errorf("%s, auto-approve %v, entry %d = %+v, want %+v", name, autoApprove, i, r, wantRes[i])
				}
				if r.HeldByPolicy != r.Pending {
					t.Errorf("%s, auto-approve %v, entry %d = %+v, want held by policy when pending", name, autoApprove, i, r)
				}
				if r.Err == nil && !r.Pending && isHostScope(call[2*i]) {
					enforced++
				}
			}
			if name == "hosts" && !autoApprove && enforced != 1 {
				t.Errorf("%d host entries took effect, want 1", enforced)
			}
		}
	}

	taskID, _ := testEngagement(t, s, "scope-held-later")
	addScope(t, s, taskID, "ip", "10.98.0.9", "manual")
	if r := addScopes(t, s, taskID, "agent", "root_domain", "held-a.example"); !r[0].Pending || r[0].HeldByPolicy {
		t.Errorf("entry on a restricted task = %+v, want pending, not held by policy", r[0])
	}
}

func TestAgentCompanyScopeWideningIsPending(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "company-scope-pending")
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("pending-co-%d", suffix)
	own := fmt.Sprintf("pending-co-%d.example", suffix)
	extra := fmt.Sprintf("pending-co-extra-%d.example", suffix)

	companyID, err := s.GetOrCreateCompany(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{own}, "contract"); err != nil || pending != 0 {
		t.Fatalf("lines for an unlinked company: pending=%d err=%v, want 0 pending", pending, err)
	}
	if addScope(t, s, taskID, "company", name, "agent") {
		t.Fatal("first company entry is pending, want enforced")
	}
	assertInScope(t, s, taskID, "www."+own, true)

	added, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{extra, "10.93.0.0/16", "pending keyword"}, "found later")
	if err != nil || added != 3 || pending != 2 {
		t.Fatalf("lines for an enforced company: added=%d pending=%d err=%v, want 3 added, 2 pending", added, pending, err)
	}
	assertInScope(t, s, taskID, "www."+extra, false)
	assertInScope(t, s, taskID, "10.93.0.1", false)

	e := scopeEntry(t, s, taskID, extra)
	if !e.Pending || e.Table != "company" || e.Company != name {
		t.Fatalf("entry = %+v, want a pending company line of %s", e, name)
	}
	if err := s.ApproveScopeEntry(ctx, taskID, "company", e.ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, taskID, "www."+extra, true)

	otherTask, _ := testEngagement(t, s, "company-scope-pending-other")
	cidr := scopeEntry(t, s, taskID, "10.93.0.0/16")
	if err := s.DeleteScopeEntry(ctx, otherTask, "company", cidr.ID); !errors.Is(err, tools.ErrScopeEntryNotFound) {
		t.Errorf("delete through a task that does not name the company: err = %v, want ErrScopeEntryNotFound", err)
	}

	second := fmt.Sprintf("pending-co2-%d", suffix)
	addScopedCompany(t, s, second, fmt.Sprintf("pending-co2-%d.example", suffix))
	if !addScope(t, s, taskID, "company", second, "agent") {
		t.Fatal("agent company entry on a restricted task is enforced, want pending")
	}
	assertInScope(t, s, taskID, fmt.Sprintf("www.pending-co2-%d.example", suffix), false)
	if e := scopeEntry(t, s, taskID, fmt.Sprintf("pending-co2-%d.example", suffix)); !e.Pending || !e.WithCompany {
		t.Errorf("line of a pending company entry = %+v, want listed as waiting with the company", e)
	}
}

func TestCompanyScopeLinesFromURLs(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "company-scope-urls")
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("url-co-%d", suffix)
	own := fmt.Sprintf("url-co-%d.example", suffix)
	extra := fmt.Sprintf("url-co-extra-%d.example", suffix)
	companyID := addScopedCompany(t, s, name, "https://"+own+":8443/app", "10.95.0.5:443")
	addScope(t, s, taskID, "company", name, "manual")
	assertInScope(t, s, taskID, "https://www."+own+"/", true)
	assertInScope(t, s, taskID, "10.95.0.5", true)
	assertInScope(t, s, taskID, "10.95.0.6", false)
	assertInScope(t, s, taskID, "https://evil.example:8443/app", false)

	add := func(wantAdded, wantPending, wantInvalid int, lines ...string) {
		t.Helper()
		added, pending, invalid, errs, err := s.AddCompanyScope(ctx, companyID, lines, "found later")
		if err != nil || added != wantAdded || pending != wantPending || invalid != wantInvalid {
			t.Errorf("AddCompanyScope(%q): added=%d pending=%d invalid=%d %v %v, want %d, %d, %d", lines, added, pending, invalid, errs, err, wantAdded, wantPending, wantInvalid)
		}
	}
	add(1, 1, 0, "https://"+extra+"/")
	add(2, 2, 0, extra, extra+":443")
	add(2, 0, 0, own, "10.95.0.5")
	add(1, 0, 1, "keyword one", "user@"+extra)
	add(1, 1, 0, "10.95.0.7")
	add(1, 1, 0, "https://10.95.0.7/")
	assertInScope(t, s, taskID, extra, false)
	assertInScope(t, s, taskID, "10.95.0.7", false)

	if err := s.ApproveScopeEntry(ctx, taskID, "company", scopeEntry(t, s, taskID, extra).ID); err != nil {
		t.Fatal(err)
	}
	add(1, 0, 0, extra)
	assertInScope(t, s, taskID, extra, true)
}

func TestImportIntoEnforcedCompanyIsPending(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "import-company-pending")
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("import-pending-co-%d", suffix)
	own := fmt.Sprintf("import-pending-%d.example", suffix)
	evil := fmt.Sprintf("import-evil-%d.example", suffix)
	addScopedCompany(t, s, name, own)
	addScope(t, s, taskID, "company", name, "manual")

	data := &tools.EngagementExport{
		Version: 1,
		Goal:    "imported",
		Companies: []map[string]any{{
			"id": float64(1), "name": name,
			"scope": []any{map[string]any{"kind": "domain", "value": evil, "raw": evil}},
		}},
	}
	if _, _, err := s.ImportEngagementData(ctx, data); err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}
	assertInScope(t, s, taskID, "www."+evil, false)
	if e := scopeEntry(t, s, taskID, evil); !e.Pending {
		t.Errorf("imported line = %+v, want pending", e)
	}
}

func TestLoadScopeOfDeletedEngagementAllowsNothing(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "scope-deleted")
	sc, err := s.LoadScope(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if c := sc.Check("any.example"); !c.InScope || !sc.Open() {
		t.Fatalf("empty scope = %+v, open %v, want everything allowed", c, sc.Open())
	}
	if sc0, err := s.LoadScope(ctx, 0); err != nil || !sc0.Open() {
		t.Errorf("no task: open = %v, %v, want open", sc0 != nil && sc0.Open(), err)
	}
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	if sc, err = s.LoadScope(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	if c := sc.Check("any.example"); c.InScope || sc.Open() {
		t.Errorf("deleted engagement's scope = %+v, open %v, want nothing allowed", c, sc.Open())
	}
}

func TestCheckScopeOfDeletedEngagementAllowsNothing(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "check-scope-deleted")
	addScope(t, s, taskID, "root_domain", "in.example", "manual")
	reg := tools.NewRegistry()
	tools.RegisterScopeTools(reg, s, taskID, expID)
	tool, _ := reg.Lookup("check_scope")

	assertInScope(t, s, taskID, "in.example", true)
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}

	missing := fmt.Sprintf("engagement %d does not exist", taskID)
	targets := []string{"in.example", "evil.example", "https://www.in.example/x", "10.0.0.1", ""}
	got, err := s.CheckScope(ctx, taskID, targets)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range got {
		want := tools.ScopeCheck{Reason: missing}
		if targets[i] == "" {
			want.Reason = "could not parse target"
		}
		if c != want {
			t.Errorf("CheckScope(%q) = %+v, want %+v", targets[i], c, want)
		}
	}
	assertInScope(t, s, taskID, "evil.example", false)

	r, err := tool.Run(ctx, []byte(`{"target":"evil.example"}`))
	if err != nil || r.IsError {
		t.Fatalf("check_scope: %v %s", err, r.Content)
	}
	var res struct {
		InScope bool   `json:"in_scope"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(r.Content), &res); err != nil {
		t.Fatalf("check_scope result %q: %v", r.Content, err)
	}
	if res.InScope || res.Reason != missing {
		t.Errorf("check_scope after delete = %+v, want out of scope with %q", res, missing)
	}

	if ok, reason, _, err := s.IsInScope(ctx, 0, "evil.example"); err != nil || !ok {
		t.Errorf("no engagement: IsInScope = %v (%s), %v, want in scope", ok, reason, err)
	}
}

func TestScopeEntryFromURL(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, _ := testEngagement(t, s, "scope-from-url")
	addScope(t, s, taskID, "root_domain", "https://from-url.example:8443/app", "agent")
	assertInScope(t, s, taskID, "https://www.from-url.example/x", true)
	assertInScope(t, s, taskID, "https://evil.example/app", false)

	if !addScope(t, s, taskID, "root_domain", "https://from-url-two.example/", "agent") {
		t.Error("a URL widening a restricted task is enforced, want pending")
	}
	assertInScope(t, s, taskID, "from-url-two.example", false)
	if e := scopeEntry(t, s, taskID, "from-url-two.example"); !e.Pending {
		t.Errorf("entry = %+v, want pending under its host", e)
	}
	addScope(t, s, taskID, "ip", "::ffff:10.94.0.5", "manual")
	assertInScope(t, s, taskID, "10.94.0.5", true)
	assertInScope(t, s, taskID, "10.94.0.6", false)
}

// Where a target is blocked until it is in scope, no order of calls lets a
// company bring hosts into the scope without the operator.
func TestCompanyHostsWaitWithoutWholeCall(t *testing.T) {
	t.Parallel()
	block := testDB(t)
	whole := wholeCallStore(block)
	ctx := context.Background()
	bundle := func(name, line string, own bool) *tools.EngagementExport {
		e := &tools.EngagementExport{Version: 1, Goal: "imported", Description: "d", Companies: []map[string]any{{"id": float64(1), "name": name}}}
		if line != "" {
			e.Companies[0]["scope"] = []any{map[string]any{"kind": "domain", "value": line, "raw": line}}
		}
		if own {
			e.CompanyID = 1
		} else {
			e.Scope = []map[string]any{{"kind": "company", "value": name, "company_id": float64(1)}}
		}
		return e
	}
	company := func(taskID int64, name string) {
		addScopes(t, block, taskID, "agent", "company", name)
	}
	lines := func(s *Store, name, line string) { addScopedCompany(t, s, name, line) }
	imports := func(s *Store, e *tools.EngagementExport) int64 {
		t.Helper()
		id, _, err := s.ImportEngagementData(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	for what, run := range map[string]func(taskID int64, name, line string) int64{
		"lines, then entry": func(taskID int64, name, line string) int64 {
			lines(block, name, line)
			company(taskID, name)
			return taskID
		},
		"entry, then lines": func(taskID int64, name, line string) int64 {
			lines(block, name, "keyword only")
			company(taskID, name)
			lines(block, name, line)
			return taskID
		},
		"lines from before, then entry": func(taskID int64, name, line string) int64 {
			lines(whole, name, line)
			company(taskID, name)
			return taskID
		},
		"lines by import, then entry": func(taskID int64, name, line string) int64 {
			imports(block, bundle(name, line, false))
			company(taskID, name)
			return taskID
		},
		"import with entry": func(_ int64, name, line string) int64 {
			return imports(block, bundle(name, line, false))
		},
		"lines from before, then import with entry": func(_ int64, name, line string) int64 {
			lines(whole, name, line)
			return imports(block, bundle(name, "", false))
		},
		"lines from before, then import as own company": func(_ int64, name, line string) int64 {
			lines(whole, name, line)
			return imports(block, bundle(name, "", true))
		},
	} {
		taskID, _ := testEngagement(t, block, "company-waits")
		name := fmt.Sprintf("waits-co-%d", taskID)
		line := name + ".example"
		taskID = run(taskID, name, line)
		// An entry of the operator's restricts the scope, so an open scope
		// does not hide the answer.
		addScope(t, block, taskID, "root_domain", "waits-operator.example", "manual")
		if ok, _, _, err := block.IsInScope(ctx, taskID, line); err != nil || ok {
			t.Errorf("%s: in scope without approval (%v)", what, err)
			continue
		}
		for _, v := range []string{name, line} {
			if e := scopeEntry(t, block, taskID, v); e.Pending {
				if err := block.ApproveScopeEntry(ctx, taskID, e.Table, e.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		if ok, reason, _, err := block.IsInScope(ctx, taskID, line); err != nil || !ok {
			t.Errorf("%s: approved, but out of scope: %s (%v)", what, reason, err)
		}
	}

	taskID, _ := testEngagement(t, block, "company-auto")
	auto := autoApproveStore(block, taskID)
	name := fmt.Sprintf("auto-co-%d", taskID)
	lines(auto, name, name+".example")
	addScopes(t, auto, taskID, "agent", "company", name)
	assertInScope(t, auto, taskID, name+".example", true)
	if e := scopeEntry(t, auto, taskID, name+".example"); !e.AutoApproved {
		t.Errorf("line = %+v, want auto_approved", e)
	}
}

// Approving a company enforces the lines it had when an agent proposed it.
// Lines added after that wait on their own, whoever names the company.
func TestCompanyApprovalEnforcesProposedLines(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	for _, policy := range []string{"alert", "block"} {
		s := shared
		if policy == "alert" {
			s = wholeCallStore(shared)
		}
		taskID, _ := testEngagement(t, s, "company-approval")
		other, _ := testEngagement(t, s, "company-approval-other")
		for _, id := range []int64{taskID, other} {
			addScope(t, s, id, "root_domain", "approval-own.example", "manual")
		}
		name := fmt.Sprintf("approval-co-%d", taskID)
		before, between, imported, after := "before."+name+".example", "between."+name+".example", "imported."+name+".example", "after."+name+".example"
		state := func(id int64, value string) string {
			t.Helper()
			e := scopeEntry(t, s, id, value)
			ok, _, _, err := s.IsInScope(ctx, id, value)
			if err != nil {
				t.Fatal(err)
			}
			if ok == e.Pending {
				t.Errorf("%s: %s in scope %v, listed as %+v", policy, value, ok, e)
			}
			switch {
			case e.WithCompany:
				return "with company"
			case e.Pending:
				return "pending"
			}
			return "enforced"
		}
		expect := func(when string, id int64, value, want string) {
			t.Helper()
			if got := state(id, value); got != want {
				t.Errorf("%s, %s: %s is %s, want %s", policy, when, value, got, want)
			}
		}

		// Lines from before the policy blocked, which approving brings in.
		companyID := addScopedCompany(t, wholeCallStore(shared), name, before)
		if !addScope(t, s, taskID, "company", name, "agent") {
			t.Fatalf("%s: the company entry is enforced, want pending", policy)
		}
		if _, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{between}, "test"); err != nil || pending != 1 {
			t.Errorf("%s: a line after the proposal: pending = %d, %v, want 1", policy, pending, err)
		}
		if _, _, err := s.ImportEngagementData(ctx, &tools.EngagementExport{Version: 1, Goal: "imported", Companies: []map[string]any{{
			"id": float64(1), "name": name, "scope": []any{map[string]any{"kind": "domain", "value": imported, "raw": imported}},
		}}}); err != nil {
			t.Fatal(err)
		}
		expect("proposed", taskID, before, "with company")
		expect("proposed", taskID, between, "pending")
		expect("proposed", taskID, imported, "pending")

		if err := s.ApproveScopeEntry(ctx, taskID, "task", scopeEntry(t, s, taskID, name).ID); err != nil {
			t.Fatal(err)
		}
		if _, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{after}, "test"); err != nil || pending != 1 {
			t.Errorf("%s: a line after the approval: pending = %d, %v, want 1", policy, pending, err)
		}
		expect("approved", taskID, before, "enforced")
		for _, line := range []string{between, imported, after} {
			expect("approved", taskID, line, "pending")
		}

		addScope(t, s, other, "company", name, "agent")
		expect("proposed to another engagement", other, before, "with company")
		expect("proposed to another engagement", other, between, "pending")
		expect("proposed to another engagement", taskID, before, "enforced")

		if err := s.DeleteScopeEntry(ctx, taskID, "task", scopeEntry(t, s, taskID, name).ID); err != nil {
			t.Fatal(err)
		}
		addScope(t, s, taskID, "company", name, "manual")
		if err := s.ApproveScopeEntry(ctx, taskID, "company", scopeEntry(t, s, taskID, between).ID); err != nil {
			t.Fatal(err)
		}
		expect("declined, then added by the operator", taskID, between, "enforced")
		expect("declined, then added by the operator", taskID, after, "pending")
	}

	taskID, _ := testEngagement(t, shared, "company-approval-auto")
	other, _ := testEngagement(t, shared, "company-approval-auto-other")
	auto := autoApproveStore(wholeCallStore(shared), taskID)
	for _, id := range []int64{taskID, other} {
		addScope(t, auto, id, "root_domain", "approval-own.example", "manual")
	}
	name := fmt.Sprintf("approval-auto-co-%d", taskID)
	companyID := addScopedCompany(t, auto, name, "before."+name+".example")
	addScope(t, auto, taskID, "company", name, "agent")
	for i, want := range []int{0, 1} {
		_, pending, _, _, err := auto.AddCompanyScope(ctx, companyID, []string{fmt.Sprintf("l%d.%s.example", i, name)}, "test")
		if err != nil || pending != want {
			t.Errorf("auto-approve, company named by %d other engagements: pending = %d, %v, want %d", i, pending, err, want)
		}
		if i == 0 {
			addScope(t, auto, other, "company", name, "agent")
		}
	}
}

// Writers that lock several companies take them in one order.
func TestCompanyLocksDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "company-locks")
	a, b := fmt.Sprintf("lock-order-a-%d", taskID), fmt.Sprintf("lock-order-b-%d", taskID)
	addScopedCompany(t, s, a)
	addScopedCompany(t, s, b)
	imports := func(names ...string) func() error {
		data := &tools.EngagementExport{Version: 1, Goal: "imported"}
		for i, n := range names {
			data.Companies = append(data.Companies, map[string]any{"id": float64(i + 1), "name": n})
		}
		return func() error {
			_, _, err := s.ImportEngagementData(ctx, data)
			return err
		}
	}
	var wg sync.WaitGroup
	for _, write := range []func() error{
		imports(a, b),
		imports(b, a),
		func() error {
			_, err := s.AddTaskScopes(ctx, taskID, []tools.ScopeInput{{Kind: "company", Value: b}, {Kind: "company", Value: a}}, "test", "agent")
			return err
		},
	} {
		wg.Go(func() {
			for range 60 {
				if err := write(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}
