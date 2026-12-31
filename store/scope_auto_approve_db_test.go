package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func autoApproveStore(s *Store, taskID int64) *Store {
	c := *s
	c.SetAgentScopeAutoApprove(taskID)
	return &c
}

func TestAgentScopeAutoApprove(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, shared, "scope-auto-approve")
	s := autoApproveStore(shared, taskID)
	start := overviewCursor(t, s, expID)

	addScope(t, s, taskID, "root_domain", "auto-own.example", "agent")
	if e := scopeEntry(t, s, taskID, "auto-own.example"); e.AutoApproved {
		t.Errorf("first host entry = %+v, want not auto_approved: it needed no approval", e)
	}
	if addScope(t, s, taskID, "root_domain", "auto-wide.example", "agent") {
		t.Fatal("agent widening under auto-approve is pending, want enforced")
	}
	assertInScope(t, s, taskID, "www.auto-wide.example", true)
	if e := scopeEntry(t, s, taskID, "auto-wide.example"); e.Pending || !e.AutoApproved || e.Source != "agent" {
		t.Errorf("entry = %+v, want an enforced, auto_approved agent entry", e)
	}

	if addScope(t, s, taskID, "cidr", "10.94.0.0/16", "manual") {
		t.Fatal("manual entry is pending")
	}
	if e := scopeEntry(t, s, taskID, "10.94.0.0/16"); e.AutoApproved {
		t.Errorf("manual entry = %+v, want not auto_approved", e)
	}

	if !addScope(t, shared, taskID, "ip", "10.95.0.1", "agent") {
		t.Fatal("agent widening without the opt-in is enforced, want pending")
	}
	if addScope(t, s, taskID, "ip", "10.95.0.1", "agent") {
		t.Error("re-adding a pending entry under auto-approve left it pending")
	}
	if e := scopeEntry(t, s, taskID, "10.95.0.1/32"); e.Pending || !e.AutoApproved {
		t.Errorf("entry = %+v, want enforced and auto_approved", e)
	}
	addScope(t, shared, taskID, "ip", "10.95.0.1", "agent")
	if e := scopeEntry(t, s, taskID, "10.95.0.1/32"); e.Pending || !e.AutoApproved {
		t.Errorf("agent re-add without the opt-in changed the entry to %+v", e)
	}
	addScope(t, s, taskID, "ip", "10.95.0.1", "manual")
	if e := scopeEntry(t, s, taskID, "10.95.0.1/32"); e.AutoApproved {
		t.Errorf("operator re-add = %+v, want the auto_approved mark cleared", e)
	}

	changes, err := s.ListChanges(ctx, expID, taskID, start, 100)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range changesByKind(changes)["scope"] {
		if c["value"] == "auto-wide.example" {
			found = true
			if c["source"] != "agent" || c["auto_approved"] != true || c["pending"] != false {
				t.Errorf("list_changes scope entry = %v, want source agent, auto_approved, not pending", c)
			}
		}
	}
	if !found {
		t.Errorf("list_changes has no scope entry for auto-wide.example: %v", changesByKind(changes)["scope"])
	}
}

func TestAgentCompanyScopeAutoApprove(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, shared, "company-scope-auto-approve")
	s := autoApproveStore(shared, taskID)
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("auto-co-%d", suffix)
	extra := fmt.Sprintf("auto-co-extra-%d.example", suffix)
	addScopedCompany(t, s, name, fmt.Sprintf("auto-co-%d.example", suffix))
	addScope(t, s, taskID, "company", name, "manual")
	start := overviewCursor(t, s, expID)

	companyID, err := s.GetOrCreateCompany(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	added, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{extra}, "found later")
	if err != nil || added != 1 || pending != 0 {
		t.Fatalf("added=%d pending=%d err=%v, want 1 added, 0 pending", added, pending, err)
	}
	assertInScope(t, s, taskID, "www."+extra, true)
	e := scopeEntry(t, s, taskID, extra)
	if e.Pending || !e.AutoApproved || e.Source != "agent" {
		t.Errorf("line = %+v, want an enforced, auto_approved agent line", e)
	}

	changes, err := s.ListChanges(ctx, expID, taskID, start, 100)
	if err != nil {
		t.Fatal(err)
	}
	lines := changesByKind(changes)["company_scope"]
	if len(lines) != 1 || lines[0]["value"] != extra || lines[0]["auto_approved"] != true || lines[0]["company"] != name {
		t.Errorf("list_changes company_scope = %v, want one auto_approved line %s of %s", lines, extra, name)
	}
}

func TestImportIntoEnforcedCompanyAutoApprove(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, shared, "import-company-auto-approve")
	s := autoApproveStore(shared, taskID)
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("import-auto-co-%d", suffix)
	extra := fmt.Sprintf("import-auto-%d.example", suffix)
	held := fmt.Sprintf("import-held-%d.example", suffix)
	addScopedCompany(t, s, name, fmt.Sprintf("import-auto-own-%d.example", suffix))
	addScope(t, s, taskID, "company", name, "manual")

	data := &tools.EngagementExport{
		Version: 1,
		Goal:    "imported",
		Companies: []map[string]any{{
			"id": float64(1), "name": name,
			"scope": []any{
				map[string]any{"kind": "domain", "value": extra, "raw": extra},
				map[string]any{"kind": "domain", "value": held, "raw": held, "pending": true},
			},
		}},
	}
	if _, _, err := s.ImportEngagementData(ctx, data); err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}
	assertInScope(t, s, taskID, "www."+extra, true)
	if e := scopeEntry(t, s, taskID, extra); !e.AutoApproved || e.Pending {
		t.Errorf("imported line = %+v, want enforced and auto_approved", e)
	}
	if e := scopeEntry(t, s, taskID, held); !e.Pending || e.AutoApproved {
		t.Errorf("line exported as pending = %+v, want still pending", e)
	}
}

func TestAgentScopeAutoApproveOnlyForOptedInEngagement(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	optedIn, _ := testEngagement(t, shared, "auto-approve-opted-in")
	other, _ := testEngagement(t, shared, "auto-approve-other")
	s := autoApproveStore(shared, optedIn)
	suffix := time.Now().UnixNano()
	addScope(t, s, optedIn, "root_domain", fmt.Sprintf("opted-own-%d.example", suffix), "manual")
	addScope(t, s, other, "root_domain", fmt.Sprintf("other-own-%d.example", suffix), "manual")

	otherWide := fmt.Sprintf("other-wide-%d.example", suffix)
	if !addScope(t, s, other, "root_domain", otherWide, "agent") {
		t.Error("agent widening of an engagement that never opted in is enforced, want pending")
	}
	assertInScope(t, s, other, "www."+otherWide, false)
	if e := scopeEntry(t, s, other, otherWide); !e.Pending || e.AutoApproved {
		t.Errorf("entry = %+v, want pending and not auto_approved", e)
	}

	optedWide := fmt.Sprintf("opted-wide-%d.example", suffix)
	if addScope(t, s, optedIn, "root_domain", optedWide, "agent") {
		t.Error("agent widening of the opted-in engagement is pending, want enforced")
	}
	if e := scopeEntry(t, s, optedIn, optedWide); e.Pending || !e.AutoApproved {
		t.Errorf("entry = %+v, want enforced and auto_approved", e)
	}
}

func TestAgentCompanyScopeAutoApproveOnlyForOptedInEngagement(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	optedIn, _ := testEngagement(t, shared, "company-auto-approve-opted-in")
	other, _ := testEngagement(t, shared, "company-auto-approve-other")
	s := autoApproveStore(shared, optedIn)
	suffix := time.Now().UnixNano()

	for _, tt := range []struct {
		name     string
		tasks    []int64
		wantAuto bool
	}{
		{name: "other", tasks: []int64{other}},
		{name: "opted", tasks: []int64{optedIn}, wantAuto: true},
		{name: "both", tasks: []int64{optedIn, other}},
	} {
		company := fmt.Sprintf("auto-co-%s-%d", tt.name, suffix)
		companyID := addScopedCompany(t, s, company, fmt.Sprintf("auto-co-%s-own-%d.example", tt.name, suffix))
		for _, task := range tt.tasks {
			addScope(t, s, task, "company", company, "manual")
		}
		line := fmt.Sprintf("auto-co-%s-wide-%d.example", tt.name, suffix)
		_, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{line}, "found later")
		if err != nil {
			t.Fatal(err)
		}
		if got := pending == 0; got != tt.wantAuto {
			t.Errorf("%s: pending = %d, want auto-approved %v", tt.name, pending, tt.wantAuto)
		}
		for _, task := range tt.tasks {
			if e := scopeEntry(t, s, task, line); e.Pending == tt.wantAuto || e.AutoApproved != tt.wantAuto {
				t.Errorf("%s: line in task %d = %+v, want auto_approved %v", tt.name, task, e, tt.wantAuto)
			}
		}
	}
}

func TestImportCompanyScopeAutoApproveOnlyForOptedInEngagement(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	optedIn, _ := testEngagement(t, shared, "import-auto-approve-opted-in")
	other, _ := testEngagement(t, shared, "import-auto-approve-other")
	s := autoApproveStore(shared, optedIn)
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("import-other-co-%d", suffix)
	line := fmt.Sprintf("import-other-wide-%d.example", suffix)
	addScopedCompany(t, s, name, fmt.Sprintf("import-other-own-%d.example", suffix))
	addScope(t, s, other, "company", name, "manual")

	data := &tools.EngagementExport{
		Version: 1,
		Goal:    "imported",
		Companies: []map[string]any{{
			"id": float64(1), "name": name,
			"scope": []any{map[string]any{"kind": "domain", "value": line, "raw": line}},
		}},
	}
	if _, _, err := s.ImportEngagementData(ctx, data); err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}
	assertInScope(t, s, other, "www."+line, false)
	if e := scopeEntry(t, s, other, line); !e.Pending || e.AutoApproved {
		t.Errorf("imported line = %+v, want pending and not auto_approved", e)
	}
}

// A task covers its own company (tasks.company_id) without a task_scope
// entry; that coverage holds the opted-in engagement's new lines too.
func TestAgentCompanyScopeHeldForAnotherTasksCompany(t *testing.T) {
	t.Parallel()
	shared := wholeCallStore(testDB(t))
	ctx := context.Background()
	optedIn, _ := testEngagement(t, shared, "task-company-opted-in")
	s := autoApproveStore(shared, optedIn)
	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("task-company-co-%d", suffix)
	companyID := addScopedCompany(t, s, name, fmt.Sprintf("task-company-own-%d.example", suffix))
	addScope(t, s, optedIn, "company", name, "manual")

	other, _, err := s.ImportEngagementData(ctx, &tools.EngagementExport{
		Version: 1, Goal: "imported", CompanyID: 1,
		Companies: []map[string]any{{"id": float64(1), "name": name}},
	})
	if err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}
	line := fmt.Sprintf("task-company-wide-%d.example", suffix)
	_, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{line}, "found later")
	if err != nil || pending != 1 {
		t.Fatalf("pending = %d, err = %v, want the line held", pending, err)
	}
	for _, task := range []int64{optedIn, other} {
		if e := scopeEntry(t, s, task, line); !e.Pending || e.AutoApproved {
			t.Errorf("line in task %d = %+v, want pending and not auto_approved", task, e)
		}
	}
}

// What makes a task enforce a company waits for AddCompanyScope's lock on
// the company, so its auto-approve decision cannot miss an uncommitted one.
// Not parallel: it reads which backends wait on a lock.
func TestCompanyEnforcementWaitsForCompanyScopeDecision(t *testing.T) {
	shared := testDB(t)
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	company := func(label string) (int64, string) {
		name := fmt.Sprintf("lock-%s-%d", label, suffix)
		return addScopedCompany(t, shared, name, fmt.Sprintf("lock-%s-own-%d.example", label, suffix)), name
	}
	waits := func(what string, companyID int64, run func() error) {
		t.Helper()
		tx, err := shared.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck
		if _, err := tx.ExecContext(ctx, `SELECT id FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- run() }()
		for deadline := time.Now().Add(10 * time.Second); ; {
			select {
			case err := <-done:
				t.Fatalf("%s finished (err %v) while the company was locked, want it to wait", what, err)
			default:
			}
			var waiting bool
			if err := shared.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%companies%')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s neither finished nor waited on the company", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	task, _ := testEngagement(t, shared, "lock-add")
	addID, addName := company("add")
	waits("AddTaskScope company", addID, func() error {
		_, err := shared.AddTaskScope(ctx, task, "company", addName, "test", "manual")
		return err
	})

	held, _ := testEngagement(t, shared, "lock-approve")
	addScope(t, shared, held, "root_domain", fmt.Sprintf("lock-approve-own-%d.example", suffix), "manual")
	approveID, approveName := company("approve")
	if !addScope(t, shared, held, "company", approveName, "agent") {
		t.Fatal("agent company entry is enforced, want pending")
	}
	entry := scopeEntry(t, shared, held, approveName)
	waits("ApproveScopeEntry", approveID, func() error {
		return shared.ApproveScopeEntry(ctx, held, "task", entry.ID)
	})

	importID, importName := company("import")
	waits("ImportEngagementData with company_id", importID, func() error {
		_, _, err := shared.ImportEngagementData(ctx, &tools.EngagementExport{
			Version: 1, Goal: "imported", CompanyID: 1,
			Companies: []map[string]any{{"id": float64(1), "name": importName}},
		})
		return err
	})
}
