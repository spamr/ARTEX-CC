package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestListScopeRulesDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	mock.ExpectQuery(`FROM task_scope ts(.|\n)*UNION ALL(.|\n)*FROM company_scope cs`).
		WithArgs(int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "value", "reason"}).
			AddRow("root_domain", "example.com", "contract").
			AddRow("cidr", "10.0.0.0/24", ""))

	got, err := s.ListScopeRules(context.Background(), 7)
	if err != nil {
		t.Fatalf("ListScopeRules: %v", err)
	}
	want := []tools.ScopeRule{
		{Kind: "root_domain", Value: "example.com", Reason: "contract"},
		{Kind: "cidr", Value: "10.0.0.0/24"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d rules, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestListScopeRulesRefusesBroadRules(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	mock.ExpectQuery(`FROM task_scope ts(.|\n)*UNION ALL(.|\n)*FROM company_scope cs`).
		WithArgs(int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "value", "reason"}).
			AddRow("cidr", "0.0.0.0/0", "").
			AddRow("domain", "*.com", "imported").
			AddRow("root_domain", "10.10.10.10", "").
			AddRow("subdomain", "*.home.arpa", ""))

	got, err := s.ListScopeRules(context.Background(), 7)
	if err != nil {
		t.Fatalf("ListScopeRules: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d rules, want 4 so the scope never reads as empty", len(got))
	}
	for i, want := range []string{"refused", "refused", "root_domain", "subdomain"} {
		if got[i].Kind != want {
			t.Errorf("rule %d (%s) kind = %q, want %q", i, got[i].Value, got[i].Kind, want)
		}
	}
	if !strings.Contains(got[0].Reason, "too broad") || !strings.Contains(got[1].Reason, "public suffix") {
		t.Errorf("refused rules should carry the reason, got %q and %q", got[0].Reason, got[1].Reason)
	}
}

func TestListScopeEntriesMarksBroadRulesIgnored(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	cols := []string{"id", "tbl", "kind", "value", "company", "source", "reason", "pending", "with_company", "auto_approved", "created_at"}
	now := time.Now()
	mock.ExpectQuery(`FROM task_scope ts(.|\n)*UNION ALL(.|\n)*FROM company_scope cs`).
		WithArgs(int64(7)).
		WillReturnRows(sqlmock.NewRows(cols).
			AddRow(int64(1), "task", "cidr", "0.0.0.0/0", "", "import", "", false, false, false, now).
			AddRow(int64(2), "task", "root_domain", "example.com", "", "manual", "", false, false, false, now).
			AddRow(int64(3), "task", "company", "Acme", "Acme", "manual", "", false, false, false, now).
			AddRow(int64(4), "company", "domain", "*.com", "Acme", "agent", "", false, false, false, now).
			AddRow(int64(5), "company", "cidr", "10.0.0.0/8", "Acme", "agent", "", false, false, false, now))

	got, err := s.ListScopeEntries(context.Background(), 7)
	if err != nil {
		t.Fatalf("ListScopeEntries: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d entries, want 5", len(got))
	}
	for i, want := range []string{"too broad", "", "", "public suffix", ""} {
		e := got[i]
		if want == "" && e.Ignored != "" || want != "" && !strings.Contains(e.Ignored, want) {
			t.Errorf("entry %s %s: ignored = %q, want %q", e.Kind, e.Value, e.Ignored, want)
		}
	}
}

func TestListTaskScopeDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	rows := sqlmock.NewRows([]string{"id"}).
		AddRow(int64(1)).
		AddRow(int64(2)).
		AddRow(int64(3))

	mock.ExpectQuery("SELECT id FROM task_scope").
		WithArgs(int64(10)).
		WillReturnRows(rows)

	ids, err := s.ListTaskScope(ctx, 10)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("got %d ids, want 3", len(ids))
	}
	if ids[0] != 1 || ids[1] != 2 || ids[2] != 3 {
		t.Errorf("ids = %v, want [1 2 3]", ids)
	}
}

func TestListTaskScopeEmpty(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT id FROM task_scope").
		WithArgs(int64(10)).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))

	ids, err := s.ListTaskScope(ctx, 10)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if ids != nil {
		t.Errorf("expected nil, got %v", ids)
	}
}

func TestDeleteTaskScopeDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	mock.ExpectExec("DELETE FROM task_scope").
		WithArgs(int64(5), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 1))

	if err := s.DeleteTaskScope(5, 10); err != nil {
		t.Fatalf("DeleteTaskScope: %v", err)
	}
}

func TestDeleteTaskScopeNotFound(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	mock.ExpectExec("DELETE FROM task_scope").
		WithArgs(int64(999), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 0))

	err := s.DeleteTaskScope(999, 10)
	if err == nil {
		t.Fatal("expected error for not found")
	}
}

func TestIsInScopeNoTaskID(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	inScope, reason, _, err := s.IsInScope(ctx, 0, "example.com")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if !inScope {
		t.Error("expected in scope (permissive default)")
	}
	if reason != "no scope rules defined (permissive default)" {
		t.Errorf("reason = %q", reason)
	}
}

func TestIsInScopeEmptyTargetMock(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	inScope, reason, _, err := s.IsInScope(ctx, 0, "")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if inScope {
		t.Error("expected not in scope for empty target")
	}
	if reason != "could not parse target" {
		t.Errorf("reason = %q", reason)
	}
}

func TestIsInScopeDomainMatch(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	mock.ExpectQuery("SELECT kind").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("root_domain", "example.com", ""))

	mock.ExpectQuery("FROM company_scope").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}))

	inScope, reason, _, err := s.IsInScope(ctx, 1, "sub.example.com")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if !inScope {
		t.Error("expected in scope for matching domain")
	}
	if reason != "domain matches scope rule" {
		t.Errorf("reason = %q", reason)
	}
}

func TestIsInScopeIPMatch(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	mock.ExpectQuery("SELECT kind").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("cidr", "", "10.0.0.0/24"))

	mock.ExpectQuery("FROM company_scope").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}))

	inScope, reason, _, err := s.IsInScope(ctx, 1, "10.0.0.5")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if !inScope {
		t.Error("expected in scope for matching IP")
	}
	if reason != "IP matches CIDR rule" {
		t.Errorf("reason = %q", reason)
	}
}

func TestIsInScopeNoMatch(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	mock.ExpectQuery("SELECT kind").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("root_domain", "example.com", ""))

	mock.ExpectQuery("FROM company_scope").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}))

	mock.ExpectQuery("SELECT c.name FROM companies").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"name"}))

	inScope, reason, _, err := s.IsInScope(ctx, 1, "other.org")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if inScope {
		t.Error("expected not in scope")
	}
	if reason != "target does not match any scope rule" {
		t.Errorf("reason = %q", reason)
	}
}

func TestLoadTaskScopeRulesDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT kind").
		WithArgs(int64(5)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("root_domain", "example.com", "").
			AddRow("cidr", "", "10.0.0.0/8"))

	rules, err := s.loadTaskScopeRules(ctx, 5)
	if err != nil {
		t.Fatalf("loadTaskScopeRules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2", len(rules))
	}
	if rules[0].domain != "example.com" {
		t.Errorf("domain = %q, want %q", rules[0].domain, "example.com")
	}
	if rules[1].net == nil {
		t.Fatal("net is nil, expected non-nil")
	}
}

func TestIsInScopeCompanyWithoutHostScopeFailsClosed(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	mock.ExpectQuery("FROM task_scope WHERE task_id").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("company", "", ""))

	mock.ExpectQuery("FROM company_scope").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("keyword", "", ""))

	mock.ExpectQuery("SELECT c.name FROM companies").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"name"}).AddRow("Acme"))

	inScope, reason, _, err := s.IsInScope(ctx, 1, "anything.example")
	if err != nil {
		t.Fatalf("IsInScope: %v", err)
	}
	if inScope {
		t.Error("expected not in scope when a company entry has no host scope")
	}
	if want := "target does not match any scope rule; company Acme has no domain/IP/CIDR scope, add it with add_company_scope"; reason != want {
		t.Errorf("reason = %q, want %q", reason, want)
	}
}

func TestLoadCompanyScopeRulesDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery(`FROM company_scope WHERE NOT pending AND company_id IN \((.|\n)*kind = 'company' AND NOT pending(.|\n)*FROM tasks`).
		WithArgs(int64(5)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("domain", "corp.example.com", "").
			AddRow("keyword", "", ""))

	rules, err := s.loadCompanyScopeRules(ctx, 5)
	if err != nil {
		t.Fatalf("loadCompanyScopeRules: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}
	if rules[0].domain != "corp.example.com" {
		t.Errorf("domain = %q", rules[0].domain)
	}
}

func TestAddTaskScopeValidationErrors(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	if _, err := s.AddTaskScope(ctx, 0, "root_domain", "example.com", "", ""); err == nil {
		t.Error("expected error for taskID 0")
	}

	if _, err := s.AddTaskScope(ctx, 1, "root_domain", "", "", ""); err == nil {
		t.Error("expected error for empty value")
	}

	if _, err := s.AddTaskScope(ctx, 1, "unknown_kind", "value", "", ""); err == nil {
		t.Error("expected error for unknown kind")
	}

	if _, err := s.AddTaskScope(ctx, 1, "ip", "not-an-ip", "", ""); err == nil {
		t.Error("expected error for invalid IP")
	}

	if _, err := s.AddTaskScope(ctx, 1, "cidr", "not-cidr", "", ""); err == nil {
		t.Error("expected error for invalid CIDR")
	}
}

// expectTaskScopeInsert expects AddTaskScope's transaction; restrictCheck is
// whether it asks if the task is already restricted.
func expectTaskScopeInsert(mock sqlmock.Sqlmock, restrictCheck bool) {
	expectTaskScopeInsertFor(mock, 0, restrictCheck)
}

// expectTaskScopeInsertFor also expects the share lock on companyID, which a
// company entry takes.
func expectTaskScopeInsertFor(mock sqlmock.Sqlmock, companyID int64, restrictCheck bool) {
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT id FROM tasks WHERE id = \\$1 FOR NO KEY UPDATE").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(1)))
	if companyID > 0 {
		mock.ExpectExec(`SELECT 1 FROM companies WHERE id = ANY\(\$1\) ORDER BY nkey`).
			WithArgs([]int64{companyID}).
			WillReturnResult(sqlmock.NewResult(0, 1))
	}
	if restrictCheck {
		mock.ExpectQuery("SELECT\\s+EXISTS").
			WillReturnRows(sqlmock.NewRows([]string{"restricted"}).AddRow(false))
	}
	mock.ExpectExec("SAVEPOINT scope_entry").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("INSERT INTO task_scope").
		WillReturnRows(sqlmock.NewRows([]string{"pending"}).AddRow(false))
	mock.ExpectCommit()
}

func TestAddTaskScopeRootDomain(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	expectTaskScopeInsert(mock, true)

	if _, err := s.AddTaskScope(ctx, 1, "root_domain", "example.com", "recon", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeSubdomain(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	expectTaskScopeInsert(mock, true)

	if _, err := s.AddTaskScope(ctx, 1, "subdomain", "sub.example.com", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeIP(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	expectTaskScopeInsert(mock, true)

	if _, err := s.AddTaskScope(ctx, 1, "ip", "10.0.0.1", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeCIDR(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	expectTaskScopeInsert(mock, true)

	if _, err := s.AddTaskScope(ctx, 1, "cidr", "10.0.0.0/24", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeKeyword(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	expectTaskScopeInsert(mock, false)

	if _, err := s.AddTaskScope(ctx, 1, "keyword", "some keyword", "", "manual"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeCompanyByID(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	s.SetFirstScopeCallWhole(true)
	ctx := context.Background()

	mock.ExpectQuery("SELECT id FROM companies WHERE id").
		WithArgs(int64(5)).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(5)))

	expectTaskScopeInsertFor(mock, 5, true)

	if _, err := s.AddTaskScope(ctx, 1, "company", "5", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeCompanyByName(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	s.SetFirstScopeCallWhole(true)
	ctx := context.Background()

	mock.ExpectQuery("SELECT id FROM companies WHERE nkey").
		WithArgs("acme corp").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(7)))

	expectTaskScopeInsertFor(mock, 7, true)

	if _, err := s.AddTaskScope(ctx, 1, "company", "Acme Corp", "", "agent"); err != nil {
		t.Fatalf("AddTaskScope: %v", err)
	}
}

func TestAddTaskScopeCompanyNotFound(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT id FROM companies WHERE id").
		WithArgs(int64(999)).
		WillReturnError(sql.ErrNoRows)

	_, err := s.AddTaskScope(ctx, 1, "company", "999", "", "agent")
	if err == nil {
		t.Fatal("expected error for company not found")
	}
}

func TestIsInScopeIgnoresStoredTooBroadRules(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"8.8.8.8", "anything.com"} {
		s, mock := newRegexpMockStore(t)
		mock.ExpectQuery("SELECT EXISTS").
			WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
		mock.ExpectQuery("FROM task_scope WHERE task_id").
			WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
				AddRow("cidr", "", "::ffff:0.0.0.0/96").
				AddRow("subdomain", "*.com", ""))
		mock.ExpectQuery("FROM company_scope").
			WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}))
		mock.ExpectQuery("SELECT c.name FROM companies").
			WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"name"}))

		inScope, reason, _, err := s.IsInScope(context.Background(), 1, target)
		if err != nil {
			t.Fatalf("IsInScope(%s): %v", target, err)
		}
		if inScope || !strings.Contains(reason, "skipped too-broad rules") {
			t.Errorf("IsInScope(%s) = %v, %q; want out of scope with skipped rules named", target, inScope, reason)
		}
	}
}

func TestCheckScopeLoadsRulesOnce(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM task_scope WHERE task_id").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}).
			AddRow("subdomain", "example.com", "").
			AddRow("cidr", "", "10.0.0.0/24").
			AddRow("subdomain", "*.com", ""))
	mock.ExpectQuery("FROM company_scope").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"kind", "domain", "net"}))
	mock.ExpectQuery("SELECT c.name FROM companies").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"name"}))

	skipped := tools.ScopeCheck{Reason: "target does not match any scope rule; skipped too-broad rules: *.com"}
	domain := tools.ScopeCheck{InScope: true, Reason: "domain matches scope rule", Rule: "example.com"}
	cases := []struct {
		target string
		want   tools.ScopeCheck
	}{
		{"sub.example.com", domain},
		{"10.0.0.5", tools.ScopeCheck{InScope: true, Reason: "IP matches CIDR rule", Rule: "10.0.0.0/24"}},
		{"other.org", skipped},
		{"", tools.ScopeCheck{Reason: "could not parse target"}},
		{"10.0.1.1", skipped},
		{"https://www.example.com/x", domain},
	}
	var targets []string
	for _, c := range cases {
		targets = append(targets, c.target)
	}
	got, err := s.CheckScope(context.Background(), 1, targets)
	if err != nil {
		t.Fatalf("CheckScope: %v", err)
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("CheckScope(%q) = %+v, want %+v", c.target, got[i], c.want)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

func TestCheckScopeUnparsableTargetsQueryNothing(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	got, err := s.CheckScope(context.Background(), 1, []string{"", "  "})
	if err != nil || len(got) != 2 || got[0].InScope || got[1].InScope {
		t.Errorf("CheckScope = %+v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
