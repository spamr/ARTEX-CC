package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// declines returns the declined entries list_changes reports after since, by
// value.
func declines(t *testing.T, s *Store, taskID, expID int64, since tools.ChangeCursor) map[string]map[string]any {
	t.Helper()
	changes, err := s.ListChanges(context.Background(), expID, taskID, since, 500)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, c := range changes {
		if c.Kind == kindScopeDeclined {
			out[c.Fields["value"].(string)] = c.Fields
		}
	}
	return out
}

func decline(t *testing.T, s *Store, taskID int64, value string) {
	t.Helper()
	e := scopeEntry(t, s, taskID, value)
	if err := s.DeleteScopeEntry(context.Background(), taskID, e.Table, e.ID); err != nil {
		t.Fatalf("decline %s: %v", value, err)
	}
}

func TestListChangesReportsDeclinedScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	start := tools.ChangeCursor{At: time.Now().Add(-time.Minute)}
	taskID, expID := testEngagement(t, s, "scope-declined")
	other, otherExp := testEngagement(t, s, "scope-declined-other")
	for _, id := range []int64{taskID, other} {
		addScope(t, s, id, "root_domain", "declined-own.example", "manual")
		if !addScope(t, s, id, "root_domain", "declined-evil.example", "agent") {
			t.Fatal("agent entry on a restricted task is enforced, want pending")
		}
	}

	decline(t, s, taskID, "declined-evil.example")
	got := declines(t, s, taskID, expID, start)["declined-evil.example"]
	if got["kind"] != "root_domain" || got["change"] != "declined" || got["listed_again"] != nil {
		t.Fatalf("declined entry = %v", got)
	}
	if at, err := time.Parse(time.RFC3339, fmt.Sprint(got["changed_at"])); err != nil || time.Since(at) > time.Minute {
		t.Errorf("changed_at = %v, %v", got["changed_at"], err)
	}
	if got := declines(t, s, other, otherExp, start); len(got) != 0 {
		t.Errorf("another engagement sees %v", got)
	}

	decline(t, s, taskID, "declined-own.example")
	addScope(t, s, taskID, "root_domain", "declined-own.example", "manual")
	if got := declines(t, s, taskID, expID, start); len(got) != 1 {
		t.Errorf("removing an entry in force counts as a decline: %v", got)
	}

	if !addScope(t, s, taskID, "root_domain", "declined-evil.example", "agent") {
		t.Error("an entry proposed again is enforced, want pending")
	}
	if got := declines(t, s, taskID, expID, start)["declined-evil.example"]; got["listed_again"] != true {
		t.Errorf("declined entry proposed again = %v, want listed_again", got)
	}
	e := scopeEntry(t, s, taskID, "declined-evil.example")
	if err := s.ApproveScopeEntry(ctx, taskID, "task", e.ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, taskID, "www.declined-evil.example", true)

	addScope(t, s, taskID, "ip", "10.94.0.1", "agent")
	decline(t, s, taskID, "10.94.0.1/32")
	addScope(t, s, taskID, "ip", "10.94.0.1", "manual")
	assertInScope(t, s, taskID, "10.94.0.1", true)

	changes, err := s.ListChanges(ctx, expID, taskID, start, 500)
	if err != nil {
		t.Fatal(err)
	}
	if got := declines(t, s, taskID, expID, changes[len(changes)-1].Cursor); len(got) != 0 {
		t.Errorf("declines after the last cursor = %v", got)
	}
}

func TestDeclinedCompanyLineShowsWhereItWasVisible(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	start := tools.ChangeCursor{At: time.Now().Add(-time.Minute)}
	name := fmt.Sprintf("declined-co-%d", time.Now().UnixNano())
	companyID := addScopedCompany(t, s, name, name+".example")
	type eng struct{ task, exp int64 }
	engs := map[string]eng{}
	for _, label := range []string{"served", "waiting", "bystander", "later"} {
		task, exp := testEngagement(t, s, "declined-company-"+label)
		engs[label] = eng{task, exp}
	}
	addScope(t, s, engs["served"].task, "company", name, "manual")
	addScope(t, s, engs["waiting"].task, "root_domain", "declined-waiting.example", "manual")
	if !addScope(t, s, engs["waiting"].task, "company", name, "agent") {
		t.Fatal("agent company entry on a restricted task is enforced, want pending")
	}
	addScope(t, s, engs["bystander"].task, "company", addOtherCompany(t, s, name), "manual")

	line := "line." + name + ".example"
	if _, pending, _, _, err := s.AddCompanyScope(ctx, companyID, []string{line}, "found"); err != nil || pending != 1 {
		t.Fatalf("AddCompanyScope: pending=%d err=%v", pending, err)
	}
	value := scopeEntry(t, s, engs["served"].task, line)
	if err := s.DeleteScopeEntry(ctx, engs["bystander"].task, "company", value.ID); !errors.Is(err, tools.ErrScopeEntryNotFound) {
		t.Fatalf("decline through an engagement that does not name the company: %v", err)
	}
	for label, e := range engs {
		if got := declines(t, s, e.task, e.exp, start); len(got) != 0 {
			t.Errorf("%s after a refused decline = %v", label, got)
		}
	}
	decline(t, s, engs["served"].task, line)
	addScope(t, s, engs["later"].task, "company", name, "manual")

	for label, want := range map[string]bool{"served": true, "waiting": true, "bystander": false, "later": false} {
		got := declines(t, s, engs[label].task, engs[label].exp, start)
		if (len(got) == 1) != want || want && (got[line]["company"] != name || got[line]["kind"] != "domain") {
			t.Errorf("%s sees %v, want the line: %v", label, got, want)
		}
	}
}

func addOtherCompany(t *testing.T, s *Store, name string) string {
	t.Helper()
	addScopedCompany(t, s, name+"-other", name+"-other.example")
	return name + "-other"
}

func TestDeclinedScopeIsBoundedAndNotForgeable(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	start := tools.ChangeCursor{At: time.Now().Add(-time.Minute)}
	taskID, expID := testEngagement(t, s, "scope-declined-cap")
	addScope(t, s, taskID, "root_domain", "declined-cap.example", "manual")
	if _, err := s.LogActivity(ctx, expID, tools.ActivityEntry{Kind: kindScopeDeclined, Summary: `{"scope_declined":{"value":"forged.example"}}`}); err != nil {
		t.Fatal(err)
	}
	if got := declines(t, s, taskID, expID, start); len(got) != 0 {
		t.Errorf("an agent's own log entry is reported as a decline: %v", got)
	}
	const extra = 3
	for i := range maxScopeDeclines + extra {
		addScope(t, s, taskID, "root_domain", fmt.Sprintf("declined-cap-%d.example", i), "agent")
		decline(t, s, taskID, fmt.Sprintf("declined-cap-%d.example", i))
	}
	got := declines(t, s, taskID, expID, start)
	if len(got) != maxScopeDeclines || got[fmt.Sprintf("declined-cap-%d.example", extra-1)] != nil || got[fmt.Sprintf("declined-cap-%d.example", extra)] == nil {
		t.Errorf("%d declines kept, want the newest %d", len(got), maxScopeDeclines)
	}
	kept := func() (n int) {
		t.Helper()
		if err := s.QueryRowContext(ctx, `SELECT count(*) FROM activity WHERE exploration_id = $1`, expID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := kept(); n != maxScopeDeclines+1 {
		t.Errorf("%d activity rows, want the declines and the agent's own entry", n)
	}
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	if n := kept(); n != 0 {
		t.Errorf("%d activity rows left after delete_engagement", n)
	}
}

// A deletion under way holds the exploration and waits for the entry, here
// because another transaction has it. The decline must wait for the deletion
// without holding anything it needs.
func TestDeclineWhileEngagementIsDeleted(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "scope-declined-race")
	addScope(t, s, taskID, "root_domain", "declined-race.example", "manual")
	addScope(t, s, taskID, "root_domain", "declined-race-2.example", "agent")
	e := scopeEntry(t, s, taskID, "declined-race-2.example")

	hold, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback() //nolint:errcheck
	if _, err := hold.ExecContext(ctx, `SELECT 1 FROM task_scope WHERE id = $1 FOR UPDATE`, e.ID); err != nil {
		t.Fatal(err)
	}
	waiting := func(what, query string, arg any) {
		t.Helper()
		for range 500 {
			var ok bool
			if err := s.QueryRowContext(ctx, query, arg).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s does not wait", what)
	}
	const blockedBy = `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)))`
	var holder int
	if err := hold.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	deleted, declined := make(chan error, 1), make(chan error, 1)
	go func() { deleted <- s.DeleteEngagement(ctx, taskID) }()
	waiting("delete_engagement", blockedBy, holder)
	var deleter int
	if err := s.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))`, holder).Scan(&deleter); err != nil {
		t.Fatal(err)
	}
	go func() { declined <- s.DeleteScopeEntry(ctx, taskID, "task", e.ID) }()
	waiting("the decline", blockedBy, deleter)
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; err != nil {
		t.Errorf("delete_engagement: %v", err)
	}
	if err := <-declined; !errors.Is(err, tools.ErrScopeEntryNotFound) {
		t.Errorf("decline of a deleted entry: %v, want ErrScopeEntryNotFound", err)
	}
	var left int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM activity WHERE exploration_id = $1`, expID).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d activity rows left, %v", left, err)
	}
}

func TestConcurrentCompanyDeclinesOnSharedEngagements(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	const companies, engagements, lines = 3, 4, 20
	name := fmt.Sprintf("declined-shared-%d", time.Now().UnixNano())
	company := func(i int) string { return fmt.Sprintf("%s-%d", name, i) }
	line := func(i, j int) string { return fmt.Sprintf("l%d.%s.example", j, company(i)) }
	var ids []int64
	for i := range companies {
		ids = append(ids, addScopedCompany(t, s, company(i), company(i)+".example"))
	}
	var tasks, exps []int64
	for e := range engagements {
		task, exp := testEngagement(t, s, "declined-shared")
		tasks, exps = append(tasks, task), append(exps, exp)
		for i := range companies {
			addScope(t, s, task, "company", company((i+e)%companies), "manual")
		}
	}
	for i, id := range ids {
		var all []string
		for j := range lines {
			all = append(all, line(i, j))
		}
		if _, pending, _, _, err := s.AddCompanyScope(ctx, id, all, "found"); err != nil || pending != lines {
			t.Fatalf("AddCompanyScope: pending=%d err=%v", pending, err)
		}
	}
	var wg sync.WaitGroup
	for i := range companies {
		wg.Go(func() {
			for j := range lines {
				entries, err := s.ListScopeEntries(ctx, tasks[i])
				if err != nil {
					t.Error(err)
					return
				}
				for _, e := range entries {
					if e.Value != line(i, j) {
						continue
					}
					if err := s.DeleteScopeEntry(ctx, tasks[i], "company", e.ID); err != nil {
						t.Errorf("decline %s: %v", e.Value, err)
					}
				}
			}
		})
	}
	wg.Wait()
	start := tools.ChangeCursor{At: time.Now().Add(-5 * time.Minute)}
	for i := range tasks {
		if got := declines(t, s, tasks[i], exps[i], start); len(got) != companies*lines {
			t.Errorf("engagement %d lists %d declines, want %d", i, len(got), companies*lines)
		}
	}
}
