package store

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func addCallback(t *testing.T, s *Store, taskID int64) int64 {
	t.Helper()
	in, err := s.RecordOOBInteraction(context.Background(), taskID, tools.OOBInteraction{Protocol: "dns"})
	if err != nil {
		t.Fatal(err)
	}
	return in.ID
}

// boundCallbacks lists what is bound to findingID, in order, as id:role:note:position.
func boundCallbacks(t *testing.T, s *Store, findingID int64) []string {
	t.Helper()
	rows, err := s.QueryContext(context.Background(), `
		SELECT interaction_id, role, note, position FROM finding_oob_bindings WHERE finding_id = $1 ORDER BY position, id`, findingID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id int64
		var role, note string
		var position int
		if err := rows.Scan(&id, &role, &note, &position); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d:%s:%s:%d", id, role, note, position))
	}
	return out
}

func TestBindFindingOOB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-bind")
	otherTask, otherExp := testEngagement(t, s, "oob-bind-other")
	f, g := addOOBTestFinding(t, s, taskID, expID, "ssrf"), addOOBTestFinding(t, s, taskID, expID, "xxe")
	foreign := addOOBTestFinding(t, s, otherTask, otherExp, "foreign")
	a, b, unbound := addCallback(t, s, taskID), addCallback(t, s, taskID), addCallback(t, s, taskID)
	theirs := addCallback(t, s, otherTask)
	bind := func(finding, callback int64, role, note string) {
		t.Helper()
		if err := s.BindFindingOOB(ctx, taskID, finding, callback, role, note); err != nil {
			t.Fatal(err)
		}
	}
	bind(g, b, "verification", "") // the later finding first, as finding_ids are sorted
	bind(f, b, "supporting", "first")
	bind(f, a, "baseline", "")
	bind(f, b, "proof", "again\x00\xff") // replaces the role and note, not the place
	if got, want := boundCallbacks(t, s, f), []string{fmt.Sprintf("%d:proof:again\uFFFD:0", b), fmt.Sprintf("%d:baseline::1", a)}; !slices.Equal(got, want) {
		t.Errorf("bound %q, want %q", got, want)
	}
	if n, err := s.FindingOOBCount(ctx, f); err != nil || n != 2 {
		t.Errorf("count = %d, %v; want 2", n, err)
	}

	want := map[int64][]int64{a: {f}, b: {f, g}, unbound: {}}
	list, err := s.ListOOBInteractions(ctx, taskID, tools.OOBInteractionFilter{})
	if err != nil || len(list) != len(want) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	for _, in := range list {
		one, err := s.GetOOBInteraction(ctx, taskID, in.ID)
		if err != nil || !slices.Equal(in.FindingIDs, want[in.ID]) || !slices.Equal(one.FindingIDs, want[in.ID]) {
			t.Errorf("callback %d: listed with %v, read with %+v, %v; want %v", in.ID, in.FindingIDs, one, err, want[in.ID])
		}
	}

	for name, c := range map[string]struct{ finding, callback int64 }{
		"another engagement's callback": {f, theirs},
		"a callback that never was":     {f, 1 << 60},
	} {
		if err := s.BindFindingOOB(ctx, taskID, c.finding, c.callback, "proof", ""); !errors.Is(err, tools.ErrOOBInteractionNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, id := range []int64{foreign, 1 << 60} {
		if err := s.BindFindingOOB(ctx, taskID, id, a, "proof", ""); err == nil || !strings.Contains(err.Error(), "not found") || errors.Is(err, tools.ErrOOBInteractionNotFound) {
			t.Errorf("finding %d: %v; want it not found", id, err)
		}
	}
	if err := s.BindFindingOOB(ctx, taskID, f, unbound, "exploit", ""); err == nil {
		t.Error("the database took a role that does not exist")
	}

	// A merged finding names the one that stands, at the end of the chain.
	last := addOOBTestFinding(t, s, taskID, expID, "kept")
	for _, m := range [][2]int64{{g, f}, {last, g}} {
		if _, err := s.MergeFindings(ctx, taskID, m[0], []int64{m[1]}); err != nil {
			t.Fatal(err)
		}
	}
	var merged tools.FindingMergedError
	if err := s.BindFindingOOB(ctx, taskID, f, unbound, "proof", ""); !errors.As(err, &merged) || merged.MergedInto != last {
		t.Errorf("a merged finding: %v; want it to name finding %d", err, last)
	}
	if err := s.DismissFinding(ctx, taskID, last, "false positive"); err != nil {
		t.Fatal(err)
	}
	var dismissed tools.FindingDismissedError
	if err := s.BindFindingOOB(ctx, taskID, last, unbound, "proof", ""); !errors.As(err, &dismissed) {
		t.Errorf("a dismissed finding: %v", err)
	}
	if err := s.BindFindingOOB(ctx, taskID, f, unbound, "proof", ""); !errors.As(err, &dismissed) || dismissed.FindingID != last {
		t.Errorf("one merged into a dismissed finding: %v; want it to name finding %d as dismissed", err, last)
	}
	if in, err := s.GetOOBInteraction(ctx, taskID, a); err != nil || !slices.Equal(in.FindingIDs, []int64{f, g, last}) {
		t.Errorf("callback %d = %+v, %v; want it to name the merged and dismissed findings too", a, in, err)
	}
	if in, err := s.GetOOBInteraction(ctx, taskID, unbound); err != nil || len(in.FindingIDs) != 0 {
		t.Errorf("a refused bind left %+v, %v", in, err)
	}
}

// A bind that fails must not be reported as done: the callback could then be pruned.
func TestBindFindingOOBReportsDatabaseErrors(t *testing.T) {
	t.Parallel()
	lost := errors.New("connection lost")
	for _, step := range []string{"lock", "finding", "insert", "commit"} {
		at := func(name string) error {
			if name == step {
				return lost
			}
			return nil
		}
		s, mock := newRegexpMockStore(t)
		taskID := int64(1)
		mock.ExpectBegin()
		mock.ExpectExec(`SELECT id FROM explorations`).WillReturnResult(sqlmock.NewResult(0, 1)).WillReturnError(at("lock"))
		mock.ExpectQuery(`SELECT .+ FROM findings WHERE id = .+ FOR UPDATE`).
			WillReturnRows(sqlmock.NewRows(strings.Split(findingSelectCols, ", ")).AddRow(
				int64(8), &taskID, nil, "ssrf", "", "high", "", "", "", json.RawMessage("[]"), "pending", "",
				nil, false, "", time.Now(), "", "", "", "")).WillReturnError(at("finding"))
		mock.ExpectExec(`INSERT INTO finding_oob_bindings`).WillReturnResult(sqlmock.NewResult(0, 1)).WillReturnError(at("insert"))
		mock.ExpectCommit().WillReturnError(at("commit"))
		if err := s.BindFindingOOB(context.Background(), taskID, 8, 3, "proof", ""); !errors.Is(err, lost) {
			t.Errorf("%s fails: %v", step, err)
		}
	}
}

// Without this, a target could delete the evidence against it by flooding one
// name, and any finding would lose its callbacks after the retention period.
func TestPruneKeepsBoundCallbacks(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-prune-bound")
	live, gone := addOOBTestFinding(t, s, taskID, expID, "live"), addOOBTestFinding(t, s, taskID, expID, "dismissed")
	sub := oobSubdomain(t, "bound")
	if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "", 0); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for range 6 {
		in, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{Protocol: "dns", UniqueID: sub})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, in.ID)
	}
	for finding, id := range map[int64]int64{live: ids[0], gone: ids[2]} {
		if err := s.BindFindingOOB(ctx, taskID, finding, id, "baseline", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DismissFinding(ctx, taskID, gone, "can be restored"); err != nil {
		t.Fatal(err)
	}
	// Bound, and among the newest: it takes up one of the places the cap leaves.
	if err := s.BindFindingOOB(ctx, taskID, live, ids[5], "proof", ""); err != nil {
		t.Fatal(err)
	}
	kept := func() []int64 {
		t.Helper()
		list, err := s.ListOOBInteractions(ctx, taskID, tools.OOBInteractionFilter{})
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, in := range list {
			out = append(out, in.ID)
		}
		return out
	}
	if n, err := s.PruneOOBInteractions(ctx, taskID, 2, time.Time{}); err != nil || n != 2 {
		t.Errorf("the cap deleted %d, %v; want 2", n, err)
	}
	if got, want := kept(), []int64{ids[0], ids[2], ids[4], ids[5]}; !slices.Equal(got, want) {
		t.Errorf("the cap kept %v, want the bound and the newest %v", got, want)
	}
	if d, err := s.DroppedOOBInteractions(ctx, taskID, sub); err != nil || len(d) != 1 || d[0].Count != 2 {
		t.Errorf("dropped = %+v, %v; want the 2 deleted ones", d, err)
	}
	if n, err := s.PruneOOBInteractions(ctx, taskID, 0, time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Errorf("retention deleted %d, %v; want 1", n, err)
	}
	if got, want := kept(), []int64{ids[0], ids[2], ids[5]}; !slices.Equal(got, want) {
		t.Errorf("retention kept %v, want the bound %v", got, want)
	}
	// A serve from before the table, still running, prunes without looking at it.
	if _, err := s.ExecContext(ctx, `DELETE FROM oob_interactions WHERE task_id = $1`, taskID); err == nil {
		t.Error("the database let a bound callback go")
	}
}

// A fetch prunes while an agent binds what the last one listed. Whichever comes
// first, a bind that succeeds must leave the callback there.
func TestBindFindingOOBAgainstPrune(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-bind-prune")
	f := addOOBTestFinding(t, s, taskID, expID, "ssrf")
	for range 40 {
		id := addCallback(t, s, taskID)
		addCallback(t, s, taskID)
		var bindErr, pruneErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); bindErr = s.BindFindingOOB(ctx, taskID, f, id, "proof", "") }()
		go func() { defer wg.Done(); _, pruneErr = s.PruneOOBInteractions(ctx, taskID, 1, time.Time{}) }()
		wg.Wait()
		if pruneErr != nil {
			t.Fatal(pruneErr)
		}
		in, err := s.GetOOBInteraction(ctx, taskID, id)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case bindErr == nil && (in == nil || !slices.Equal(in.FindingIDs, []int64{f})):
			t.Fatalf("callback %d was bound, then deleted: %+v", id, in)
		case bindErr != nil && !errors.Is(bindErr, tools.ErrOOBInteractionNotFound):
			t.Fatal(bindErr)
		}
	}
}

// The race above seldom hits the moment that matters, so this holds the bind
// back while another transaction has the engagement.
func TestBindFindingOOBWaitsForTheEngagement(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-bind-lock")
	f, id := addOOBTestFinding(t, s, taskID, expID, "ssrf"), addCallback(t, s, taskID)
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockExploration(ctx, tx, expID); err != nil {
		t.Fatal(err)
	}
	bound := make(chan error, 1)
	go func() { bound <- s.BindFindingOOB(ctx, taskID, f, id, "proof", "") }()
	select {
	case err := <-bound:
		t.Fatalf("bound while the engagement was locked: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// A merge locks the finding next, so a bind that held it would deadlock.
	if _, err := lockFindingTx(ctx, tx, taskID, f); err != nil {
		t.Fatalf("lock the finding while the bind waits: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oob_interactions WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-bound; !errors.Is(err, tools.ErrOOBInteractionNotFound) {
		t.Errorf("after the callback was deleted: %v", err)
	}
}

func TestMergeCopiesBoundCallbacks(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-merge")
	kept, sec := addOOBTestFinding(t, s, taskID, expID, "kept"), addOOBTestFinding(t, s, taskID, expID, "secondary")
	second, late := addOOBTestFinding(t, s, taskID, expID, "second"), addOOBTestFinding(t, s, taskID, expID, "late")
	own, shared, theirs := addCallback(t, s, taskID), addCallback(t, s, taskID), addCallback(t, s, taskID)
	verified, weak := addCallback(t, s, taskID), addCallback(t, s, taskID)
	seconds, lates := addCallback(t, s, taskID), addCallback(t, s, taskID)
	for _, b := range []struct {
		finding, callback int64
		role, note        string
	}{
		{kept, own, "proof", "own"},
		{kept, shared, "supporting", "mine"},
		{kept, verified, "verification", ""},
		{kept, weak, "supporting", ""},
		{sec, theirs, "baseline", "theirs"},
		{sec, shared, "verification", "theirs"},
		{sec, verified, "proof", ""},
		{sec, weak, "baseline", ""},
		{second, theirs, "supporting", ""},
		{second, seconds, "supporting", "second"},
		{late, lates, "proof", "late"},
	} {
		if err := s.BindFindingOOB(ctx, taskID, b.finding, b.callback, b.role, b.note); err != nil {
			t.Fatal(err)
		}
	}
	before := boundCallbacks(t, s, sec)
	// The last goes into a finding already merged, so its callbacks belong on the one kept.
	for _, m := range [][]int64{{kept, sec, second}, {sec, late}} {
		if _, err := s.MergeFindings(ctx, taskID, m[0], m[1:]); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		fmt.Sprintf("%d:proof:own:0", own), fmt.Sprintf("%d:verification:mine:1", shared),
		fmt.Sprintf("%d:verification::2", verified), fmt.Sprintf("%d:supporting::3", weak),
		fmt.Sprintf("%d:baseline:theirs:4", theirs), fmt.Sprintf("%d:supporting:second:5", seconds), fmt.Sprintf("%d:proof:late:6", lates),
	}
	if got := boundCallbacks(t, s, kept); !slices.Equal(got, want) {
		t.Errorf("the kept finding has %q, want %q", got, want)
	}
	if got := boundCallbacks(t, s, sec); !slices.Equal(got, before) {
		t.Errorf("the merged finding has %q, want %q as before", got, before)
	}
}

// Anyone who learns the name can call it, so a callback must not turn a scanner
// match nobody reproduced into a proven goal or a confirmed finding.
func TestCallbackDoesNotBackALead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-lead")
	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "reach the inside"}}, false); err != nil {
		t.Fatal(err)
	}
	goals, err := s.ListNodes(ctx, expID, KindGoal, 1)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, %v", goals, err)
	}
	lead, node, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "ssrf", Name: "Blind SSRF", Severity: "high", Summary: "s",
		Worker: "scanner:nuclei", Status: FindingStatusLead,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterExplorationTools(reg, s, expID)
	tools.RegisterFindingTools(reg, s, taskID, expID)
	tools.RegisterReportTools(reg, s, taskID, expID)
	tools.RegisterOOBTools(reg, s, nil, taskID)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, role := range []string{"proof", "verification"} {
		r := run("bind_finding_oob", map[string]any{"finding_id": lead, "interaction_id": addCallback(t, s, taskID), "role": role})
		if r.IsError || !strings.Contains(r.Content, "also bind the request") {
			t.Fatalf("bind_finding_oob as %s: %+v", role, r)
		}
	}
	prove := map[string]any{"goal_id": goals[0].ID, "evidence_id": node, "reason": "called back"}
	if r := run("prove_goal", prove); !r.IsError || !strings.Contains(r.Content, "callback alone does not count") {
		t.Errorf("prove_goal with a lead that has only callbacks: %+v; want it refused, saying why", r)
	}
	if r := run("generate_report", nil); !strings.Contains(r.Content, "Unreproduced scanner leads: **1**") {
		t.Errorf("the report confirms a lead with only callbacks:\n%s", r.Content)
	}
	if r := run("list_findings", nil); !strings.Contains(r.Content, `"oob_count":2`) {
		t.Errorf("list_findings: %s", r.Content)
	}

	// With the request bound the goal can be proven, and then rests on that
	// request alone: the callbacks do not let it go.
	if err := s.BindFindingTraffic(ctx, taskID, lead, "snap", "proof", "", 0); err != nil {
		t.Fatal(err)
	}
	r := run("bind_finding_oob", map[string]any{"finding_id": lead, "interaction_id": addCallback(t, s, taskID), "role": "proof"})
	if r.IsError || strings.Contains(r.Content, "also bind the request") {
		t.Errorf("with the request bound: %+v", r)
	}
	if r := run("prove_goal", prove); r.IsError {
		t.Fatalf("prove_goal with the request bound: %s", r.Content)
	}
	if err := s.BindFindingTraffic(ctx, taskID, lead, "snap", "supporting", "", 0); err == nil {
		t.Error("the request was weakened though only callbacks were left behind the goal")
	}
}

func TestListFindingOOB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-list-bound")
	otherTask, _ := testEngagement(t, s, "oob-list-bound-other")
	f, bare := addOOBTestFinding(t, s, taskID, expID, "blind"), addOOBTestFinding(t, s, taskID, expID, "bare")
	sub := fmt.Sprintf("listbound%d", taskID)
	if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.test", "url parameter", 0); err != nil {
		t.Fatal(err)
	}
	plain := addCallback(t, s, taskID)
	inScope := true
	http, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{
		Protocol: "http", UniqueID: sub, FullID: "x." + sub, SourceIP: "203.0.113.9", QueryName: "q", DNSQType: "AAAA", HTTPMethod: "GET", HTTPPath: "/a",
		Headers: []tools.OOBHeader{{Name: "User-Agent", Value: "curl"}}, Body: []byte("hello"), BodySize: 9000, InScopeSource: &inScope, ReceivedAt: time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []struct {
		id         int64
		role, note string
	}{{http.ID, "supporting", ""}, {plain, "baseline", ""}, {http.ID, "proof", "GET /fetch"}} {
		if err := s.BindFindingOOB(ctx, taskID, f, b.id, b.role, b.note); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListFindingOOB(ctx, taskID, f)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListFindingOOB = %+v, %v; want both", got, err)
	}
	want, err := s.GetOOBInteraction(ctx, taskID, http.ID)
	if err != nil || want == nil {
		t.Fatalf("GetOOBInteraction = %+v, %v", want, err)
	}
	want.Headers, want.Body, want.FindingIDs = nil, nil, nil
	if !reflect.DeepEqual(got[0].Interaction, *want) || want.Label != "url parameter" {
		t.Errorf("callback = %+v, want %+v", got[0].Interaction, *want)
	}
	if b := got[0]; b.ID == 0 || b.FindingID != f || b.Role != "proof" || b.Note != "GET /fetch" || b.Position != 0 {
		t.Errorf("first binding = %+v", b)
	}
	if b := got[1]; b.Interaction.ID != plain || b.Role != "baseline" || b.Position != 1 || b.Interaction.InScopeSource != nil {
		t.Errorf("second binding = %+v", b)
	}
	for name, ids := range map[string][2]int64{"nothing bound": {taskID, bare}, "another engagement": {otherTask, f}} {
		if got, err := s.ListFindingOOB(ctx, ids[0], ids[1]); err != nil || len(got) != 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// A finding must not look as if it had no callbacks when they could not be read.
func TestListFindingOOBReportsDatabaseErrors(t *testing.T) {
	t.Parallel()
	lost := errors.New("connection lost")
	row := make([]driver.Value, 21)
	for i := range row {
		row[i] = 1
	}
	rows := func() *sqlmock.Rows { return sqlmock.NewRows(make([]string, len(row))).AddRow(row...) }
	for step, fail := range map[string]func(*sqlmock.ExpectedQuery){
		"query": func(q *sqlmock.ExpectedQuery) { q.WillReturnError(lost) },
		"scan":  func(q *sqlmock.ExpectedQuery) { q.WillReturnRows(rows()) }, // 1 is no time
		"next":  func(q *sqlmock.ExpectedQuery) { q.WillReturnRows(rows().RowError(0, lost)) },
	} {
		s, mock := newRegexpMockStore(t)
		fail(mock.ExpectQuery(`FROM finding_oob_bindings`))
		if got, err := s.ListFindingOOB(context.Background(), 1, 8); err == nil {
			t.Errorf("%s fails: %+v and no error", step, got)
		}
	}
}

func TestLogTaskActivity(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "task-activity")
	for taskID == expID { // equal ids would hide a mix-up
		if _, err := s.CreateExploration("", ""); err != nil {
			t.Fatal(err)
		}
		taskID, expID = testEngagement(t, s, "task-activity")
	}
	entry := tools.ActivityEntry{Worker: "w", Kind: "callback", Tool: "oob_interactions", IsError: true, Summary: "sum", Detail: "det"}
	if err := s.LogTaskActivity(ctx, taskID, entry); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListActivity(ctx, expID, tools.ActivityFilter{Kind: "callback"})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListActivity = %+v, %v; want the entry", got, err)
	}
	if a := got[0]; (tools.ActivityEntry{Worker: a.Worker, Kind: a.Kind, Tool: a.Tool, IsError: a.IsError, Summary: a.Summary, Detail: a.Detail}) != entry {
		t.Errorf("logged %+v, want %+v", a, entry)
	}

	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskExploration(ctx, tx, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tasks WHERE id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM explorations WHERE id = $1`, expID); err != nil {
		t.Fatal(err)
	}
	logged := make(chan error, 1)
	go func() { logged <- s.LogTaskActivity(ctx, taskID, entry) }()
	select {
	case err := <-logged:
		t.Fatalf("logged while the engagement was being deleted: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-logged; err != nil {
		t.Errorf("an engagement deleted meanwhile: %v", err)
	}
	over, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.LogTaskActivity(over, taskID, entry); err == nil {
		t.Error("an entry that was not written is not reported")
	}
}
