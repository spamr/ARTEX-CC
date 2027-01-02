package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestWaiveAndReopenGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "waive")
	_, otherExp := testEngagement(t, s, "waive-other")
	_, node := addTestFinding(t, s, taskID, expID)
	goal := openGoal(t, s, expID, "typo")
	met := provedGoal(t, s, expID, node)
	intent := doneIntent(t, s, expID, "r")

	// A goal reopened earlier keeps that in its history only.
	proveGoal(t, s, expID, goal, node)
	if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "weak"); err != nil {
		t.Fatal(err)
	}
	if err := s.WaiveGoal(ctx, expID, goal, "web-ui", "client\x00withdrew it"); err != nil {
		t.Fatalf("WaiveGoal: %v", err)
	}
	g, _ := s.NodeDetail(ctx, goal)
	if g.State != tools.StateGoalWaived || g.Payload["waive_reason"] != `client\x00withdrew it` || g.Payload["waived_by"] != "web-ui" ||
		!strings.HasSuffix(g.Payload["waived_at"].(string), "Z") || g.Payload["reopen_reason"] != nil || g.Payload["text"] != "typo" {
		t.Errorf("waived goal = %+v", g)
	}
	for id, want := range map[int64]error{goal: tools.ErrNotWaivable, met: tools.ErrNotWaivable, intent: tools.ErrNotWaivable, 1 << 40: tools.ErrNodeNotFound} {
		if err := s.WaiveGoal(ctx, expID, id, "web-ui", "again"); !errors.Is(err, want) {
			t.Errorf("WaiveGoal(%d) = %v, want %v", id, err, want)
		}
	}
	open := openGoal(t, s, expID, "other")
	if err := s.WaiveGoal(ctx, otherExp, open, "web-ui", "r"); !errors.Is(err, tools.ErrNodeNotFound) || goalState(t, s, open) != "open" {
		t.Errorf("from another exploration: %v, state %q", err, goalState(t, s, open))
	}
	if g, _ := s.NodeDetail(ctx, goal); g.Payload["waive_reason"] != `client\x00withdrew it` {
		t.Errorf("a refused waiver changed the reason: %v", g.Payload)
	}

	if err := s.ProveGoal(ctx, expID, goal, node); !errors.Is(err, tools.ErrGoalWaived) || goalState(t, s, goal) != tools.StateGoalWaived {
		t.Errorf("ProveGoal = %v, state %q", err, goalState(t, s, goal))
	}
	if err := s.CompleteEngagement(ctx, taskID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "back in scope"); err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	g, _ = s.NodeDetail(ctx, goal)
	h, _ := json.Marshal(g.Payload["history"])
	if g.State != "open" || g.Payload["waive_reason"] != nil || g.Payload["waived_by"] != nil || g.Payload["waived_at"] != nil ||
		!strings.Contains(string(h), `"state":"abandoned"`) || !strings.Contains(string(h), "withdrew it") {
		t.Errorf("reopened goal = %+v", g)
	}
	if task, exp := engagementStatus(t, s, taskID); task != "running" || exp != "open" {
		t.Errorf("engagement status = %s/%s, want running/open", task, exp)
	}
}

func TestWaivedGoalIsNotCounted(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "waive-counts")
	_, node := addTestFinding(t, s, taskID, expID)
	res, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "a", VulnClass: "sqli"}, {Text: "b", VulnClass: "rce"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	a, b := res.Created[0].ID, res.Created[1].ID
	check := func(when string, met bool, unproven, unexamined int) {
		t.Helper()
		list, err := s.ListEngagements(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list {
			if e.ID == taskID && e.GoalsMet != met {
				t.Errorf("%s: goals_met = %v, want %v", when, e.GoalsMet, met)
			}
		}
		gaps, err := s.ListCoverageGaps(ctx, taskID, expID)
		if err != nil || gaps.Totals.UnprovenGoals != unproven {
			t.Errorf("%s: unproven goals = %+v, %v, want %d", when, gaps, err, unproven)
		}
		stats, err := s.CoverageStats(taskID)
		if err != nil || len(stats.Unexamined) != unexamined {
			t.Errorf("%s: unexamined = %+v, %v, want %d", when, stats, err, unexamined)
		}
	}
	check("both open", false, 2, 2)
	if err := s.WaiveGoal(ctx, expID, b, "web-ui", "r"); err != nil {
		t.Fatal(err)
	}
	check("one waived", false, 1, 1)
	proveGoal(t, s, expID, a, node)
	check("the other met", true, 0, 1)
	if _, err := s.ReopenNode(ctx, expID, a, "web-ui", "r"); err != nil {
		t.Fatal(err)
	}
	if err := s.WaiveGoal(ctx, expID, a, "web-ui", "r"); err != nil {
		t.Fatal(err)
	}
	check("all waived", false, 0, 0)
}

func TestImportDropsWaiver(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "waive-export")
	goal := openGoal(t, s, expID, "typo")
	if err := s.WaiveGoal(ctx, expID, goal, "web-ui", "client withdrew it"); err != nil {
		t.Fatal(err)
	}
	data, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	_, newExp, err := s.ImportEngagementData(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	goals, err := s.ListNodes(ctx, newExp, KindGoal, 0)
	if err != nil || len(goals) != 1 {
		t.Fatalf("imported goals = %+v, %v", goals, err)
	}
	if g := goals[0]; g.State != "open" || len(g.Payload) != 1 || g.Payload["text"] != "typo" {
		t.Errorf("imported goal = %+v, want it open with its text only", g)
	}
}

// Losing or moving a proof decides the state of met goals only.
func TestWaivedGoalIgnoresItsOldProofs(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(s *Store, taskID, expID, intent, finding, other int64) error{
		"dismiss": func(s *Store, taskID, _, _, finding, _ int64) error {
			return s.DismissFinding(context.Background(), taskID, finding, "fp")
		},
		"merge": func(s *Store, taskID, _, _, finding, other int64) error {
			_, err := s.MergeFindings(context.Background(), taskID, other, []int64{finding})
			return err
		},
		"reopen the intent": func(s *Store, _, expID, intent, _, _ int64) error {
			_, err := s.ReopenNode(context.Background(), expID, intent, "web-ui", "redo")
			return err
		},
		"merge after the intent reopened": func(s *Store, taskID, expID, intent, finding, other int64) error {
			if _, err := s.ReopenNode(context.Background(), expID, intent, "web-ui", "redo"); err != nil {
				return err
			}
			_, err := s.MergeFindings(context.Background(), taskID, other, []int64{finding})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := testDB(t)
			ctx := context.Background()
			taskID, expID := testEngagement(t, s, "waive-proof "+name)
			intent := doneIntent(t, s, expID, "r")
			node, _ := intentYields(t, s, taskID, expID, intent)
			other, _ := addTestFinding(t, s, taskID, expID)
			var finding int64
			if err := s.QueryRowContext(ctx, `SELECT id FROM findings WHERE node_id = $1`, node).Scan(&finding); err != nil {
				t.Fatal(err)
			}
			goal := openGoal(t, s, expID, "g")
			proveGoal(t, s, expID, goal, node)
			if _, err := s.ReopenNode(ctx, expID, goal, "web-ui", "weak"); err != nil {
				t.Fatal(err)
			}
			if err := s.WaiveGoal(ctx, expID, goal, "web-ui", "withdrawn"); err != nil {
				t.Fatal(err)
			}
			before, _ := s.NodeDetail(ctx, goal)
			if err := lose(s, taskID, expID, intent, finding, other); err != nil {
				t.Fatal(err)
			}
			after, _ := s.NodeDetail(ctx, goal)
			if b, a := jsonOf(before.Payload), jsonOf(after.Payload); after.State != tools.StateGoalWaived || a != b {
				t.Errorf("goal = %q %s, want it waived with %s", after.State, a, b)
			}
		})
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestWaiveRaces(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "waive-races")
	_, node := addTestFinding(t, s, taskID, expID)
	waive := func(g int64, why string) error { return s.WaiveGoal(ctx, expID, g, "web-ui", why) }
	race := func(a, b func() error) (ea, eb error) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for err, f := range map[*error]func() error{&ea: a, &eb: b} {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; *err = f() }()
		}
		close(start)
		wg.Wait()
		return ea, eb
	}
	// wins counts both orders, so a run in which one side always came first shows.
	wins := map[string]int{}
	for i := range 90 {
		// The waiver is the shortest of the three, so every other round it starts later.
		late := func() { time.Sleep(time.Duration(i%2*i) * 50 * time.Microsecond) }
		g := openGoal(t, s, expID, "prove "+t.Name()+jsonOf(wins))
		w, p := race(func() error { late(); return waive(g, "a") }, func() error { return s.ProveGoal(ctx, expID, g, node) })
		switch state := goalState(t, s, g); {
		case w == nil && errors.Is(p, tools.ErrGoalWaived) && state == tools.StateGoalWaived:
			wins["waived, not proved"]++
		case p == nil && errors.Is(w, tools.ErrNotWaivable) && state == "met":
			wins["proved, not waived"]++
		default:
			t.Fatalf("waive = %v, prove = %v, state %q", w, p, state)
		}

		g = openGoal(t, s, expID, "twice "+jsonOf(wins))
		a, b := race(func() error { return waive(g, "a") }, func() error { return waive(g, "b") })
		n, _ := s.NodeDetail(ctx, g)
		switch {
		case a == nil && errors.Is(b, tools.ErrNotWaivable) && n.Payload["waive_reason"] == "a":
			wins["first reason"]++
		case b == nil && errors.Is(a, tools.ErrNotWaivable) && n.Payload["waive_reason"] == "b":
			wins["second reason"]++
		default:
			t.Fatalf("waive a = %v, waive b = %v, payload %v", a, b, n.Payload)
		}

		// On a waived goal the reopening always works, and the waiver only after it.
		r, w := race(func() error { _, err := s.ReopenNode(ctx, expID, g, "web-ui", "r"); return err }, func() error { late(); return waive(g, "c") })
		switch state := goalState(t, s, g); {
		case r == nil && errors.Is(w, tools.ErrNotWaivable) && state == "open":
			wins["waive refused, then reopened"]++
		case r == nil && w == nil && state == tools.StateGoalWaived:
			wins["reopened, then waived"]++
		default:
			t.Fatalf("reopen = %v, waive = %v, state %q", r, w, state)
		}
	}
	t.Log(wins)
}

func TestGenerateReportListsWaivedGoals(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := t.Context()
	taskID, expID := testEngagement(t, s, "waive-report")
	res, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "dump the db", VulnClass: "sqli"}, {Text: "run [code](http://evil.example)\n# x", VulnClass: "rce"}, {Text: "typo"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterReportTools(reg, s, taskID, expID)
	tool, _ := reg.Lookup("generate_report")
	report := func() string {
		t.Helper()
		r, err := tool.Run(ctx, json.RawMessage(`{}`))
		if err != nil || r.IsError {
			t.Fatalf("generate_report: %v %s", err, r.Content)
		}
		return r.Content
	}
	if r := report(); strings.Contains(r, "aived") || !strings.Contains(r, "- unrecorded_risk_class rce\n") {
		t.Errorf("report before the waiver:\n%s", r)
	}
	for i, why := range []string{1: "client <b>withdrew</b> it\n- see mail", 2: "mistyped"} {
		if why != "" {
			if err := s.WaiveGoal(ctx, expID, res.Created[i].ID, "web-ui", why); err != nil {
				t.Fatal(err)
			}
		}
	}
	r := report()
	_, section, _ := strings.Cut(r, "## Waived goals\n")
	section, gaps, _ := strings.Cut(section, "## Coverage gaps\n")
	if want := "\n\n- run `[code](http://evil.example`) \\# x (rce): client &lt;b>withdrew&lt;/b> it - see mail\n- typo: mistyped\n\n"; !strings.HasSuffix(section, want) {
		t.Errorf("waived goals = %q, want them to end with %q", section, want)
	}
	if !strings.Contains(gaps, "- unrecorded_risk_class sqli\n") || strings.Contains(gaps, "rce") || strings.Contains(section, "dump the db") {
		t.Errorf("report after the waiver:\n%s", r)
	}
}

func TestMigrationReopensImportedAbandonedGoals(t *testing.T) {
	s, migrate := migrationDB(t)
	ctx := context.Background()
	migrate("0026")
	_, expID := testEngagement(t, s, "abandoned-goals")
	stored := func(kind, state, payload string) int64 {
		t.Helper()
		var id int64
		if err := s.QueryRowContext(ctx, `INSERT INTO exploration_nodes (exploration_id, kind, payload, state) VALUES ($1, $2, $3, $4) RETURNING id`,
			expID, kind, payload, state).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const waived = `{"text": "g", "waived_by": "web-ui", "waived_at": "2026-12-31T00:00:00Z", "waive_reason": "r"}`
	plain, marked := stored(KindGoal, "abandoned", `{"text": "g", "vulnclass": "rce"}`), stored(KindGoal, "abandoned", waived)
	text, list, met := stored(KindGoal, "abandoned", `"g"`), stored(KindGoal, "abandoned", `["waived_by"]`), stored(KindGoal, "met", `{"text": "m"}`)
	migrate("9999")
	for id, want := range map[int64]string{
		plain: `open {"text": "g", "vulnclass": "rce"}`, marked: `open {"text": "g"}`, text: `open "g"`, list: `open ["waived_by"]`, met: `met {"text": "m"}`,
	} {
		var got string
		if err := s.QueryRowContext(ctx, `SELECT state || ' ' || payload::text FROM exploration_nodes WHERE id = $1`, id).Scan(&got); err != nil || got != want {
			t.Errorf("goal = %s, %v, want %s", got, err, want)
		}
	}
	// A waiver the operator gives afterwards survives the next start.
	if err := s.WaiveGoal(ctx, expID, plain, "web-ui", "withdrawn"); err != nil {
		t.Fatal(err)
	}
	migrate("9999")
	if got := goalState(t, s, plain); got != tools.StateGoalWaived {
		t.Errorf("state after another start = %q", got)
	}
}
