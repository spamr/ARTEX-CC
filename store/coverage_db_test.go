package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestRecordCoverageValidationErrors(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	tests := []struct {
		name    string
		taskID  int64
		entry   tools.CoverageEntry
		wantErr string
	}{
		{"zero task_id", 0, tools.CoverageEntry{Surface: "s", RiskArea: "r", Outcome: OutcomeReported}, "task_id"},
		{"empty surface", 1, tools.CoverageEntry{RiskArea: "r", Outcome: OutcomeReported}, "surface"},
		{"empty risk_area", 1, tools.CoverageEntry{Surface: "s", Outcome: OutcomeReported}, "risk_area"},
		{"bad outcome", 1, tools.CoverageEntry{Surface: "s", RiskArea: "r", Outcome: "invalid"}, "outcome"},
		{"surface too long", 1, tools.CoverageEntry{Surface: strings.Repeat("x", 201), RiskArea: "r", Outcome: OutcomeReported}, "too long"},
		{"risk_area too long", 1, tools.CoverageEntry{Surface: "s", RiskArea: strings.Repeat("x", 65), Outcome: OutcomeReported}, "too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := s.RecordCoverage(ctx, tt.taskID, tt.entry)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestRecordCoverageSuccess(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectBegin()
	mock.ExpectExec("SELECT 1 FROM tasks").
		WithArgs(int64(1)).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs(int64(1), "login form", "authentication").
		WillReturnRows(sqlmock.NewRows([]string{"exists", "count"}).AddRow(false, 0))
	mock.ExpectExec("INSERT INTO coverage_ledger_history").
		WithArgs(int64(1), "login form", "authentication", OutcomeReported, "brute force", "no lockout", "worker1").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO coverage_ledger").
		WithArgs(int64(1), "login form", "authentication", OutcomeReported, "brute force", "no lockout", "worker1").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	err := s.RecordCoverage(ctx, 1, tools.CoverageEntry{
		Surface:  "login form",
		RiskArea: "Authentication",
		Outcome:  OutcomeReported,
		Evidence: "brute force",
		Reason:   "no lockout",
		Worker:   "worker1",
	})
	if err != nil {
		t.Fatalf("RecordCoverage: %v", err)
	}
}

func TestRecordCoverageLedgerFull(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectBegin()
	mock.ExpectExec("SELECT 1 FROM tasks").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT EXISTS").
		WillReturnRows(sqlmock.NewRows([]string{"exists", "count"}).AddRow(false, 2000))
	mock.ExpectRollback()

	err := s.RecordCoverage(ctx, 1, tools.CoverageEntry{
		Surface:  "new surface",
		RiskArea: "new area",
		Outcome:  OutcomeReported,
	})
	if err == nil {
		t.Fatal("expected error for full ledger")
	}
	if !strings.Contains(err.Error(), "full") {
		t.Errorf("error = %q, want to contain 'full'", err.Error())
	}
}

func TestCoverageStatsDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	now := time.Now()
	ledgerRows := sqlmock.NewRows([]string{"surface", "risk_area", "outcome", "evidence", "reason", "worker", "updated_at"}).
		AddRow("login", "authentication", OutcomeReported, "brute force", "no lockout", "w1", now).
		AddRow("api", "injection", OutcomeNeedsFollowUp, "", "", "w2", now).
		AddRow("upload", "file_upload", OutcomeNoIssueFound, "", "", "w3", now)

	mock.ExpectQuery("SELECT surface, risk_area, outcome").
		WithArgs(int64(1)).
		WillReturnRows(ledgerRows)

	classRows := sqlmock.NewRows([]string{"vulnclass"}).
		AddRow("xss").
		AddRow("authentication")

	mock.ExpectQuery("SELECT DISTINCT").
		WithArgs(int64(1)).
		WillReturnRows(classRows)

	stats, err := s.CoverageStats(1)
	if err != nil {
		t.Fatalf("CoverageStats: %v", err)
	}
	if len(stats.Entries) != 3 {
		t.Errorf("Entries = %d, want 3", len(stats.Entries))
	}
	if len(stats.Unexamined) != 1 {
		t.Errorf("Unexamined = %v, want [xss]", stats.Unexamined)
	} else if stats.Unexamined[0] != "xss" {
		t.Errorf("Unexamined[0] = %q, want %q", stats.Unexamined[0], "xss")
	}

	gapCount := 0
	for _, g := range stats.Gaps {
		if g.Kind == GapNeedsFollowUp {
			gapCount++
		}
		if g.Kind == GapMissingEvidence {
			gapCount++
		}
	}
	if gapCount < 2 {
		t.Errorf("expected at least 2 gaps (needs_follow_up + missing_evidence), got gaps: %v", stats.Gaps)
	}
}

func TestCoverageStatsEmpty(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	mock.ExpectQuery("SELECT surface, risk_area, outcome").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"surface", "risk_area", "outcome", "evidence", "reason", "worker", "updated_at"}))

	mock.ExpectQuery("SELECT DISTINCT").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"vulnclass"}))

	stats, err := s.CoverageStats(1)
	if err != nil {
		t.Fatalf("CoverageStats: %v", err)
	}
	if len(stats.Entries) != 0 {
		t.Errorf("Entries = %d, want 0", len(stats.Entries))
	}
}

func TestCoverageStatsMissingReason(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)

	now := time.Now()
	ledgerRows := sqlmock.NewRows([]string{"surface", "risk_area", "outcome", "evidence", "reason", "worker", "updated_at"}).
		AddRow("test", "area", OutcomeRuledOut, "some evidence", "", "w1", now)

	mock.ExpectQuery("SELECT surface, risk_area, outcome").
		WithArgs(int64(1)).
		WillReturnRows(ledgerRows)

	mock.ExpectQuery("SELECT DISTINCT").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"vulnclass"}))

	stats, err := s.CoverageStats(1)
	if err != nil {
		t.Fatalf("CoverageStats: %v", err)
	}
	found := false
	for _, g := range stats.Gaps {
		if g.Kind == GapMissingReason {
			found = true
		}
	}
	if !found {
		t.Error("expected missing_reason gap")
	}
}

func TestRecordCoverageRequiresEvidenceAndReason(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	for _, c := range []struct {
		entry   tools.CoverageEntry
		wantErr string
	}{
		{tools.CoverageEntry{Outcome: OutcomeNoIssueFound}, "no_issue_found needs evidence"},
		{tools.CoverageEntry{Outcome: OutcomeNoIssueFound, Evidence: " \t", Reason: "clean"}, "no_issue_found needs evidence"},
		{tools.CoverageEntry{Outcome: OutcomeRuledOut, Evidence: "fact 1"}, "ruled_out needs a reason"},
		{tools.CoverageEntry{Outcome: OutcomeNotApplicable, Reason: "\n"}, "not_applicable needs a reason"},
	} {
		c.entry.Surface, c.entry.RiskArea = "/login", "sqli"
		if err := s.RecordCoverage(context.Background(), 1, c.entry); err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%+v: error = %v, want %q", c.entry, err, c.wantErr)
		}
	}
}

func TestRecordCoverageChecksNamedEvidence(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "coverage-evidence")
	otherTask, otherExp := testEngagement(t, s, "coverage-evidence-other")
	node := func(exp int64, kind, state string) int64 {
		t.Helper()
		id, err := s.AddNode(ctx, exp, kind, map[string]any{"summary": "x"}, 5, state, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	finding := func(task, exp int64) (id, nodeID int64) {
		t.Helper()
		id, nodeID, err := s.AddFinding(ctx, tools.FindingInput{TaskID: task, ExplorationID: exp, VulnClass: "xss", Severity: SeverityHigh, Summary: "x"})
		if err != nil {
			t.Fatal(err)
		}
		return id, nodeID
	}
	fact, intent, goal := node(expID, KindFact, "confirmed"), node(expID, KindIntent, "open"), node(expID, KindGoal, "open")
	findingID, findingNode := finding(taskID, expID)
	otherFact := node(otherExp, KindFact, "confirmed")
	otherFinding, _ := finding(otherTask, otherExp)

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('1766000000-0001',1,'t','GET','/','http://t/',200,'text/html',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	capture := func(task int64, evidenceID string) {
		t.Helper()
		id, err := s.StartCommandCapture(ctx, task, "id", "", []byte{})
		if err == nil {
			err = s.FinishCommandCapture(ctx, id, evidenceID, "", 0)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	const captured, otherCaptured, absent = "ev00000000c0ffee01", "ev00000000c0ffee02", "ev00000000c0ffee03"
	capture(taskID, captured)
	capture(otherTask, otherCaptured)
	withProxy, noProxy := tools.NewRegistry(), tools.NewRegistry()
	tools.RegisterAll(noProxy, s, taskID, expID)
	tools.RegisterAll(withProxy, s, taskID, expID)
	tools.RegisterTrafficTools(withProxy, tr, s, taskID, expID, nil)
	files := evidence.NewStore(t.TempDir())
	tools.RegisterEvidenceTools(withProxy, files, s, taskID, expID, tools.ExecConfig{}, nil)
	save := func(task int64) string {
		t.Helper()
		ev, err := files.Save(ctx, task, findingID, "poc_output", "poc.txt", strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		return ev.ID
	}
	savedFile, otherFile := save(taskID), save(otherTask)

	const unbacked, unchecked = "names no recorded fact, finding, intent, exchange or evidence file", "was not checked"
	for i, c := range []struct {
		reg      *tools.Registry
		evidence string
		refused  string
		note     string
	}{
		{withProxy, fmt.Sprintf("fact %d", fact), "", ""},
		{withProxy, fmt.Sprintf("Fact #%d and intent-%d", fact, intent), "", ""},
		{withProxy, fmt.Sprintf("fact_id: %d", fact), "", ""},
		{withProxy, fmt.Sprintf("finding:%d", findingID), "", ""},
		{withProxy, fmt.Sprintf("finding %d", findingNode), "", ""},
		{withProxy, fmt.Sprint(intent), "", ""},
		{withProxy, "traffic 1766000000-0001 returned 401", "", ""},
		{withProxy, "looks fine", "", unbacked},
		{withProxy, "3 payloads, all 403; artifact 7 unchanged", "", unbacked},
		{withProxy, "fact 999999999", "fact 999999999", ""},
		{withProxy, "fact 99999999999999999999", "fact 99999999999999999999", ""},
		{withProxy, fmt.Sprintf("fact %d, fact 999999999", fact), "", "names fact 999999999, not found"},
		{withProxy, fmt.Sprintf("fact %d", intent), "fact", ""},
		{withProxy, fmt.Sprintf("fact %d", otherFact), "fact", ""},
		{withProxy, fmt.Sprintf("finding %d", otherFinding), "finding", ""},
		{withProxy, "999999999", "999999999", ""},
		{withProxy, fmt.Sprint(goal), fmt.Sprint(goal), ""},
		{withProxy, "traffic 1766000000-0002", "1766000000-0002", ""},
		{withProxy, "1766000000-0002, 1766000000-0001", "", "names traffic 1766000000-0002, not found"},
		{withProxy, "tcp-1766000000000-0001", "tcp-1766000000000-0001", ""},
		{withProxy, "traffic 1766000000-2", "1766000000-2", ""},
		{withProxy, fmt.Sprintf("fact %d, traffic 1766000000-0002", fact), "", "names traffic 1766000000-0002, not found"},
		{withProxy, fmt.Sprintf("facts %d, 999999999", fact), "", "names fact 999999999, not found"},
		{withProxy, fmt.Sprintf("fact: %d", fact), "", ""},
		{withProxy, "in fact 999999999 requests got a 403", "", "names fact 999999999, not found"},
		{withProxy, "in fact 999999999 requests got a 403", "", unbacked},
		{withProxy, fmt.Sprintf("fact %d shows it, fact 999999999 as well", fact), "", "names fact 999999999, not found"},
		{withProxy, "traffic 1766000000-0002 returned 401", "", "names traffic 1766000000-0002, not found"},
		{withProxy, captured, "", ""},
		{withProxy, fmt.Sprintf("evidence_id: %s, fact %d", captured, fact), "", ""},
		{withProxy, "sqlmap output in " + captured + " shows no injection", "", ""},
		{withProxy, absent, absent, ""},
		{withProxy, "evidence " + otherCaptured, otherCaptured, ""},
		{withProxy, "sqlmap output in " + otherCaptured, "", "names evidence " + otherCaptured + ", not found"},
		{withProxy, fmt.Sprintf("fact %d (999999403)", fact), "", "names fact 999999403, not found"},
		{withProxy, "fact 999999998, traffic 1766000000-0002", "fact 999999998, traffic 1766000000-0002", ""},
		{withProxy, "999999403, 999999404", "999999403, 999999404", ""},
		{withProxy, savedFile, "", ""},
		{withProxy, fmt.Sprintf("finding %d, %s", findingID, savedFile), "", ""},
		{withProxy, otherFile, otherFile, ""},
		{withProxy, "screenshot in " + otherFile, "", "names evidence " + otherFile + ", not found"},
		{noProxy, "traffic 1766000000-0001", "", unchecked},
		{noProxy, "fact 999999999, traffic 1766000000-0001", "", "names fact 999999999, not found"},
		{noProxy, fmt.Sprintf("fact %d", fact), "", ""},
	} {
		surface := fmt.Sprintf("/s%d", i)
		in, _ := json.Marshal(map[string]any{"surface": surface, "risk_area": "sqli", "outcome": "no_issue_found", "evidence": c.evidence})
		tool, _ := c.reg.Lookup("record_coverage")
		r, err := tool.Run(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		var stored int
		if err := s.QueryRowContext(ctx, `SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1 AND surface=$2`, taskID, surface).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if c.refused != "" {
			if !r.IsError || !strings.Contains(r.Content, c.refused) || stored != 0 {
				t.Errorf("%q: got %q (error %v, %d stored), want a refusal naming %q", c.evidence, r.Content, r.IsError, stored, c.refused)
			}
			continue
		}
		if r.IsError || stored != 1 || !strings.HasPrefix(r.Content, "recorded") || !strings.Contains(r.Content, c.note) || c.note == "" && r.Content != "recorded" {
			t.Errorf("%q: got %q (error %v, %d stored), want it recorded with note %q", c.evidence, r.Content, r.IsError, stored, c.note)
		}
	}
}

func TestGraphOverviewCountsCoverageStatsGaps(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "coverage-overview")
	if _, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "find ssrf", "vulnclass": "ssrf"}, 5, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, reason) VALUES
		($1,'/a','sqli','no_issue_found','',''), ($1,'/b','sqli','ruled_out','',''), ($1,'/c','sqli','needs_follow_up','',''), ($1,'/d','sqli','reported','','')`, taskID); err != nil {
		t.Fatal(err)
	}
	stats, err := s.CoverageStats(taskID)
	if err != nil {
		t.Fatal(err)
	}
	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats.Gaps) != 4 || ov.Coverage["entries"] != 4 || ov.Coverage["gaps"] != 4 || ov.Coverage["unexamined"] != 1 {
		t.Errorf("overview coverage = %v, want entries 4, gaps 4 and unexamined 1 as in %+v", ov.Coverage, stats)
	}
}

func TestGraphOverviewReportsUnreadableCoverageAndCredentials(t *testing.T) {
	t.Parallel()
	_, expID := testEngagement(t, testDB(t), "overview-unreadable")
	for _, table := range []string{"task_credentials", "coverage_ledger"} {
		db, err := sql.Open("pgx", os.Getenv("ARTEX_TEST_PG"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// One connection, whose temporary table hides the real one.
		db.SetMaxOpenConns(1)
		if _, err := db.Exec(`CREATE TEMP TABLE ` + table + `(x int)`); err != nil {
			t.Fatal(err)
		}
		if ov, err := (&Store{DB: db}).GraphOverview(context.Background(), expID); err == nil {
			t.Errorf("%s unreadable: got coverage %v and credentials %v, want an error", table, ov.Coverage, ov.Credentials)
		}
	}
}

func TestGenerateReportListsCoverageGaps(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "coverage-report")
	if _, err := s.AddNode(ctx, expID, KindGoal, map[string]any{"text": "find ssrf", "vulnclass": "ssrf"}, 5, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, reason) VALUES
		($1,'/a','sqli','no_issue_found','',''), ($1,$2,'xss','needs_follow_up','',''), ($1,'/done','sqli','reported','','')`,
		taskID, "/b` ![x](http://evil.example/p) <b>"); err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterReportTools(reg, s, taskID, expID)
	tool, _ := reg.Lookup("generate_report")
	r, err := tool.Run(ctx, json.RawMessage(`{}`))
	if err != nil || r.IsError {
		t.Fatalf("generate_report: %v %s", err, r.Content)
	}
	for _, want := range []string{
		"## Coverage gaps\n",
		"- Ledger entries: 3, open gaps: 3\n",
		"- unrecorded_risk_class ssrf\n",
		"- missing_evidence /a sqli\n",
		"- needs_follow_up /b\\` `![x](http://evil.example/p`) &lt;b> xss\n",
	} {
		if !strings.Contains(r.Content, want) {
			t.Errorf("report lacks %q:\n%s", want, r.Content)
		}
	}
	if strings.Contains(r.Content, "/done") {
		t.Errorf("report lists a surface without a gap:\n%s", r.Content)
	}
}
