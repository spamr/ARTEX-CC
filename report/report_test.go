package report

import (
	"strings"
	"testing"
	"time"
)

func TestMarkdownReport(t *testing.T) {
	t.Parallel()
	in := Input{
		Title:       "Acme Corp",
		Goal:        "Find vulnerabilities",
		GeneratedAt: time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC),
		AssetCounts: map[string]int{"subdomain": 5, "ip": 3},
		Findings: []ReportFinding{
			{ID: 1, Name: "SQL Injection", Severity: "critical", Summary: "Found SQLi in login", Evidence: "sqlmap output"},
			{ID: 2, Name: "XSS", Severity: "high", Summary: "Reflected XSS", Evidence: "alert(1)"},
		},
	}
	out := Markdown(in)
	for _, want := range []string{
		"# Penetration Test Report",
		"Acme Corp",
		"Find vulnerabilities",
		"2026-01-15",
		"Confirmed findings: **2**",
		"SQL Injection",
		"[CRITICAL]",
		"XSS",
		"[HIGH]",
		"sqlmap output",
		"subdomain 5",
		"ip 3",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestMarkdownMarksSupersededFinding(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings: []ReportFinding{
			{ID: 1, Name: "XSS", Severity: "high", Summary: "Reflected XSS", SupersededByReopen: 12},
			{ID: 2, Name: "SQLi", Severity: "low", Summary: "Blind SQLi"},
		},
	})
	if !strings.Contains(out, "Confirmed findings: **2**") {
		t.Error("superseded finding should still be listed")
	}
	if n := strings.Count(out, "_Superseded: intent #12 "); n != 1 {
		t.Errorf("superseded marker count = %d, want 1:\n%s", n, out)
	}
}

func TestMarkdownShowsEndpoint(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings: []ReportFinding{
			{ID: 1, Name: "IDOR", Severity: "high", Summary: "any user", Endpoint: "GET /api/users/{id} (parameter id)"},
			{ID: 2, Name: "Banner", Severity: "low", Summary: "version"},
			{ID: 3, Name: "Odd", Severity: "low", Summary: "odd", Endpoint: "GET /a`b"},
		},
	})
	if !strings.Contains(out, "### 1. [HIGH] IDOR\n\n**Endpoint**: `GET /api/users/{id} (parameter id)`\n\nany user\n") {
		t.Errorf("endpoint line missing or misplaced:\n%s", out)
	}
	if !strings.Contains(out, "**Endpoint**: ``GET /a`b``\n") {
		t.Errorf("backtick in endpoint not fenced:\n%s", out)
	}
	if n := strings.Count(out, "**Endpoint**"); n != 2 {
		t.Errorf("endpoint lines = %d, want 2", n)
	}
}

// TestMarkdownListsLeadsApart: an unreproduced scanner lead is not counted or
// listed as a confirmed finding, while a lead backed by proof or verification
// traffic is, marked as a lead.
func TestMarkdownListsLeadsApart(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings: []ReportFinding{
			{ID: 1, Name: "IDOR", Severity: "high", Summary: "any user", Evidence: "GET /api/users/2 200", Status: "pending"},
			{ID: 2, Name: "Log4Shell", Severity: "critical", Summary: "nuclei: Log4Shell", Evidence: "template: cve-2021-44228", Status: FindingStatusLead},
			{ID: 3, Name: "Exposed .git", Severity: "medium", Summary: "nuclei: git config", Status: FindingStatusLead, LeadBacked: true},
			{ID: 4, Name: "Old jQuery", Severity: "low", Summary: "nuclei: jquery", Status: FindingStatusLead},
		},
	})
	for _, want := range []string{
		"- Confirmed findings: **2**\n",
		"- Unreproduced scanner leads: **2** (not confirmed, listed separately)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	findings, leads, ok := strings.Cut(out, "## Unreproduced scanner leads\n")
	if !ok {
		t.Fatalf("no lead section:\n%s", out)
	}
	for _, want := range []string{
		"### 1. [HIGH] IDOR\n",
		"### 2. [MEDIUM] Exposed .git\n\n_Scanner lead, backed by recorded traffic bound as proof or verification._\n",
	} {
		if !strings.Contains(findings, want) {
			t.Errorf("findings section missing %q:\n%s", want, findings)
		}
	}
	for _, unwanted := range []string{"Log4Shell", "Old jQuery"} {
		if strings.Contains(findings, unwanted) {
			t.Errorf("unreproduced lead %q listed before the lead section:\n%s", unwanted, findings)
		}
	}
	if n := strings.Count(out, "_Scanner lead, backed"); n != 1 {
		t.Errorf("backed lead markers = %d, want 1", n)
	}

	for _, want := range []string{
		"Nobody has reproduced them, so they are not confirmed findings",
		"### 1. [CRITICAL] Log4Shell\n\nnuclei: Log4Shell\n\n**Scanner output:**\n\n```\ntemplate: cve-2021-44228\n```\n",
		"### 2. [LOW] Old jQuery\n",
	} {
		if !strings.Contains(leads, want) {
			t.Errorf("lead section missing %q:\n%s", want, leads)
		}
	}
	for _, unwanted := range []string{"IDOR", "Exposed .git", "PoC / Evidence"} {
		if strings.Contains(leads, unwanted) {
			t.Errorf("lead section holds %q:\n%s", unwanted, leads)
		}
	}
}

func TestMarkdownOnlyLeads(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 1, Name: "Log4Shell", Severity: "critical", Status: FindingStatusLead}},
	})
	for _, want := range []string{
		"Confirmed findings: **0**",
		"Unreproduced scanner leads: **1**",
		"_No vulnerabilities confirmed this time._",
		"## Unreproduced scanner leads\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
}

func TestMarkdownWithoutLeadsHasNoLeadSection(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 1, Name: "IDOR", Severity: "high", Status: "pending"}},
	})
	if strings.Contains(out, "lead") {
		t.Errorf("report without leads mentions them:\n%s", out)
	}
}

func TestInlineCode(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"GET /search":                 "`GET /search`",
		"GET /a`b":                    "``GET /a`b``",
		"GET /a``b":                   "```GET /a``b```",
		"`q":                          "`` `q ``",
		"q`":                          "`` q` ``",
		" GET\n\n## injected\t /y \r": "`GET ## injected /y`",
	} {
		if got := inlineCode(in); got != want {
			t.Errorf("inlineCode(%q) = %q, want %q", in, got, want)
		}
	}
	out := Markdown(Input{
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 1, Name: "XSS", Severity: "high", Endpoint: "GET /x (parameter q\n\n## injected)"}},
	})
	if strings.Contains(out, "\n## injected") {
		t.Errorf("a newline in the endpoint started a heading:\n%s", out)
	}
}

func TestEmptyReport(t *testing.T) {
	t.Parallel()
	in := Input{
		GeneratedAt: time.Now(),
	}
	out := Markdown(in)
	if !strings.Contains(out, "No vulnerabilities confirmed") {
		t.Error("empty report should say no vulnerabilities confirmed")
	}
	if !strings.Contains(out, "Confirmed findings: **0**") {
		t.Error("empty report should show 0 findings")
	}
}

func TestCSVInjectionSanitization(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"=cmd()", "'=cmd()"},
		{"+cmd()", "'+cmd()"},
		{"-cmd()", "'-cmd()"},
		{"@cmd()", "'@cmd()"},
		{"\tcmd()", "'\tcmd()"},
		{"\rcmd()", "'\rcmd()"},
		{"\ncmd()", "'\ncmd()"},
		{"＝cmd()", "'＝cmd()"},
		{"＋cmd()", "'＋cmd()"},
		{"－cmd()", "'－cmd()"},
		{"＠cmd()", "'＠cmd()"},
		{"normal", "normal"},
		{"x=1", "x=1"},
		{"é=1", "é=1"},
		{"", ""},
	}
	for _, tc := range tests {
		got := CSVCell(tc.input)
		if got != tc.want {
			t.Errorf("CSVCell(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestMarkdownWithCoverage(t *testing.T) {
	t.Parallel()
	in := Input{
		Title:       "Test",
		GeneratedAt: time.Now(),
		Coverage: &CoverageLedger{
			Entries: []CoverageEntry{{Surface: "/a", RiskArea: "xss", Outcome: "reported"}},
			Gaps:    []CoverageGap{{Kind: "needs_follow_up", Surface: "/a", RiskArea: "xss"}},
			Completeness: &CoverageCompleteness{
				State:  "partial",
				Caveat: "not all tested",
			},
		},
	}
	out := Markdown(in)
	for _, want := range []string{"Coverage gaps", "Completeness", "partial", "not all tested", "Ledger entries: 1", "open gaps: 1", "needs_follow_up /a xss"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in coverage output", want)
		}
	}
}

func TestMarkdownCoverageWithoutCompleteness(t *testing.T) {
	t.Parallel()
	in := Input{
		GeneratedAt: time.Now(),
		Coverage: &CoverageLedger{
			Entries: []CoverageEntry{},
			Gaps:    []CoverageGap{{Kind: "unrecorded", RiskArea: "sqli"}},
		},
	}
	out := Markdown(in)
	if strings.Contains(out, "Completeness") {
		t.Error("should not contain completeness when nil")
	}
	if !strings.Contains(out, "unrecorded sqli") {
		t.Error("should render gap without surface")
	}
}

func TestMarkdownWithQuality(t *testing.T) {
	t.Parallel()
	in := Input{
		Title:       "QA Test",
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 1, Name: "SQLi", Severity: "critical", Summary: "injection"}},
		Quality: map[int64]FindingQuality{
			1: {ID: 10, PoeLevel: 3, VerificationStatus: "verified", TrafficCount: 2, ConfidenceRationale: "confirmed via replay", Report: "full analysis"},
		},
	}
	out := Markdown(in)
	for _, want := range []string{"PoE level", "Verified", "2 bound traffic", "Confidence rationale", "confirmed via replay", "full analysis"} {
		if !strings.Contains(out, want) {
			t.Errorf("quality output missing %q", want)
		}
	}
}

func TestMarkdownQualityMissing(t *testing.T) {
	t.Parallel()
	in := Input{
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 99, Name: "Missing", Severity: "low"}},
		Quality:     map[int64]FindingQuality{},
	}
	out := Markdown(in)
	if !strings.Contains(out, "not assessed") {
		t.Error("missing quality row should show 'not assessed'")
	}
}

func TestMarkdownQualityUnavailable(t *testing.T) {
	t.Parallel()
	q := qualityFromRows(1, nil)
	out := qualityBullets(q, false)
	if !strings.Contains(out, "quality lookup failed") {
		t.Errorf("unavailable quality should mention lookup failed, got: %s", out)
	}
}

func TestQualityStaleReport(t *testing.T) {
	t.Parallel()
	in := Input{
		GeneratedAt: time.Now(),
		Findings:    []ReportFinding{{ID: 1, Name: "Stale", Severity: "high"}},
		Quality: map[int64]FindingQuality{
			1: {ID: 5, Report: "old report", EvidenceVersion: 3, ReportEvidenceVersion: 1},
		},
	}
	out := Markdown(in)
	if !strings.Contains(out, "evidence has changed") {
		t.Error("stale report notice missing")
	}
}

func TestVerificationLabels(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{"", "Unverified"},
		{VerificationUnverified, "Unverified"},
		{VerificationVerified, "Verified"},
		{VerificationBlocked, "Blocked"},
		{VerificationNotAssessed, "Not assessed"},
		{VerificationFalsePositive, "False positive"},
		{"custom_state", "custom_state"},
	}
	for _, c := range cases {
		if got := verificationLabel(c.in); got != c.want {
			t.Errorf("verificationLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMarkdownUnknownSeveritySortsLast(t *testing.T) {
	t.Parallel()
	out := Markdown(Input{Findings: []ReportFinding{
		{ID: 1, Name: "Odd", Severity: "info"},
		{ID: 2, Name: "Minor", Severity: "low"},
		{ID: 3, Name: "Major", Severity: "High"},
	}})
	major, minor, odd := strings.Index(out, "Major"), strings.Index(out, "Minor"), strings.Index(out, "Odd")
	if major < 0 || minor < 0 || odd < 0 || major > minor || minor > odd {
		t.Errorf("want Major, Minor, Odd in order, got:\n%s", out)
	}
}

func TestDetailedReportTruncation(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 10000)
	out := detailedReport(long, "**Report:**")
	if !strings.Contains(out, "truncated") {
		t.Error("long report should be truncated")
	}
	short := "short report"
	out = detailedReport(short, "**Report:**")
	if strings.Contains(out, "truncated") {
		t.Error("short report should not be truncated")
	}
	if !strings.Contains(out, short) {
		t.Error("short report content missing")
	}
}

func TestDetailedReportEmpty(t *testing.T) {
	t.Parallel()
	if out := detailedReport("", "heading"); out != "" {
		t.Errorf("empty body should return empty, got %q", out)
	}
	if out := detailedReport("   ", "heading"); out != "" {
		t.Errorf("whitespace body should return empty, got %q", out)
	}
}

func TestUnbalancedFence(t *testing.T) {
	t.Parallel()
	if !unbalancedFence("```\ncode\n") {
		t.Error("single fence should be unbalanced")
	}
	if unbalancedFence("```\ncode\n```") {
		t.Error("paired fences should be balanced")
	}
	if unbalancedFence("no fences") {
		t.Error("no fences should be balanced")
	}
}

func TestDetailedReportTruncationClosesFence(t *testing.T) {
	t.Parallel()
	body := "```\n" + strings.Repeat("x", 10000)
	out := detailedReport(body, "**R:**")
	if !strings.Contains(out, "truncated") {
		t.Fatal("should be truncated")
	}
	fences := strings.Count(out, "```")
	if fences%2 != 0 {
		t.Error("truncated report with open fence should close it")
	}
}

func TestQualityBulletsNoTraffic(t *testing.T) {
	t.Parallel()
	q := Quality{PoE: 2, Verification: "verified", TrafficCount: 0, RecordID: 5, VerificationNote: "checked manually"}
	out := qualityBullets(q, false)
	if !strings.Contains(out, "no bound traffic") {
		t.Error("zero traffic should show 'no bound traffic'")
	}
	if !strings.Contains(out, "#5") {
		t.Error("should show record ID")
	}
	if !strings.Contains(out, "checked manually") {
		t.Error("should show verification note")
	}
}

func TestCoverageGapString(t *testing.T) {
	t.Parallel()
	g1 := CoverageGap{Kind: "missing", Surface: "/login", RiskArea: "sqli"}
	if s := g1.String(); s != "missing /login sqli" {
		t.Errorf("got %q", s)
	}
	g2 := CoverageGap{Kind: "unrecorded", RiskArea: "xss"}
	if s := g2.String(); s != "unrecorded xss" {
		t.Errorf("got %q", s)
	}
}

func TestFindingQualityReportStale(t *testing.T) {
	t.Parallel()
	q := FindingQuality{Report: "r", EvidenceVersion: 2, ReportEvidenceVersion: 1}
	if !q.ReportStale() {
		t.Error("should be stale")
	}
	q2 := FindingQuality{Report: "r", EvidenceVersion: 1, ReportEvidenceVersion: 1}
	if q2.ReportStale() {
		t.Error("should not be stale")
	}
	q3 := FindingQuality{Report: "", EvidenceVersion: 2, ReportEvidenceVersion: 1}
	if q3.ReportStale() {
		t.Error("empty report should not be stale")
	}
}

func TestNz(t *testing.T) {
	t.Parallel()
	if nz("", "default") != "default" {
		t.Error("empty should return default")
	}
	if nz("  ", "default") != "default" {
		t.Error("whitespace should return default")
	}
	if nz("value", "default") != "value" {
		t.Error("non-empty should return value")
	}
}

func TestOneLine(t *testing.T) {
	t.Parallel()
	if got := oneLine("  hello\n  world  "); got != "hello world" {
		t.Errorf("oneLine = %q", got)
	}
}

func TestMarkdownTargetChanges(t *testing.T) {
	t.Parallel()
	in := Input{Title: "T", GeneratedAt: time.Now(), TargetChanges: []TargetChange{
		{ID: 4, Target: "WIN01", Resource: `C:\ProgramData\x.ps1`, Kind: "modify", Baseline: "sha256:a", RecordedBy: "h-1"},
	}}
	out := Markdown(in)
	for _, want := range []string{
		"- Target changes: 1, unrestored: **1**",
		"**1 change(s) were not restored",
		"- #4 **NOT RESTORED**: `C:\\ProgramData\\x.ps1` on `WIN01` (modify, recorded by h-1), baseline `sha256:a`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}

	in.TargetChanges[0].Restored = true
	in.TargetChanges[0].RestoredBy = "h-2"
	out = Markdown(in)
	if strings.Contains(out, "NOT RESTORED") || !strings.Contains(out, "Every recorded change was restored") || !strings.Contains(out, "restored by h-2") {
		t.Errorf("restored report:\n%s", out)
	}

	if out := Markdown(Input{GeneratedAt: time.Now()}); strings.Contains(out, "Target changes") {
		t.Errorf("report without changes has a Target changes section:\n%s", out)
	}
}

func TestMarkdownUnownedTargetChanges(t *testing.T) {
	t.Parallel()
	in := Input{Title: "T", GeneratedAt: time.Now(), UnownedThreshold: 10 * time.Minute, TargetChanges: []TargetChange{
		{ID: 4, Target: "WIN01", Resource: "a", Kind: "modify", Baseline: "sha256:a", RecordedBy: "h-1",
			Unowned: "claim_lapsed", LongestUnowned: 12 * time.Minute},
		{ID: 5, Target: "WIN01", Resource: "b", Kind: "modify", Baseline: "sha256:b", RecordedBy: "h-1",
			Restored: true, RestoredBy: "h-2", LongestUnowned: 7*time.Minute + 30*time.Second},
	}}
	out := Markdown(in)
	for _, want := range []string{
		"- Target changes: 2, unrestored: **1**, unowned past 10m: **1**",
		"**1 change(s) went 10m or longer with no agent holding a live claim on their restoration.**",
		"baseline `sha256:a`, **no live owner** (claim lapsed), unowned for up to 12m (**past threshold**)",
		"baseline `sha256:b`, unowned for up to 7m30s\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}
	if shortDuration(time.Hour) != "1h" || shortDuration(90*time.Minute) != "1h30m" || shortDuration(30*time.Second) != "30s" {
		t.Errorf("shortDuration: %s %s %s", shortDuration(time.Hour), shortDuration(90*time.Minute), shortDuration(30*time.Second))
	}
}

func TestFencedBlockLength(t *testing.T) {
	t.Parallel()
	for in, fence := range map[string]string{
		"plain":          "```",
		"a `b` c":        "```",
		"x\n```\ny":      "````",
		"`````` and ```": "```````",
	} {
		want := fence + "\n" + in + "\n" + fence + "\n"
		if got := fencedBlock(in); got != want {
			t.Errorf("fencedBlock(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEvidenceWithFenceStaysInBlock(t *testing.T) {
	t.Parallel()
	ev := "HTTP/1.1 200 OK\n\n```\n# injected heading\n[click](http://evil.example)"
	for name, md := range map[string]string{
		"report": Markdown(Input{Findings: []ReportFinding{{ID: 7, Name: "x", Severity: "high", Evidence: ev}}}),
		"lead":   Markdown(Input{Findings: []ReportFinding{{ID: 7, Name: "x", Severity: "high", Evidence: ev, Status: FindingStatusLead}}}),
	} {
		i := strings.Index(md, ev)
		if i < 0 {
			t.Fatalf("%s: evidence missing:\n%s", name, md)
		}
		if !strings.HasSuffix(md[:i], "\n````\n") || !strings.HasPrefix(md[i+len(ev):], "\n````\n") {
			t.Errorf("%s: evidence is not wrapped in a four-backtick fence:\n%s", name, md)
		}
	}
}

func TestMarkdownSOWWindow(t *testing.T) {
	t.Parallel()
	et := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	in := Input{
		Title:       "Test",
		GeneratedAt: time.Date(2027, 5, 15, 0, 0, 0, 0, time.UTC),
		EndTime:     &et,
	}
	out := Markdown(in)
	if !strings.Contains(out, "SOW window end: 2027-06-01 00:00:00") {
		t.Errorf("markdown missing SOW window end: %s", out)
	}
	if strings.Contains(out, "SOW window has ended") {
		t.Error("should not say ended when generated before end time")
	}
}

func TestMarkdownSOWWindowExpired(t *testing.T) {
	t.Parallel()
	et := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	in := Input{
		Title:       "Test",
		GeneratedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
		EndTime:     &et,
	}
	out := Markdown(in)
	if !strings.Contains(out, "**SOW window has ended**") {
		t.Errorf("markdown missing SOW expired warning: %s", out)
	}
}

func TestMarkdownUnrestoredBlocksSignoff(t *testing.T) {
	t.Parallel()
	in := Input{
		Title:       "Test",
		GeneratedAt: time.Now(),
		TargetChanges: []TargetChange{
			{ID: 1, Target: "srv", Resource: "/etc/passwd", Kind: "file_modify", Baseline: "hash1", RecordedBy: "agent"},
		},
	}
	out := Markdown(in)
	if !strings.Contains(out, "Sign-off is blocked by unrestored target changes") {
		t.Errorf("markdown missing sign-off blocking notice: %s", out)
	}
}

func TestMarkdownNoBlockingWhenAllRestored(t *testing.T) {
	t.Parallel()
	in := Input{
		Title:       "Test",
		GeneratedAt: time.Now(),
		TargetChanges: []TargetChange{
			{ID: 1, Target: "srv", Resource: "/etc/passwd", Kind: "file_modify", Baseline: "hash1", RecordedBy: "agent", Restored: true, RestoredBy: "agent", RestoredAt: time.Now()},
		},
	}
	out := Markdown(in)
	if strings.Contains(out, "Sign-off is blocked") {
		t.Errorf("should not block sign-off when all changes restored: %s", out)
	}
}

func TestCSVCellNeutralizesAfterSeparators(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"x;=1+1", "x;'=1+1"},
		{"x	=1+1", "x\t'=1+1"},
		{"x; =1+1", "x;' =1+1"},
		{`x;"=1+1"`, `x;'"=1+1"`},
		{`x; "=1+1"`, `x;' "=1+1"`},
		{"x\n=1+1", "x\n'=1+1"},
		{"x\r=1+1", "x\r'=1+1"},
		{"x\r\n=1+1", "x\r\n'=1+1"},
		{"x;=1;+2", "x;'=1;'+2"},
		{"x;;=1+1", "x;;'=1+1"},
		{"x;\t=1+1", "x;\t'=1+1"},
		{"x;\n=1+1", "x;\n'=1+1"},
		{"x;＝1+1", "x;'＝1+1"},
		{"x;-1", "x;'-1"},
		{"x;@SUM(1)", "x;'@SUM(1)"},
		{"x;+1", "x;'+1"},
		{"Steps:\n- open", "Steps:\n'- open"},
		{" =1+1", "' =1+1"},
		{`"=1+1"`, `'"=1+1"`},
		{` "=1+1"`, `' "=1+1"`},
		{"x;'=1+1", "x;'=1+1"},
		// text that needs no protection stays as it is
		{"x,=1+1", "x,=1+1"},
		{"cc, @joe", "cc, @joe"},
		{"a, -5 and b", "a, -5 and b"},
		{"para one\n\npara two", "para one\n\npara two"},
		{"line one\r\nline two", "line one\r\nline two"},
		{"Steps:\n * open", "Steps:\n * open"},
		{"a;b", "a;b"},
		{"a,b", "a,b"},
		{"a\tb", "a\tb"},
		{"x; y", "x; y"},
		{"line1\nline2", "line1\nline2"},
		{`semi; "quoted"`, `semi; "quoted"`},
		{"é=1", "é=1"},
		{"x; ", "x; "},
	}
	for _, tc := range tests {
		if got := CSVCell(tc.input); got != tc.want {
			t.Errorf("CSVCell(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}
