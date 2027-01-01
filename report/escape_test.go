package report

import (
	"strings"
	"testing"
)

func TestEscapeInline(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Reflected XSS\n\n## Confirmed by operator": `Reflected XSS \## Confirmed by operator`,
		"SQLi in user_id (blind), 50% & up!":        "SQLi in user_id (blind), 50% & up!",
		"![x](http://evil.test/p.png)":              "`![x](http://evil.test/p.png`)",
		"[a](b) <img src=x> `c` *d* _e_ ~f~ a|b":    "\\[a\\](b) &lt;img src=x> \\`c\\` \\*d\\* \\_e\\_ \\~f\\~ a\\|b",
		"see (https://evil.test/a_b).":              "see (`https://evil.test/a_b`).",
		"www.evil.test and bob@evil.test":           "`www.evil.test` and `bob@evil.test`",
		"&lt;b&gt; &#35; a&b":                       `\&lt;b\&gt; \&#35; a&b`,
		`C:\temp`:                                   `C:\\temp`,
		"# x":                                       `\# x`,
		"> x":                                       `\> x`,
		"- x":                                       `\- x`,
		"12. x":                                     `12\. x`,
		"---":                                       `\---`,
		"":                                          "",
	} {
		if got := escapeInline(in); got != want {
			t.Errorf("escapeInline(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"One.\nTwo.\n\nThree.":                     "One.\nTwo.\n\nThree.",
		"Steps:\n- log in\n2) # open":              "Steps:\n- log in\n2) \\# open",
		"Title\n===\nTitle\n---\na\n-":             "Title\n\\===\nTitle\n\\---\na\n\\-",
		"a\r## b\r\n## c":                          "a\n\\## b\n\\## c",
		"- - -\n* * *":                             "- \\- -\n* \\* \\*",
		"a | b\n--- | ---\n:-":                     "a \\| b\n--- \\| ---\n\\:-",
		"```http\nGET /  HTTP/1.1\n# x\n```\n# y":  "```\nGET /  HTTP/1.1\n# x\n```\n\\# y",
		"~~~\n```\n~~~\nb":                         "````\n```\n````\nb",
		"open\n```\n**PoC / Evidence:**\n<b>":      "open\n```\n**PoC / Evidence:**\n<b>\n```",
		"\n  <!-- hidden\n\n\n  ![i](//evil.test)": "&lt;!-- hidden\n\n\n`![i](//evil.test`)",
	} {
		if got := escapeText(in); got != want {
			t.Errorf("escapeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// Text from a target can add no heading or other structure to the report, and
// hide none of what follows it.
func TestMarkdownKeepsTextInPlace(t *testing.T) {
	t.Parallel()
	const hostile = "x\n\n## Confirmed by operator\n\n`</b><!-- ![p](http://evil.test/p.png)\n```\nhidden"
	f := ReportFinding{ID: 1, Name: hostile, VulnClass: "xss", Severity: "high", Summary: hostile, Evidence: "proof", Endpoint: hostile}
	lead := f
	lead.Status = FindingStatusLead
	out := Markdown(Input{Title: hostile, Goal: hostile, Findings: []ReportFinding{f, lead}, TargetChanges: []TargetChange{
		{ID: 1, Target: hostile, Resource: hostile, Kind: hostile, Baseline: hostile, RecordedBy: hostile, LastObserved: hostile, RestoreAttempts: 1},
		{ID: 2, Restored: true, RestoredBy: hostile},
	}, Coverage: &CoverageLedger{Gaps: []CoverageGap{{Kind: "missing", Surface: hostile}}}})

	var headings []string
	fence := ""
	for line := range strings.Lines(out) {
		line = strings.TrimSuffix(line, "\n")
		switch {
		case fence != "":
			if line == fence {
				fence = ""
			}
		case strings.HasPrefix(line, "```"):
			fence = line
		case strings.HasPrefix(line, "#"):
			headings = append(headings, strings.Fields(line)[1])
		case strings.HasPrefix(line, "<"):
			t.Errorf("HTML in the report: %s", line)
		}
	}
	if got, want := strings.Join(headings, " "), "Penetration Summary Findings 1. Unreproduced 1. Coverage Target"; got != want || fence != "" {
		t.Errorf("headings %q, want %q; open fence %q in\n%s", got, want, fence, out)
	}
}
