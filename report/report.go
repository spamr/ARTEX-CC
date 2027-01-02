package report

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []ReportFinding
	Coverage    *CoverageLedger
	Quality     map[int64]FindingQuality

	// WaivedGoals are the goals the operator took out of the engagement.
	WaivedGoals []WaivedGoal

	TargetChanges []TargetChange
	// UnownedThreshold flags changes that went longer than this without a
	// live owner; zero flags none.
	UnownedThreshold time.Duration

	// EndTime is the SOW window end time, if set.
	EndTime *time.Time
}

const reportMaxGaps = 200

type findingView struct {
	ReportFinding
	Q Quality
}

var sevRanks = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

func sevRank(s string) int {
	if r, ok := sevRanks[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return len(sevRanks)
}

func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", escapeInline(nz(in.Title, "Unnamed task")))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", escapeInline(nz(in.Goal, "(unspecified)")))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	var confirmed, leads []ReportFinding
	for _, f := range in.Findings {
		if f.unreproducedLead() {
			leads = append(leads, f)
		} else {
			confirmed = append(confirmed, f)
		}
	}

	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(confirmed))
	if len(leads) > 0 {
		fmt.Fprintf(&b, "- Unreproduced scanner leads: **%d** (not confirmed, listed separately)\n", len(leads))
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n")
	unrestored, overdue := 0, 0
	for _, c := range in.TargetChanges {
		if !c.Restored {
			unrestored++
		}
		if pastThreshold(c, in.UnownedThreshold) {
			overdue++
		}
	}
	if len(in.TargetChanges) > 0 {
		fmt.Fprintf(&b, "- Target changes: %d, unrestored: **%d**", len(in.TargetChanges), unrestored)
		if overdue > 0 {
			fmt.Fprintf(&b, ", unowned past %s: **%d**", shortDuration(in.UnownedThreshold), overdue)
		}
		b.WriteString("\n")
	}
	if in.EndTime != nil {
		fmt.Fprintf(&b, "- SOW window end: %s\n", in.EndTime.UTC().Format("2006-01-02 15:04:05"))
		if in.GeneratedAt.After(*in.EndTime) {
			b.WriteString("- **SOW window has ended**\n")
		}
	}
	if unrestored > 0 {
		b.WriteString("\n**Sign-off is blocked by unrestored target changes.**\n")
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "## Findings\n\n")
	if len(confirmed) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		fs := make([]findingView, 0, len(confirmed))
		for _, f := range confirmed {
			v := findingView{ReportFinding: f}
			if in.Quality != nil {
				v.Q = qualityFromRows(f.ID, in.Quality)
			}
			fs = append(fs, v)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank(fs[i].Severity) < sevRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, escapeInline(strings.ToUpper(nz(f.Severity, "info"))), escapeInline(nz(f.Name, nz(f.VulnClass, "Uncategorized"))))
			if f.SupersededByReopen != 0 {
				fmt.Fprintf(&b, "_Superseded: intent #%d that produced this finding was reopened for a redo._\n\n", f.SupersededByReopen)
			}
			if f.Status == FindingStatusLead {
				fmt.Fprintf(&b, "_Scanner lead, backed by %s._\n\n", nz(f.LeadBacking, "recorded traffic bound as proof or verification"))
			}
			if f.Endpoint != "" {
				fmt.Fprintf(&b, "**Endpoint**: %s\n\n", inlineCode(f.Endpoint))
			}
			if f.Summary != "" {
				fmt.Fprintf(&b, "%s\n\n", escapeText(f.Summary))
			}
			if in.Quality != nil {
				b.WriteString(qualityBullets(f.Q, true))
			}
			if f.Evidence != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n%s\n", fencedBlock(f.Evidence))
			}
			if in.Quality != nil {
				b.WriteString(qualityNarrative(f.Q))
				b.WriteString(staleReportNotice(f.Q.ReportStale()))
				b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
			}
		}
	}

	if len(leads) > 0 {
		writeLeads(&b, leads)
	}

	if len(in.WaivedGoals) > 0 {
		writeWaivedGoals(&b, in.WaivedGoals)
	}

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", escapeInline(g.String()))
		}
		b.WriteString("\n")
	}

	if len(in.TargetChanges) > 0 {
		writeTargetChanges(&b, in.TargetChanges, unrestored, overdue, in.UnownedThreshold)
	}

	return b.String()
}

func writeWaivedGoals(b *strings.Builder, goals []WaivedGoal) {
	b.WriteString("## Waived goals\n\n")
	b.WriteString("The operator took these goals out of the engagement. If no other goal names its vulnerability class, leaving that class untested is not a coverage gap.\n\n")
	for _, g := range goals {
		fmt.Fprintf(b, "- %s", escapeInline(nz(g.Text, fmt.Sprintf("Goal %d", g.ID))))
		if g.VulnClass != "" {
			fmt.Fprintf(b, " (%s)", escapeInline(g.VulnClass))
		}
		fmt.Fprintf(b, ": %s\n", escapeInline(nz(g.Reason, "no reason recorded")))
	}
	b.WriteString("\n")
}

func writeLeads(b *strings.Builder, leads []ReportFinding) {
	b.WriteString("## Unreproduced scanner leads\n\n")
	b.WriteString("These scanner matches have no recorded traffic bound as proof or verification. Nobody has reproduced them, so they are not confirmed findings and are not counted above.\n\n")
	leads = append([]ReportFinding(nil), leads...)
	sort.SliceStable(leads, func(i, j int) bool { return sevRank(leads[i].Severity) < sevRank(leads[j].Severity) })
	for i, f := range leads {
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, escapeInline(strings.ToUpper(nz(f.Severity, "info"))), escapeInline(nz(f.Name, nz(f.VulnClass, "Uncategorized"))))
		if f.Endpoint != "" {
			fmt.Fprintf(b, "**Endpoint**: %s\n\n", inlineCode(f.Endpoint))
		}
		if f.Summary != "" {
			fmt.Fprintf(b, "%s\n\n", escapeText(f.Summary))
		}
		if f.Evidence != "" {
			fmt.Fprintf(b, "**Scanner output:**\n\n%s\n", fencedBlock(f.Evidence))
		}
	}
}

func pastThreshold(c TargetChange, threshold time.Duration) bool {
	return threshold > 0 && c.LongestUnowned >= threshold
}

func writeTargetChanges(b *strings.Builder, changes []TargetChange, unrestored, overdue int, threshold time.Duration) {
	b.WriteString("## Target changes\n\n")
	if unrestored > 0 {
		fmt.Fprintf(b, "**%d change(s) were not restored to their recorded baseline. The affected hosts are not back in their original state.**\n\n", unrestored)
	} else {
		b.WriteString("Every recorded change was restored to its baseline fingerprint.\n\n")
	}
	if overdue > 0 {
		fmt.Fprintf(b, "**%d change(s) went %s or longer with no agent holding a live claim on their restoration.**\n\n", overdue, shortDuration(threshold))
	}
	for _, c := range changes {
		status := "**NOT RESTORED**"
		if c.Restored {
			status = fmt.Sprintf("restored by %s at %s", escapeInline(c.RestoredBy), c.RestoredAt.UTC().Format("2006-01-02 15:04:05"))
		}
		fmt.Fprintf(b, "- #%d %s: %s on %s (%s, recorded by %s), baseline %s", c.ID, status, inlineCode(c.Resource), inlineCode(c.Target), escapeInline(c.Kind), escapeInline(c.RecordedBy), inlineCode(c.Baseline))
		if !c.Restored && c.RestoreAttempts > 0 {
			fmt.Fprintf(b, ", last observed %s after %d restore attempt(s)", inlineCode(c.LastObserved), c.RestoreAttempts)
		}
		if !c.Restored && c.Unowned != "" {
			fmt.Fprintf(b, ", **no live owner** (%s)", strings.ReplaceAll(c.Unowned, "_", " "))
		}
		if c.LongestUnowned >= time.Second {
			fmt.Fprintf(b, ", unowned for up to %s", shortDuration(c.LongestUnowned))
			if pastThreshold(c, threshold) {
				b.WriteString(" (**past threshold**)")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// shortDuration renders d to the second without trailing zero units, so a
// 10 minute threshold reads 10m rather than 10m0s.
func shortDuration(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
