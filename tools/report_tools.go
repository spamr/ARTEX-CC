package tools

import (
	"context"
	"encoding/json"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/report"
)

func RegisterReportTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeGenerateReport(store, taskID, explorationID))
}

func makeGenerateReport(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:        "generate_report",
		Category:    CategoryReporting,
		Description: "Generate a Markdown penetration test report from the current engagement's findings, assets, and coverage. Scanner leads with neither traffic nor captured command output bound as proof or verification are listed in their own section, not counted as confirmed findings. A Waived goals section lists the goals the operator waived, with the reason. A Target changes section lists every recorded change to a target, whether it was restored to its baseline, and how long it went with no live owner.",
		ReadOnly:    true,
		Schema:      obj(map[string]any{}),
		Run: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			_, goal, err := store.Root(ctx, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			findings, err := store.ListFindingsForReport(ctx, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			assetCounts, err := store.CountAssetsByType(ctx, taskID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			coverage, err := store.CoverageForReport(ctx, taskID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			var leadIDs []int64
			for _, f := range findings {
				if f.Status == FindingStatusLead {
					leadIDs = append(leadIDs, f.ID)
				}
			}
			backing, err := leadFindingsBacking(ctx, store, leadIDs)
			if err != nil {
				return errResult(err.Error()), nil
			}

			reportFindings := make([]report.ReportFinding, len(findings))
			for i, f := range findings {
				reportFindings[i] = report.ReportFinding{
					ID:        f.ID,
					VulnClass: f.VulnClass,
					Name:      f.Name,
					Severity:  f.Severity,
					Summary:   f.Summary,
					Evidence:  f.Evidence,
					Endpoint:  f.Location.String(),
					Status:    f.Status,

					LeadBacked:         backing[f.ID].backed,
					LeadBacking:        backing[f.ID].by,
					SupersededByReopen: f.SupersededByReopen,
				}
			}

			goals, err := store.ListNodes(ctx, explorationID, KindGoal, 0)
			if err != nil {
				return errResult(err.Error()), nil
			}
			var waived []report.WaivedGoal
			for _, g := range goals {
				if g.State == StateGoalWaived {
					w := report.WaivedGoal{ID: g.ID}
					w.Text, _ = g.Payload["text"].(string)
					w.VulnClass, _ = g.Payload["vulnclass"].(string)
					w.Reason, _ = g.Payload["waive_reason"].(string)
					waived = append(waived, w)
				}
			}

			changes, err := store.ListTargetChanges(ctx, explorationID, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			now := time.Now()
			reportChanges := make([]report.TargetChange, len(changes))
			for i, c := range changes {
				rc := report.TargetChange{
					ID:              c.ID,
					Target:          c.Target,
					Resource:        c.Resource,
					Kind:            c.Kind,
					Baseline:        c.Baseline,
					RecordedBy:      c.RecordedBy,
					RestoredBy:      c.RestoredBy,
					LastObserved:    c.LastObserved,
					RestoreAttempts: c.RestoreAttempts,
					Unowned:         c.Unowned,
					LongestUnowned:  c.LongestUnowned(),
				}
				if c.RestoredAt != nil {
					rc.Restored = true
					rc.RestoredAt = *c.RestoredAt
				}
				reportChanges[i] = rc
			}

			in := report.Input{
				Title:            goal,
				Goal:             goal,
				GeneratedAt:      now,
				AssetCounts:      assetCounts,
				Findings:         reportFindings,
				Coverage:         coverage,
				WaivedGoals:      waived,
				TargetChanges:    reportChanges,
				UnownedThreshold: UnownedChangeThreshold,
				EndTime:          EndTime,
			}

			return textResult(report.Markdown(in)), nil
		},
	}
}
