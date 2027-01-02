package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func RegisterEngagementTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeCreateEngagement(store))
	reg.Register(makeListEngagements(store, taskID))
	reg.Register(makeEngagementStatus(store, taskID, explorationID))
	reg.Register(makeGoalMet(store, taskID, explorationID))
	reg.Register(makeUpdateEngagement(store, taskID, explorationID))
	reg.Register(makeDeleteEngagement(store, taskID))
	reg.Register(makeEngagementActivity(store, explorationID))
	reg.Register(makeListCoverageGaps(store, taskID, explorationID))
}

func makeCreateEngagement(store Store) Tool {
	return Tool{
		Name:        "create_engagement",
		Category:    CategoryEngagement,
		Description: "Create a new pentest engagement (task + exploration graph).",
		Schema: obj(map[string]any{
			"goal":        str("high-level goal for the engagement"),
			"description": str("detailed description of the engagement scope"),
		}, "goal"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				Goal        string `json:"goal"`
				Description string `json:"description"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Goal) == "" {
				return errResult("goal is required"), nil
			}
			if err := validateTextLen("goal", a.Goal); err != nil {
				return errResult(err.Error()), nil
			}
			if err := validateTextLen("description", a.Description); err != nil {
				return errResult(err.Error()), nil
			}
			desc := a.Description
			if desc == "" {
				desc = a.Goal
			}
			tid, eid, err := store.CreateEngagement(ctx, a.Goal, desc)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := recordTaskText(ctx, store, eid, "create_engagement set the engagement's goal and description", "goal", "description"); err != nil {
				return errResult(fmt.Sprintf("engagement %d created, but not marked as an agent's: %s", tid, err)), nil
			}
			return jsonResult(map[string]any{
				"task_id":        tid,
				"exploration_id": eid,
			})
		},
	}
}

func makeListEngagements(store Store, activeTaskID int64) Tool {
	return Tool{
		Name:        "list_engagements",
		Category:    CategoryEngagement,
		Description: "List all pentest engagements with summary stats (goal, status, node/finding/asset counts).",
		ReadOnly:    true,
		Schema:      obj(map[string]any{}),
		Run: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			engagements, err := store.ListEngagements(ctx)
			if err != nil {
				return errResult(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(engagements))
			for _, e := range engagements {
				m := map[string]any{
					"id":             e.ID,
					"goal":           e.Goal,
					"description":    e.Description,
					"status":         e.Status,
					"exploration_id": e.ExplorationID,
					"created_at":     e.CreatedAt,
					"node_count":     e.NodeCount,
					"finding_count":  e.FindingCount,
					"asset_count":    e.AssetCount,
					"goals_met":      e.GoalsMet,
					"active":         e.ID == activeTaskID,
				}
				out = append(out, m)
			}
			return jsonResult(out)
		},
	}
}

func makeGoalMet(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "goal_met",
		Category: CategoryEngagement,
		Description: "Mark the entire engagement as complete. Call this when all goals have been proved and the engagement is finished. " +
			"Sets the engagement status to achieved, also with goals still open, since stopping early can be intended; the result names them. " +
			"Provide an optional summary of what was accomplished. " +
			"Restore every recorded target change first; unrestored changes block sign-off.",
		Schema: obj(map[string]any{
			"summary": str("optional summary of what was accomplished"),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("goal_met requires a task context"), nil
			}
			var a struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if err := store.CompleteEngagement(ctx, taskID, a.Summary); err != nil {
				return errResult(err.Error()), nil
			}
			msg := fmt.Sprintf("engagement %d marked complete", taskID)
			if a.Summary != "" {
				msg += ": " + firstLine(a.Summary, 120)
			}
			if goals, err := store.ListNodes(ctx, explorationID, KindGoal, 1000); err != nil {
				msg += "\nWARNING: could not check for open goals: " + err.Error()
			} else {
				var open []GoalRef
				for _, g := range goals {
					if g.State == "open" {
						text, _ := g.Payload["text"].(string)
						open = append(open, GoalRef{ID: g.ID, Text: text, State: g.State})
					}
				}
				if len(open) > 0 {
					msg += fmt.Sprintf("\nWARNING: %d goal(s) still open: %s. If you did not mean to stop early, prove them with prove_goal", len(open), GoalList(open))
				}
			}
			if live, err := store.ListTargetChanges(ctx, explorationID, true); err == nil && len(live) > 0 {
				ids := make([]int64, len(live))
				for i, c := range live {
					ids[i] = c.ID
				}
				msg += fmt.Sprintf("\nBLOCKING: %d unrestored target change(s) (%s) block sign-off. "+
					"The hosts are not back in their original state. "+
					"Restore them and call record_target_restore before the engagement can be signed off.", len(live), changeIDList(ids))
			}
			if EndTime != nil {
				remaining := time.Until(*EndTime)
				if remaining <= 0 {
					msg += "\nWARNING: the SOW window has ended"
				} else {
					msg += fmt.Sprintf("\nSOW window ends in %s", shortDuration(remaining))
				}
			}
			return textResult(msg), nil
		},
	}
}

func makeUpdateEngagement(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:        "update_engagement",
		Category:    CategoryEngagement,
		Description: "Update the current engagement's goal or description. The text is recorded as an agent's, not as operator direction, and the previous one is kept in a hint.",
		Schema: obj(map[string]any{
			"goal":        str("new goal for the engagement"),
			"description": str("new description for the engagement"),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("update_engagement requires a task context"), nil
			}
			var a struct {
				Goal        *string `json:"goal"`
				Description *string `json:"description"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if a.Goal == nil && a.Description == nil {
				return errResult("at least one of goal or description is required"), nil
			}
			if a.Goal != nil {
				if strings.TrimSpace(*a.Goal) == "" {
					return errResult("goal cannot be empty"), nil
				}
				if err := validateTextLen("goal", *a.Goal); err != nil {
					return errResult(err.Error()), nil
				}
			}
			if a.Description != nil {
				if err := validateTextLen("description", *a.Description); err != nil {
					return errResult(err.Error()), nil
				}
			}
			desc, goal, err := store.Root(ctx, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			parts := make([]string, 0, 2)
			was := make([]string, 0, 2)
			if a.Goal != nil {
				parts = append(parts, "goal")
				was = append(was, "goal: "+goal)
			}
			if a.Description != nil {
				parts = append(parts, "description")
				was = append(was, "description: "+desc)
			}
			if err := recordTaskText(ctx, store, explorationID, "update_engagement replaced the engagement's "+strings.Join(was, "\n"), parts...); err != nil {
				return errResult(err.Error()), nil
			}
			if err := store.UpdateEngagement(ctx, taskID, a.Goal, a.Description); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("engagement %d updated: %s", taskID, strings.Join(parts, ", "))), nil
		},
	}
}

func makeDeleteEngagement(store Store, activeTaskID int64) Tool {
	return Tool{
		Name:     "delete_engagement",
		Category: CategoryEngagement,
		Description: "Delete an engagement and all its data (nodes, edges, findings, credentials, coverage, assets, constraints). " +
			"Logins that the upgrade to per-engagement assets set aside go too when they can belong to no other engagement. " +
			"This is irreversible. Both task_id and confirm=true are required. " +
			"The active engagement cannot be deleted; switch_engagement to another one first. " +
			"The engagement serve started with cannot be deleted while it runs.",
		Schema: obj(map[string]any{
			"task_id": intp("task id of the engagement to delete"),
			"confirm": map[string]any{"type": "boolean", "description": "must be true to confirm deletion"},
		}, "task_id", "confirm"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				TaskID  json.RawMessage `json:"task_id"`
				Confirm bool            `json:"confirm"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			taskID := pid(a.TaskID)
			if taskID <= 0 {
				return errResult("task_id is required"), nil
			}
			if !a.Confirm {
				return errResult("confirm must be true to delete an engagement"), nil
			}
			if activeTaskID > 0 && taskID == activeTaskID {
				return errResult(fmt.Sprintf("engagement %d is the active engagement; switch_engagement to another one first", taskID)), nil
			}
			if err := store.DeleteEngagement(ctx, taskID); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("engagement %d deleted", taskID)), nil
		},
	}
}

// KeepServeEngagement makes reg's delete_engagement refuse the engagement serve
// started with. The REST API, web UI, chat Bash gate and egress rules stay on it
// after switch_engagement, so the active-engagement guard does not cover it.
func KeepServeEngagement(reg *Registry, serveTaskID int64) {
	if serveTaskID <= 0 {
		return
	}
	for i := range reg.tools {
		if reg.tools[i].Name != "delete_engagement" {
			continue
		}
		run := reg.tools[i].Run
		reg.tools[i].Run = func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err == nil && pid(a.TaskID) == serveTaskID {
				return errResult(fmt.Sprintf("engagement %d is the one serve started with, which the web UI and REST API stay on; "+
					"point .artex.json at another engagement and restart serve first", serveTaskID)), nil
			}
			return run(ctx, in)
		}
	}
}

func makeEngagementActivity(store Store, explorationID int64) Tool {
	return Tool{
		Name:        "engagement_activity",
		Category:    CategoryEngagement,
		Description: "Show recent activity in the current engagement as a timeline of findings, assets, and graph nodes.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"limit": intp("maximum number of entries to return (default 20)"),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if explorationID <= 0 {
				return errResult("engagement_activity requires an engagement context"), nil
			}
			var a struct {
				Limit json.RawMessage `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			limit := int(pid(a.Limit))
			if limit <= 0 {
				limit = 20
			}
			entries, err := store.EngagementActivity(ctx, explorationID, limit)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if len(entries) == 0 {
				return textResult("no activity yet"), nil
			}
			var lines []string
			for _, e := range entries {
				lines = append(lines, fmt.Sprintf("%s - %s: %s", e.Timestamp, e.Kind, e.Summary))
			}
			return Result{Content: strings.Join(lines, "\n"), Note: TimelineDataNote}, nil
		},
	}
}

func makeEngagementStatus(store Store, defaultTaskID, defaultExplorationID int64) Tool {
	return Tool{
		Name:        "engagement_status",
		Category:    CategoryEngagement,
		Description: "Get the status of an engagement: goal, status, finding count, and coverage summary.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"task_id": intp("task id (defaults to current engagement)"),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}

			taskID := pid(a.TaskID)
			explorationID := defaultExplorationID

			if taskID > 0 && taskID != defaultTaskID {
				detail, err := store.GetEngagement(ctx, taskID)
				if err != nil {
					return errResult(err.Error()), nil
				}
				if detail == nil {
					return errResult(fmt.Sprintf("engagement %d not found", taskID)), nil
				}
				explorationID = detail.ExplorationID
			} else {
				taskID = defaultTaskID
			}

			ov, err := store.GraphOverview(ctx, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}

			status, _ := ov.Task["status"].(string)
			if status == "" {
				return errResult(fmt.Sprintf("engagement %d not found", taskID)), nil
			}

			_, goal, _ := store.Root(ctx, explorationID)

			result := map[string]any{
				"task_id":        taskID,
				"exploration_id": explorationID,
				"goal":           goal,
				"status":         status,
				"findings_total": ov.FindingsTotal,
				"facts_total":    ov.FactsTotal,
				"frontier_open":  ov.FrontierOpen,
				"done_intents":   ov.DoneIntentsTotal,
			}
			if ov.Coverage != nil {
				result["coverage"] = ov.Coverage
			}
			return jsonResult(result)
		},
	}
}

func makeListCoverageGaps(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "list_coverage_gaps",
		Category: CategoryEngagement,
		Description: "Identify testing gaps in the current engagement: assets never targeted by an intent, " +
			"intents with no recorded facts, goals not yet proven, and service ports discovered but not enriched.\n" +
			fmt.Sprintf("Each list holds at most the first %d entries; totals counts all of them. An entry leaves its list once an intent has the asset in its asset_ids, the intent yields a fact or finding or ends, the goal is proven, or a fact has the service in its asset_ids. "+
				"Entries you leave alone stay listed, so do not call this again just to see the rest: list_untested_assets pages through the assets no fact covers, and graph_overview lists every goal and every open or running intent.", CoverageGapLimit),
		ReadOnly: true,
		Schema:   obj(map[string]any{}),
		Run: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			if taskID <= 0 || explorationID <= 0 {
				return errResult("list_coverage_gaps requires an active engagement context"), nil
			}
			gaps, err := store.ListCoverageGaps(ctx, taskID, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return notedResult("untargeted_assets and unenriched_services", gaps)
		},
	}
}
