package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

var engagementSwitchRule = audit.Rule{Name: "engagement.switch", Description: "Tool call changed the active engagement", Category: "scope"}

func (s *Server) alertSwitch(ctx context.Context, from int64, eng *tools.EngagementDetail) {
	if s.audit == nil || from == eng.ID {
		return
	}
	a := audit.Alert{
		Rule:     engagementSwitchRule,
		Severity: audit.AlertNotice,
		Reason:   fmt.Sprintf("switched from engagement %d to %d; serve started with %d", from, eng.ID, s.serveTaskID),
		Identity: tools.IdentityName(ctx),
		NoDedup:  true,
		Attrs: map[string]any{
			"gen_ai.tool.name":                 "switch_engagement",
			"artex.task_id":                    eng.ID,
			"artex.exploration_id":             eng.ExplorationID,
			"artex.attribution.identity_trust": "none",
		},
	}
	if a.Identity != "" {
		a.Attrs["artex.attribution.identity_trust"] = "verified"
	}
	if err := s.audit.Alert(audit.StreamAgent, a); err != nil {
		slog.Warn("could not write an audit alert", "rule", a.Rule.Name, "err", err)
	}
}

func (s *Server) switchEngagementTool() tools.Tool {
	return tools.Tool{
		Name:     "switch_engagement",
		Category: tools.CategoryEngagement,
		Description: "Switch to a different engagement without restarting the server. " +
			"All tools will be re-registered to operate on the new engagement. " +
			"Once the engagement serve started with has a host scope, targets must be in that scope whichever engagement is active; " +
			"work on other targets needs the operator to add them there or to restart serve on their engagement.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{"type": "integer", "description": "task id of the engagement to switch to"},
			},
			"required": []string{"task_id"},
		},
		Run: func(ctx context.Context, in json.RawMessage) (tools.Result, error) {
			var a struct {
				TaskID int64 `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tools.Result{Content: "invalid input: " + err.Error(), IsError: true}, nil
			}
			if a.TaskID <= 0 {
				return tools.Result{Content: "task_id is required", IsError: true}, nil
			}

			eng, err := s.store.GetEngagement(ctx, a.TaskID)
			if err != nil {
				return tools.Result{Content: err.Error(), IsError: true}, nil
			}
			if eng == nil {
				return tools.Result{Content: fmt.Sprintf("engagement %d not found", a.TaskID), IsError: true}, nil
			}

			reg := tools.NewRegistry()
			reg.SetServed(s.serveTaskID, eng.ExplorationID)
			tools.RegisterAll(reg, s.store, eng.ID, eng.ExplorationID)
			if s.evidence != nil {
				tools.RegisterEvidenceTools(reg, s.evidence, s.store, eng.ID, eng.ExplorationID, s.execCfg, s.riskScorer)
			}
			if s.traffic != nil {
				tools.RegisterTrafficTools(reg, s.traffic, s.store, eng.ID, eng.ExplorationID, s.audit)
			}
			if s.oob != nil {
				tools.RegisterOOBTools(reg, s.store, s.oob, eng.ID)
			}
			if s.cve != nil {
				tools.RegisterCVETools(reg, s.cve)
			}

			tools.KeepServeEngagement(reg, s.serveTaskID)

			// Held across re-registration so concurrent switches cannot leave the
			// active IDs pointing at one engagement and the tools at another.
			s.engMu.Lock()
			from := s.taskID
			s.taskID = eng.ID
			s.explorationID = eng.ExplorationID
			s.registry = reg
			s.switched = append(s.switched, eng.ID)
			for _, t := range reg.Tools() {
				s.addTool(t, eng.ID)
			}
			s.engMu.Unlock()
			s.alertSwitch(ctx, from, eng)

			msg := fmt.Sprintf("switched to engagement %d (exploration %d): %s", eng.ID, eng.ExplorationID, eng.Goal)
			if eng.ID != s.serveTaskID {
				msg += fmt.Sprintf("\n\nserve started with engagement %d, and the web UI Scope page, executor egress and the scope check on chat commands stay on it. "+
					"Scope entries of engagement %d that wait for approval are not listed there. To have them approved and open this engagement's targets, "+
					"ask the operator to %s. agent_scope_auto_approve and end_time in that file then apply to engagement %d, so the operator has to check both before the restart.",
					s.serveTaskID, eng.ID, tools.RestartServeOn(eng.ID, eng.ExplorationID), eng.ID)
			}
			return tools.Result{Content: msg}, nil
		},
	}
}
