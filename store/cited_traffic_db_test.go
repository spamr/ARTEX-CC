package store

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestCitedTraffic(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	var want []string

	for _, prefix := range []string{"17672256", "17672257"} {
		taskID, expID := testEngagement(t, s, "cited-traffic-"+prefix)
		var companyID int64
		if err := s.QueryRowContext(ctx, `INSERT INTO companies (name, nkey) VALUES ($1, $1) RETURNING id`, "cited-traffic-"+prefix).Scan(&companyID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.ExecContext(context.Background(), `DELETE FROM companies WHERE id = $1`, companyID) })

		// Ids that no text pattern matches, so only the direct reference counts.
		for _, role := range []string{"baseline", "proof", "verification", "supporting"} {
			f, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "xss", Name: role + " " + prefix, Severity: "low", Summary: "s", Worker: "w"})
			if err != nil {
				t.Fatal(err)
			}
			id := role + prefix
			if err := s.BindFindingTraffic(ctx, taskID, f, id, role, "", 0); err != nil {
				t.Fatal(err)
			}
			want = append(want, id)
			stream := "tcp-" + prefix + "-" + role
			if err := s.BindFindingTraffic(ctx, taskID, f, stream, role, "", 1); err != nil {
				t.Fatal(err)
			}
			want = append(want, stream)
			if role == "proof" {
				if _, err := s.ExecContext(ctx, `UPDATE findings SET dismissed = true WHERE id = $1`, f); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, state := range []string{"confirmed", "dismissed"} {
			if _, err := s.AddNode(ctx, expID, KindFact, map[string]any{"summary": "s", tools.FactVerifiedTraffic: state + prefix}, 0, state, "w", nil); err != nil {
				t.Fatal(err)
			}
			want = append(want, state+prefix)
		}

		for i, c := range []struct {
			insert string
			owner  int64
		}{
			{`INSERT INTO coverage_ledger (task_id, surface, risk_area, outcome, evidence) VALUES ($1, '/', 'sqli', 'no_issue_found', $2)`, taskID},
			{`INSERT INTO coverage_ledger_history (task_id, surface, risk_area, outcome, reason) VALUES ($1, '/', 'sqli', 'ruled_out', $2)`, taskID},
			{`INSERT INTO findings (task_id, name, evidence) VALUES ($1, 'text', $2)`, taskID},
			{`INSERT INTO findings (task_id, name, report) VALUES ($1, 'text', $2)`, taskID},
			{`INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, note, position) SELECT max(id), 'noted', $2, 0 FROM findings WHERE task_id = $1`, taskID},
			{`INSERT INTO exploration_nodes (exploration_id, kind, payload) VALUES ($1, 'intent', jsonb_build_object('text', $2::text))`, expID},
			{`INSERT INTO exploration_nodes (exploration_id, kind, state, blocked_reason) VALUES ($1, 'intent', 'blocked', $2)`, expID},
			{`INSERT INTO target_changes (exploration_id, target, resource, kind, original_fingerprint, baseline, backup) VALUES ($1, 't', 'r', 'modify', 'x', 'x', $2)`, expID},
			{`INSERT INTO task_credentials (task_id, domain, username, note) VALUES ($1, 'd', 'u', $2)`, taskID},
			{`INSERT INTO task_scope (task_id, kind, value, reason) VALUES ($1, 'keyword', 'k', $2)`, taskID},
			{`INSERT INTO company_scope (company_id, kind, value, raw, reason) VALUES ($1, 'keyword', 'k', 'k', $2)`, companyID},
			{`INSERT INTO task_constraints (exploration_id, kind, text) VALUES ($1, 'deny', $2)`, expID},
			{`WITH cb AS (INSERT INTO oob_interactions (task_id, protocol) VALUES ($1, 'dns') RETURNING id)
				INSERT INTO finding_oob_bindings (finding_id, interaction_id, role, note, position)
				SELECT (SELECT max(id) FROM findings WHERE task_id = $1), id, 'proof', $2, 0 FROM cb`, taskID},
		} {
			id := fmt.Sprintf("%s%02d-0001", prefix, i)
			stream := fmt.Sprintf("tcp-%s%05d-0001", prefix, i)
			odd := fmt.Sprintf("%s%02d-0002", prefix, i)
			if _, err := s.ExecContext(ctx, c.insert, c.owner, "see traffic id "+id+", "+stream+" and tcp-"+odd+"."); err != nil {
				t.Fatalf("%s: %v", c.insert, err)
			}
			want = append(want, id, stream, odd)
		}
	}

	got, err := s.CitedTraffic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range want {
		if !slices.Contains(got, id) {
			t.Errorf("%s is not cited", id)
		}
	}
	if slices.Contains(got, "") {
		t.Error("an empty id is cited")
	}
}
