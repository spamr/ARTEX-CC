package mcpserver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type deleteGuardStore struct {
	tools.Store
	deleted []int64
}

func (d *deleteGuardStore) GetEngagement(_ context.Context, id int64) (*tools.EngagementDetail, error) {
	return &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: id, ExplorationID: id, Goal: "goal"}}, nil
}

func (d *deleteGuardStore) DeleteEngagement(_ context.Context, id int64) error {
	d.deleted = append(d.deleted, id)
	return nil
}

func (d *deleteGuardStore) GetWrapup(context.Context, int64) (*tools.WrapupRows, error) {
	return &tools.WrapupRows{Now: time.Now()}, nil
}

// The delete_engagement guard follows switch_engagement and also keeps the
// engagement serve started with, which the REST API and web UI stay on.
func TestDeleteEngagementGuardFollowsSwitch(t *testing.T) {
	t.Parallel()
	st := &deleteGuardStore{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	srv := New(reg, WithEngagement(st, 1, 1))

	del := func(id string) (string, bool) {
		return callTextArgs(t, srv, "delete_engagement", `{"task_id":`+id+`,"confirm":true}`)
	}
	refusesStart := func(when string) {
		t.Helper()
		got, isErr := del("1")
		if !isErr || !strings.Contains(got, "engagement 1 is the one serve started with") || !strings.Contains(got, ".artex.json") {
			t.Errorf("%s, delete 1 = %q (error %v), want the serve-engagement refusal", when, got, isErr)
		}
	}

	refusesStart("before the switch")

	if got, isErr := callTextArgs(t, srv, "switch_engagement", `{"task_id":2}`); isErr {
		t.Fatalf("switch_engagement: %s", got)
	}

	if got, isErr := del("2"); !isErr || !strings.Contains(got, "engagement 2 is the active engagement") {
		t.Errorf("after the switch, delete 2 = %q (error %v), want the active-engagement refusal", got, isErr)
	}
	refusesStart("after the switch")
	if got, isErr := del("3"); isErr {
		t.Errorf("after the switch, delete 3 = %q, want it deleted", got)
	}
	if len(st.deleted) != 1 || st.deleted[0] != 3 {
		t.Errorf("store deleted %v, want only engagement 3", st.deleted)
	}
}

type ownExplorationStore struct{ deleteGuardStore }

func (*ownExplorationStore) GetEngagement(_ context.Context, id int64) (*tools.EngagementDetail, error) {
	return &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: id, ExplorationID: 100 + id, Goal: "goal"}}, nil
}

func TestSwitchResultNamesTheServedEngagement(t *testing.T) {
	t.Parallel()
	st := &ownExplorationStore{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	srv := New(reg, WithEngagement(st, 1, 1))
	for id, away := range map[string]bool{"2": true, "1": false} {
		got, isErr := callTextArgs(t, srv, "switch_engagement", `{"task_id":`+id+`}`)
		if isErr {
			t.Fatalf("switch_engagement: %s", got)
		}
		for _, want := range []string{"serve started with engagement 1,", "entries of engagement 2 that wait for approval are not listed", "set task_id to 2 and exploration_id to 102 in .artex.json and restart serve", "agent_scope_auto_approve and end_time in that file then apply to engagement 2"} {
			if strings.Contains(got, want) != away {
				t.Errorf("switch to %s = %q, want %q in it: %v", id, got, want, away)
			}
		}
	}
}
