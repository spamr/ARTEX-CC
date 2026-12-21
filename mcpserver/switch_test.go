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

// The delete_engagement guard follows switch_engagement: after a switch the new
// engagement is the one refused, and the one serve started with can be deleted.
func TestDeleteEngagementGuardFollowsSwitch(t *testing.T) {
	t.Parallel()
	st := &deleteGuardStore{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	srv := New(reg, WithEngagement(st, 1, 1))

	del := func(id string) (string, bool) {
		return callTextArgs(t, srv, "delete_engagement", `{"task_id":`+id+`,"confirm":true}`)
	}

	if got, isErr := del("1"); !isErr || !strings.Contains(got, "engagement 1 is the active engagement") {
		t.Fatalf("before the switch, delete 1 = %q (error %v), want the active-engagement refusal", got, isErr)
	}

	if got, isErr := callTextArgs(t, srv, "switch_engagement", `{"task_id":2}`); isErr {
		t.Fatalf("switch_engagement: %s", got)
	}

	if got, isErr := del("2"); !isErr || !strings.Contains(got, "engagement 2 is the active engagement") {
		t.Errorf("after the switch, delete 2 = %q (error %v), want the active-engagement refusal", got, isErr)
	}
	if got, isErr := del("1"); isErr {
		t.Errorf("after the switch, delete 1 = %q, want it deleted", got)
	}
	if len(st.deleted) != 1 || st.deleted[0] != 1 {
		t.Errorf("store deleted %v, want only engagement 1", st.deleted)
	}
}
