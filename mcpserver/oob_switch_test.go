package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type oobSwitchStore struct {
	deleteGuardStore
	minted []int64
}

func (s *oobSwitchStore) CreateOOBToken(_ context.Context, taskID int64, subdomain, domain, _ string, _ int64) (*tools.OOBToken, error) {
	s.minted = append(s.minted, taskID)
	return &tools.OOBToken{ID: 1, TaskID: taskID, Subdomain: subdomain, Domain: domain}, nil
}

func (s *oobSwitchStore) ListOOBInteractions(context.Context, int64, tools.OOBInteractionFilter) ([]tools.OOBInteraction, error) {
	return nil, nil
}

func (s *oobSwitchStore) OldestOOBToken(context.Context, int64, string) (time.Time, error) {
	return time.Time{}, nil
}

func (s *oobSwitchStore) DroppedOOBInteractions(context.Context, int64, string) ([]tools.OOBDropped, error) {
	return nil, nil
}

type oobSwitchSource struct{ synced []int64 }

func (*oobSwitchSource) Domain() string                               { return "oob.example.test" }
func (*oobSwitchSource) NewSubdomain(context.Context) (string, error) { return "label", nil }
func (*oobSwitchSource) Status(context.Context, int64, string) (tools.OOBStatus, error) {
	return tools.OOBStatus{}, nil
}

func (s *oobSwitchSource) Sync(_ context.Context, task int64) error {
	s.synced = append(s.synced, task)
	return nil
}

// A name minted after a switch must belong to the new engagement, or its
// callbacks are filed under the old one.
func TestOOBToolsFollowSwitchEngagement(t *testing.T) {
	t.Parallel()
	st, src := &oobSwitchStore{}, &oobSwitchSource{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	tools.RegisterOOBTools(reg, st, src, 1)
	srv := New(reg, WithEngagement(st, 1, 1), WithOOB(src))
	use := func() {
		t.Helper()
		for _, name := range []string{"oob_url", "oob_interactions"} {
			if got, isErr := callTextArgs(t, srv, name, `{}`); isErr {
				t.Fatalf("%s: %s", name, got)
			}
		}
	}
	use()
	if got, isErr := callTextArgs(t, srv, "switch_engagement", `{"task_id":2}`); isErr {
		t.Fatalf("switch_engagement: %s", got)
	}
	use()
	if len(st.minted) != 2 || st.minted[1] != 2 || len(src.synced) != 2 || src.synced[1] != 2 {
		t.Errorf("minted for %v and fetched for %v, want engagement 1 then 2", st.minted, src.synced)
	}
}
