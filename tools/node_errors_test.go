package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

type nodeErrStore struct {
	mockStore
	err   error
	errAt int64
}

func (s *nodeErrStore) ExplorationNode(_ context.Context, _, id int64) (*Node, error) {
	if s.errAt == 0 || s.errAt == id {
		return nil, s.err
	}
	return &Node{ID: id, Kind: KindGoal, State: "open"}, nil
}

func TestFailedNodeReadIsNotAWrongID(t *testing.T) {
	t.Parallel()
	es := evidence.NewStore(t.TempDir())
	const timeout = "pq: canceling statement due to statement timeout"
	for _, c := range []struct {
		name, tool, in, wrongID string
		errAt                   int64
	}{
		{"report_finding", "report_finding", `{"vulnclass":"sqli","severity":"high","summary":"s","evidence":"e","intent_id":5}`, "must be an intent of this task", 0},
		{"record_fact", "record_fact", `{"facts":[{"summary":"s","source":"tool_output","confidence":"observed","evidence":"e","intent_id":5}]}`, "must be an intent of this task", 0},
		{"add_intent", "add_intent", `{"intents":[{"summary":"x","parent_ids":[7]}]}`, "parent_id 7 does not exist", 0},
		{"prove_goal goal", "prove_goal", `{"goal_id":1,"evidence_id":2}`, "goal_id must be a goal node", 1},
		{"prove_goal evidence", "prove_goal", `{"goal_id":1,"evidence_id":2}`, "evidence_id must be a fact/finding node", 2},
		{"bind_fact_traffic", "bind_fact_traffic", `{"fact_id":3,"traffic_id":"ex-1"}`, "fact_id must be a fact node", 0},
		{"bind_fact_evidence", "bind_fact_evidence", `{"fact_id":3,"evidence_id":"ev-1"}`, "fact_id must be a fact node", 0},
	} {
		for _, read := range []struct {
			err         error
			want, never string
		}{
			{errors.New(timeout), timeout, c.wrongID},
			{fmt.Errorf("node 5: %w", ErrNodeNotFound), c.wrongID, "node not found"},
		} {
			store := &nodeErrStore{err: read.err, errAt: c.errAt}
			reg := NewRegistry()
			RegisterAll(reg, store, 1, 1)
			reg.Register(makeBindFactEvidence(es, store, 1, 1))
			reg.Register(makeBindFactTraffic(store, 1, func(string) (string, error) { return "", nil }, snapshotFound))
			tool, ok := reg.Lookup(c.tool)
			if !ok {
				t.Fatalf("no tool %s", c.tool)
			}
			r, err := tool.Run(context.Background(), json.RawMessage(c.in))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(r.Content, read.want) || strings.Contains(r.Content, read.never) {
				t.Errorf("%s with %q = %q, want %q", c.name, read.err, r.Content, read.want)
			}
		}
	}
}
