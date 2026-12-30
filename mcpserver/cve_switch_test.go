package mcpserver

import (
	"context"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/nvd"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type cveSwitchSource struct{ asked int }

func (s *cveSwitchSource) Lookup(context.Context, nvd.Query) (*nvd.Result, error) {
	s.asked++
	return &nvd.Result{Status: nvd.StatusUnknown}, nil
}

func (*cveSwitchSource) Get(context.Context, string) (*nvd.CVE, error) { return nil, nil }

func TestCVELookupSurvivesSwitchEngagement(t *testing.T) {
	t.Parallel()
	st, src := &oobSwitchStore{}, &cveSwitchSource{}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, st, 1, 1)
	tools.RegisterCVETools(reg, src)
	srv := New(reg, WithEngagement(st, 1, 1), WithCVELookup(src))
	if got, isErr := callTextArgs(t, srv, "switch_engagement", `{"task_id":2}`); isErr {
		t.Fatalf("switch_engagement: %s", got)
	}
	if _, _, active := srv.ActiveRegistry(); active == nil {
		t.Fatal("no active registry")
	} else if _, ok := active.Lookup("cve_lookup"); !ok {
		t.Error("the new engagement's registry has no cve_lookup")
	}
	if got, isErr := callTextArgs(t, srv, "cve_lookup", `{"product":"php","version":"1"}`); isErr || src.asked != 1 {
		t.Errorf("asked %d times: %s", src.asked, got)
	}
}
