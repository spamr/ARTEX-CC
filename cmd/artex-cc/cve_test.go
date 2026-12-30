package main

import (
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestCVELookupIsOptIn(t *testing.T) {
	for _, tt := range []struct {
		flag bool
		env  string
		want bool
	}{{false, "", false}, {false, "0", false}, {false, "yes please", false}, {false, "1", true}, {false, "true", true}, {true, "", true}} {
		t.Setenv("ARTEX_CVE_LOOKUP", tt.env)
		reg := tools.NewRegistry()
		src := startCVELookup(tt.flag, reg)
		if _, ok := reg.Lookup("cve_lookup"); ok != tt.want || (src != nil) != tt.want {
			t.Errorf("flag %v, env %q: registered %v, source %v; want %v", tt.flag, tt.env, ok, src != nil, tt.want)
		}
	}
}
