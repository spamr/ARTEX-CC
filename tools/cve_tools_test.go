package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/nvd"
)

type fakeCVESource struct {
	asked  []nvd.Query
	result *nvd.Result
	cve    *nvd.CVE
	err    error
}

func (f *fakeCVESource) Lookup(_ context.Context, q nvd.Query) (*nvd.Result, error) {
	f.asked = append(f.asked, q)
	return f.result, f.err
}

func (f *fakeCVESource) Get(context.Context, string) (*nvd.CVE, error) { return f.cve, f.err }

func cveLookup(t *testing.T, src CVESource, in string) Result {
	t.Helper()
	r, err := makeCVELookup(src).Run(context.Background(), json.RawMessage(in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCVELookupPassesTheQuery(t *testing.T) {
	for in, want := range map[string]nvd.Query{
		`{"product":" PHP ","version":" 7.4.3 "}`:                          {Product: "PHP", Version: "7.4.3", Limit: 20},
		`{"cpe":"cpe:/a:php:php:7.4.3","limit":5000,"offset":40}`:          {CPE: "cpe:/a:php:php:7.4.3", Limit: 100, Offset: 40},
		`{"cpe":"cpe:/a:php:php","version":"7.4","limit":-1,"offset":-20}`: {CPE: "cpe:/a:php:php", Version: "7.4", Limit: 20},
	} {
		src := &fakeCVESource{result: &nvd.Result{Status: nvd.StatusUnknown}}
		if r := cveLookup(t, src, in); r.IsError || len(src.asked) != 1 || src.asked[0] != want {
			t.Errorf("%s asked %+v, want %+v (%s)", in, src.asked, want, r.Content)
		}
	}
}

// A result without matches must never read as software without CVEs.
func TestCVELookupResult(t *testing.T) {
	zero, two := 0, 2
	matched := &nvd.Matched{Product: "php:php"}
	for name, tt := range map[string]struct {
		result    nvd.Result
		has, lack []string
	}{
		"matched": {
			nvd.Result{Status: nvd.StatusMatched, Matched: matched, Total: &two, Exploited: &zero, NotAnalyzed: &nvd.Pending{}},
			[]string{`"total":2`, `"known_exploited":0`, "leads, never findings", "third_party_intel"},
			[]string{"does NOT mean", "whatever the version"},
		},
		"not analyzed": {
			nvd.Result{Status: nvd.StatusMatched, Matched: matched, Total: &two, NotAnalyzed: &nvd.Pending{Total: 3}},
			[]string{"whatever the version"}, nil,
		},
		"part of those not analyzed": {
			nvd.Result{Status: nvd.StatusMatched, Matched: matched, Total: &two, NotAnalyzed: &nvd.Pending{Total: 3, CVEs: make([]nvd.CVE, 1)}},
			[]string{"It has 1 of 3. Use offset"}, nil,
		},
		"none": {
			nvd.Result{Status: nvd.StatusNone, Matched: matched, Total: &zero, NotAnalyzed: &nvd.Pending{}},
			[]string{`"total":0`, "not proof that it has none"}, nil,
		},
		"part of the list": {
			nvd.Result{Status: nvd.StatusMatched, Matched: matched, Total: &two, CVEs: make([]nvd.CVE, 1)},
			[]string{"cves has 1 of 2. Use offset"}, nil,
		},
		"the whole list": {
			nvd.Result{Status: nvd.StatusMatched, Matched: matched, Total: &two, CVEs: make([]nvd.CVE, 2)},
			nil, []string{"Use offset"},
		},
		"version not listed": {
			nvd.Result{Status: nvd.StatusUnlisted, Matched: matched, NotAnalyzed: &nvd.Pending{}},
			[]string{"does NOT mean that it has no CVEs", "does not list this version"},
			[]string{`"total":0,"known`, "known_exploited", `"cves"`},
		},
		"without CVEs": {
			nvd.Result{Status: nvd.StatusNoCVEs, Matched: matched, NotAnalyzed: &nvd.Pending{}, Candidates: []string{"cpe:2.3:a:x"}},
			[]string{"does NOT mean that the software has no CVEs", "under another name", `"candidates":["cpe:2.3:a:x"]`},
			[]string{`"total":0,"known`, "known_exploited", `"cves"`},
		},
		"unknown": {
			nvd.Result{Status: nvd.StatusUnknown, Candidates: []string{"cpe:2.3:a:x"}},
			[]string{"does NOT mean that the software has no CVEs", `"candidates":["cpe:2.3:a:x"]`},
			[]string{"total", "known_exploited", `"cves"`, "not_analyzed", "leads"},
		},
		"ambiguous": {
			nvd.Result{Status: nvd.StatusAmbiguous},
			[]string{"does NOT mean that the software has no CVEs", "may be the one you mean"},
			[]string{"total", "known_exploited", `"cves"`, "not_analyzed", "leads"},
		},
	} {
		r := cveLookup(t, &fakeCVESource{result: &tt.result}, `{"product":"php","version":"1"}`)
		if r.IsError || !strings.Contains(r.Content, `"source":"NVD`) {
			t.Errorf("%s: %s", name, r.Content)
		}
		for _, s := range tt.has {
			if !strings.Contains(r.Content, s) {
				t.Errorf("%s: %s lacks %q", name, r.Content, s)
			}
		}
		for _, s := range tt.lack {
			if strings.Contains(r.Content, s) {
				t.Errorf("%s: %s has %q", name, r.Content, s)
			}
		}
	}
}

func TestCVELookupLastPageHasNoMore(t *testing.T) {
	two := 2
	src := &fakeCVESource{result: &nvd.Result{Status: nvd.StatusMatched, Matched: &nvd.Matched{}, Total: &two, CVEs: make([]nvd.CVE, 1)}}
	if r := cveLookup(t, src, `{"product":"php","version":"1","offset":1}`); strings.Contains(r.Content, "Use offset") {
		t.Error(r.Content)
	}
}

func TestCVELookupErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		src  CVESource
		in   string
		want string
	}{
		"off":            {nil, `{"product":"php","version":"1"}`, "--cve-lookup"},
		"failed":         {&fakeCVESource{err: errors.New("boom")}, `{"product":"php","version":"1"}`, "says nothing about whether the software has CVEs: boom"},
		"id failed":      {&fakeCVESource{err: errors.New("boom")}, `{"cve_id":"CVE-2021-41773"}`, "says nothing about"},
		"id unknown":     {&fakeCVESource{}, `{"cve_id":"CVE-2021-41773"}`, "NVD has no CVE-2021-41773"},
		"id and product": {&fakeCVESource{}, `{"cve_id":"CVE-2021-41773","product":"php"}`, "not both"},
		"bad JSON":       {&fakeCVESource{}, `{"limit":"x"}`, "invalid input"},
	} {
		if r := cveLookup(t, tt.src, tt.in); !r.IsError || !strings.Contains(r.Content, tt.want) {
			t.Errorf("%s: %+v, want %q", name, r, tt.want)
		}
	}
	r := cveLookup(t, &fakeCVESource{err: fmt.Errorf("%w: give a version", nvd.ErrInput)}, `{"product":"php"}`)
	if !r.IsError || r.Content != "invalid lookup: give a version" {
		t.Errorf("bad input: %+v", r)
	}
}

func TestCVELookupByID(t *testing.T) {
	r := cveLookup(t, &fakeCVESource{cve: &nvd.CVE{ID: "CVE-2021-41773"}}, `{"cve_id":"CVE-2021-41773"}`)
	if r.IsError || !strings.Contains(r.Content, `"id":"CVE-2021-41773"`) || !strings.Contains(r.Content, "leads, never findings") {
		t.Errorf("%+v", r)
	}
}
