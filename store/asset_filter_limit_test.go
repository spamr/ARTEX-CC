package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func hostFilter(n int) string {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("domain==host-%d.internal.example.com", i)
	}
	return strings.Join(hosts, " OR ")
}

func TestBuildDSLWhereLimits(t *testing.T) {
	t.Parallel()
	words := func(n int) string { return strings.TrimSpace(strings.Repeat("a ", n)) }
	for name, tt := range map[string]struct {
		filter string
		refuse string
	}{
		"200 words":                {words(200), ""},
		"201 words":                {words(201), "201 terms"},
		"200 comparisons":          {strings.Repeat(`port>=80 AND `, 199) + `ip="1"`, ""},
		"201 comparisons":          {strings.Repeat(`port>=80 AND `, 200) + `ip="1"`, "201 terms"},
		"201 quoted words":         {strings.Repeat(`"a"`, 201), "201 terms"},
		"201 words in parentheses": {strings.Repeat("(a ", 201) + strings.Repeat(")", 201), "201 terms"},
		"one word of 8192 bytes":   {strings.Repeat("a", 8192), ""},
		"one word of 8193 bytes":   {strings.Repeat("a", 8193), "8193 bytes"},
		"multi-byte characters":    {strings.Repeat("é", 4097), "8194 bytes"},
		"1 MB":                     {words(1 << 19), "1048575 bytes"},
		"100 hosts":                {hostFilter(100), ""},
		"URL of 2000 bytes":        {`url=="https://example.com/?q=` + strings.Repeat("a", 2000) + `"`, ""},
		"nested parentheses":       {strings.Repeat("(", 1000) + "domain=a" + strings.Repeat(")", 1000), ""},
	} {
		start := time.Now()
		_, _, err := buildDSLWhere(tt.filter)
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: took %s", name, took)
		}
		if tt.refuse == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, tools.ErrFilterTooLarge) || !strings.Contains(err.Error(), tt.refuse) {
			t.Errorf("%s: got %v, want it refused for its %s", name, err, tt.refuse)
		}
	}
}

func TestListAssetsToolRefusesLargeFilter(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t) // fails on any query
	reg := tools.NewRegistry()
	tools.RegisterAssetTools(reg, s, 1)
	tool, _ := reg.Lookup("list_assets")
	for _, words := range []int{201, 1 << 19} {
		in, _ := json.Marshal(map[string]string{"dsl": strings.Repeat("a ", words)})
		r, err := tool.Run(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if !r.IsError || !strings.Contains(r.Content, "asset filter too large") {
			t.Errorf("%d words: %+v", words, r)
		}
	}
}

func TestListAssetsAcceptsFilterAtLimit(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "filter-limit")
	id, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetSubdomain, Domain: "host-99.internal.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for name, filter := range map[string]string{
		"200 words": strings.Repeat("internal ", 200),
		"100 hosts": hostFilter(100),
	} {
		got, total, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, DSL: filter, Limit: 10})
		if err != nil || total != 1 || len(got) != 1 || got[0].ID != id {
			t.Errorf("%s: got %v (total %d), %v", name, got, total, err)
		}
	}
}
