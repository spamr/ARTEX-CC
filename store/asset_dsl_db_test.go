package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestAssetFilterMatchesLiterally(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-filter-literal")
	host := fmt.Sprintf("filter%d.example.com", taskID)
	names := map[int64]string{}
	for name, in := range map[string]tools.AssetInput{
		"nginx":  {URL: "http://" + host + "/user_id", PageTitle: `C:\temp`, Technologies: []string{"PHP/8.1", "nginx/1.18.0"}},
		"apache": {URL: "http://" + host + "/userXid", PageTitle: "100% done", Technologies: []string{"Apache"}},
		"none":   {URL: "http://" + host + "/other", PageTitle: "C:temp"},
	} {
		in.Type = AssetService
		id, err := s.InsertAsset(ctx, taskID, in)
		if err != nil {
			t.Fatal(err)
		}
		names[id] = name
	}
	for dsl, want := range map[string][]string{
		"url=user_id":             {"nginx"},
		"user_id":                 {"nginx"},
		"url=USER":                {"apache", "nginx"},
		"url=user%id":             nil,
		`page_title="C:\\temp"`:   {"nginx"},
		`"C:\\temp"`:              {"nginx"},
		`page_title="100% d"`:     {"apache"},
		"page_title=%":            {"apache"},
		"technology=nginx":        {"nginx"},
		"technology!=nginx":       {"apache", "none"},
		"technology!=NGINX":       {"apache", "none"},
		"technology!=nginx/2":     {"apache", "nginx", "none"},
		"technology==nginx":       nil,
		"technology=ng_nx":        nil,
		"url!=user_id":            {"apache", "nginx", "none"},
		"status_code=99999999999": nil,
	} {
		assets, _, err := s.ListAssets(ctx, tools.AssetFilter{DSL: dsl, TaskID: taskID})
		if err != nil {
			t.Errorf("%s: %v", dsl, err)
			continue
		}
		var got []string
		for _, a := range assets {
			got = append(got, names[a.ID])
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", dsl, got, want)
		}
	}
	if _, _, err := s.ListAssets(ctx, tools.AssetFilter{DSL: "port=99999999999", TaskID: taskID}); err == nil || !strings.Contains(err.Error(), "port must be from 0 to 65535") {
		t.Errorf("port out of range: %v", err)
	}
}
