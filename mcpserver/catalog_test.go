package mcpserver

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestCatalogCount(t *testing.T) {
	const want = 79
	if got := len(Catalog()); got != want {
		t.Fatalf("catalog has %d tools, want %d; update this count and the docs when adding or removing tools", got, want)
	}
}

func TestCatalogCategories(t *testing.T) {
	for _, e := range Catalog() {
		if !slices.Contains(tools.Categories, e.Category) {
			t.Errorf("tool %q has unknown category %q", e.Name, e.Category)
		}
	}
}

func TestCatalogEntries(t *testing.T) {
	seen := map[string]bool{}
	proxy := 0
	oob := 0
	var cve []string
	for _, e := range Catalog() {
		if seen[e.Name] {
			t.Errorf("duplicate tool %q", e.Name)
		}
		seen[e.Name] = true
		if e.Description == "" {
			t.Errorf("tool %q has no description", e.Name)
		}
		var schema map[string]any
		if err := json.Unmarshal(e.InputSchema, &schema); err != nil || schema["type"] != "object" {
			t.Errorf("tool %q has invalid input schema: %s", e.Name, e.InputSchema)
		}
		if e.RequiresProxy {
			proxy++
		}
		if e.RequiresOOB {
			oob++
		}
		if e.RequiresCVE {
			cve = append(cve, e.Name)
		}
		if e.RequiresProxy && e.RequiresOOB {
			t.Errorf("tool %q requires both the proxy and the oob listener", e.Name)
		}
	}
	if proxy != 14 {
		t.Errorf("%d tools require the proxy, want 14", proxy)
	}
	if oob != 4 {
		t.Errorf("%d tools require the oob listener, want 4", oob)
	}
	if !slices.Equal(cve, []string{"cve_lookup"}) {
		t.Errorf("tools that require --cve-lookup = %v, want cve_lookup alone", cve)
	}
}

func TestSessionToolsReadOnlyFlags(t *testing.T) {
	got := map[string]bool{}
	for _, tool := range SessionTools() {
		got[tool.Name] = tool.ReadOnly
	}
	if ro, ok := got["list_sessions"]; !ok || !ro {
		t.Errorf("list_sessions read-only = %v, present = %v", ro, ok)
	}
	if ro, ok := got["switch_engagement"]; !ok || ro {
		t.Errorf("switch_engagement read-only = %v, present = %v", ro, ok)
	}
}
