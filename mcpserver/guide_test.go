package mcpserver

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGuideNamesShippedWordlists(t *testing.T) {
	_, section, ok := strings.Cut(orchestrationGuide, "\n## Content discovery\n")
	if !ok {
		t.Fatal("orchestration guide has no Content discovery section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	names := regexp.MustCompile(`\b[a-z]+\.txt\b`).FindAllString(section, -1)
	named := map[string]bool{}
	for _, n := range names {
		named[n] = true
		if _, err := os.Stat(filepath.Join("..", "wordlists", n)); err != nil {
			t.Errorf("guide names %s: %v", n, err)
		}
	}
	shipped, err := filepath.Glob(filepath.Join("..", "wordlists", "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) == 0 {
		t.Fatal("no wordlists shipped")
	}
	for _, p := range shipped {
		if !named[filepath.Base(p)] {
			t.Errorf("guide does not name %s", filepath.Base(p))
		}
	}
}

func TestGuideExplainsRejectedConnections(t *testing.T) {
	guide := strings.Join(strings.Fields(orchestrationGuide), " ")
	for _, want := range []string{"A rejected connection is not a closed port", "only through the recording proxy until its address or range is in scope"} {
		if !strings.Contains(guide, want) {
			t.Errorf("orchestration guide does not say %q", want)
		}
	}
}

func TestGuideExplainsWaivedGoals(t *testing.T) {
	guide := strings.Join(strings.Fields(orchestrationGuide), " ")
	for _, want := range []string{
		"A goal in state abandoned was waived by the operator; waive_reason says why. Stop working toward it",
		"Continue until all goals are met or waived, or all directions are exhausted",
		"When all goals are met or waived, the engagement is complete",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("orchestration guide does not say %q", want)
		}
	}
}

func TestGuideScanAndEvidenceNameRealTools(t *testing.T) {
	known := map[string]bool{"tool_output": true, "third_party_intel": true}
	for _, e := range Catalog() {
		known[e.Name] = true
	}
	for _, heading := range []string{"Scanning with nuclei", "Finding evidence"} {
		_, section, ok := strings.Cut(orchestrationGuide, "\n## "+heading+"\n")
		if !ok {
			t.Fatalf("orchestration guide has no %s section", heading)
		}
		section, _, _ = strings.Cut(section, "\n## ")
		for _, name := range regexp.MustCompile(`\b[a-z]+(?:_[a-z]+)+\b`).FindAllString(section, -1) {
			if !known[name] {
				t.Errorf("%s section names %s, which is not a tool", heading, name)
			}
		}
	}
}
