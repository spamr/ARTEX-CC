package api

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
)

var snakeCaseName = regexp.MustCompile(`[a-z]+(?:_[a-z]+)+`)

func TestPromptsNameOnlyExistingTools(t *testing.T) {
	artex := map[string]bool{}
	for _, e := range mcpserver.Catalog() {
		artex[e.Name] = true
	}
	prompts := map[string]string{
		"default system prompt": defaultLLMSettings().GlobalSystemPrompt,
		"no commands note":      noCommandsNote,
		"resume message":        resumeMessage,
		"proceed message":       proceedMessage,
	}
	claudeTools := []string{"Bash", "Read", "WebFetch"}
	for _, p := range defaultAgents() {
		prompts[p.Name] = p.SystemPrompt
		for _, name := range p.AllowedTools {
			mcp, ok := strings.CutPrefix(name, "mcp__artex__")
			if ok && mcp != "*" && !artex[mcp] || !ok && !slices.Contains(claudeTools, name) {
				t.Errorf("%s allows the unknown tool %s", p.Name, name)
			}
		}
	}
	for where, text := range prompts {
		for _, name := range snakeCaseName.FindAllString(text, -1) {
			if !artex[name] {
				t.Errorf("%s names the unknown tool %s", where, name)
			}
		}
	}
	if !strings.Contains(prompts["default system prompt"], "insert_assets, report_finding") {
		t.Error("the default system prompt no longer names the tools to record with")
	}
}

func TestStoredDefaultPromptGetsTheRightToolNames(t *testing.T) {
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(t.TempDir()))
	for stored, want := range map[string]string{
		misnamedSystemPrompt:                defaultLLMSettings().GlobalSystemPrompt,
		misnamedSystemPrompt + " Use curl.": misnamedSystemPrompt + " Use curl.",
		"Use insert_asset.":                 "Use insert_asset.",
		"":                                  "",
	} {
		if err := a.files.WriteJSON(llmSettingsPath, map[string]any{"max_turns": 80, "global_system_prompt": stored}); err != nil {
			t.Fatal(err)
		}
		if s := a.llmSettings(); s.GlobalSystemPrompt != want || s.MaxTurns != 80 {
			t.Errorf("stored %q: got %q, max turns %d", stored, s.GlobalSystemPrompt, s.MaxTurns)
		}
	}
}

func TestStoredReconPresetGetsTheRightToolNames(t *testing.T) {
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(t.TempDir()))
	var fixed AgentPreset
	for _, p := range defaultAgents() {
		if p.Name == "Recon Specialist" {
			fixed = p
		}
	}
	ownTools := []string{"mcp__artex__insert_asset", "Bash"}
	for id, p := range map[string]AgentPreset{
		"old":        {SystemPrompt: misnamedReconPrompt, AllowedTools: misnamedReconTools},
		"own-prompt": {SystemPrompt: "Use insert_asset.", AllowedTools: misnamedReconTools},
		"own-tools":  {SystemPrompt: misnamedReconPrompt, AllowedTools: ownTools},
	} {
		p.ID = id
		if err := a.files.WriteJSON(agentPath(id), p); err != nil {
			t.Fatal(err)
		}
	}
	list, err := a.listAgents()
	if err != nil || len(list) != 3 {
		t.Fatalf("%d agents, err %v", len(list), err)
	}
	for _, p := range list {
		wantPrompt, wantTools := fixed.SystemPrompt, fixed.AllowedTools
		switch p.ID {
		case "own-prompt":
			wantPrompt = "Use insert_asset."
		case "own-tools":
			wantTools = ownTools
		}
		loaded, ok := a.loadAgent(nil, p.ID)
		for _, got := range []AgentPreset{p, loaded} {
			if !ok || got.SystemPrompt != wantPrompt || !slices.Equal(got.AllowedTools, wantTools) {
				t.Errorf("%s: %q %v, want %q %v", p.ID, got.SystemPrompt, got.AllowedTools, wantPrompt, wantTools)
			}
		}
	}
}
