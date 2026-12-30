package mcpserver

import (
	"encoding/json"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// CatalogEntry describes one built-in MCP tool as clients see it.
type CatalogEntry struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	Category      string          `json:"category"`
	InputSchema   json.RawMessage `json:"inputSchema"`
	ReadOnly      bool            `json:"readOnly"`
	RequiresProxy bool            `json:"requiresProxy"`
	RequiresOOB   bool            `json:"requiresOob"`
	RequiresCVE   bool            `json:"requiresCveLookup"`
}

// SessionTools returns the tools the server adds on top of the registry.
func SessionTools() []tools.Tool {
	s := &Server{}
	return []tools.Tool{s.listSessionsTool(), s.switchEngagementTool()}
}

// Catalog returns every built-in tool regardless of serve flags, in
// registration order. Tools are constructed against nil dependencies and
// are never run, so no database, proxy, or evidence store is needed.
func Catalog() []CatalogEntry {
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, nil, 0, 0)
	tools.RegisterEvidenceTools(reg, nil, nil, 0, 0, tools.ExecConfig{}, nil)
	all := append(reg.Tools(), SessionTools()...)

	proxyReg := tools.NewRegistry()
	tools.RegisterTrafficTools(proxyReg, nil, nil, 0, 0, nil)

	oobReg := tools.NewRegistry()
	tools.RegisterOOBTools(oobReg, nil, nil, 0)

	cveReg := tools.NewRegistry()
	tools.RegisterCVETools(cveReg, nil)

	var out []CatalogEntry
	add := func(t tools.Tool, requiresProxy, requiresOOB, requiresCVE bool) {
		out = append(out, CatalogEntry{
			Name:          t.Name,
			Description:   t.Description,
			Category:      t.Category,
			InputSchema:   convertTool(t).RawInputSchema,
			ReadOnly:      t.ReadOnly,
			RequiresProxy: requiresProxy,
			RequiresOOB:   requiresOOB,
			RequiresCVE:   requiresCVE,
		})
	}
	for _, t := range all {
		add(t, false, false, false)
	}
	for _, t := range proxyReg.Tools() {
		add(t, true, false, false)
	}
	for _, t := range oobReg.Tools() {
		add(t, false, true, false)
	}
	for _, t := range cveReg.Tools() {
		add(t, false, false, true)
	}
	return out
}
