package tools

import (
	"context"
	"encoding/json"
	"fmt"
)

// Result is the return value of an MCP tool invocation.
type Result struct {
	Content string
	IsError bool
	// Note is sent after Content as a text block of its own.
	Note string
}

// Tool categories, in the order the tool catalog presents them.
const (
	CategoryExploration = "Exploration graph"
	CategoryAssets      = "Assets and scope"
	CategoryFindings    = "Findings"
	CategoryCredentials = "Credentials"
	CategoryEvidence    = "Evidence"
	CategoryEnrichment  = "Enrichment and ingestion"
	CategoryEngagement  = "Engagement management"
	CategoryActivity    = "Activity"
	CategoryReporting   = "Reporting and export"
	CategoryTraffic     = "Traffic"
	CategoryOOB         = "Out-of-band interactions"
)

// Categories lists every tool category in catalog order.
var Categories = []string{
	CategoryExploration,
	CategoryAssets,
	CategoryFindings,
	CategoryCredentials,
	CategoryEvidence,
	CategoryEnrichment,
	CategoryEngagement,
	CategoryActivity,
	CategoryReporting,
	CategoryTraffic,
	CategoryOOB,
}

// Tool is an MCP tool definition with its JSON Schema and handler function.
type Tool struct {
	Name        string
	Description string
	Category    string
	Schema      map[string]any
	ReadOnly    bool
	Run         func(ctx context.Context, input json.RawMessage) (Result, error)
}

// Registry is an ordered collection of registered MCP tools.
type Registry struct {
	tools         []Tool
	served        int64
	explorationID int64
	trafficExists func(id string) (bool, error)
	evidenceSaved func(ctx context.Context, id string) (bool, error)
}

// NewRegistry creates an empty tool registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// SetServed tells the tools registered after it which engagement serve started
// with, when they work on another one, whose exploration is explorationID. The
// web UI's Scope page stays on the served one.
func (r *Registry) SetServed(served, explorationID int64) {
	r.served, r.explorationID = served, explorationID
}

// RestartServeOn is what to ask the operator for so that the web UI, executor
// egress and the check on chat commands move to engagement taskID. It names
// both ids because serve also starts with task_id alone changed, and then
// mixes that engagement's scope with the other one's graph.
func RestartServeOn(taskID, explorationID int64) string {
	return fmt.Sprintf("set task_id to %d and exploration_id to %d in .artex.json and restart serve", taskID, explorationID)
}

// Register adds a tool to the registry.
func (r *Registry) Register(t Tool) {
	r.tools = append(r.tools, t)
}

// Tools returns all registered tools in registration order.
func (r *Registry) Tools() []Tool {
	return r.tools
}

// Lookup finds a tool by name, returning false if not found.
func (r *Registry) Lookup(name string) (Tool, bool) {
	for _, t := range r.tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}
