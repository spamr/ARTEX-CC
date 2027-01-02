package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func (a *API) registerEngagementRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/engagement", a.handleEngagement)
	mux.HandleFunc("GET /api/graph", a.handleGraph)
	mux.HandleFunc("GET /api/search", a.handleSearch)
	mux.HandleFunc("POST /api/nodes/{id}/reopen", a.handleReopenNode)
	mux.HandleFunc("POST /api/nodes/{id}/waive", a.handleWaiveGoal)
}

func (a *API) handleEngagement(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	overview, err := a.store.GraphOverview(ctx, a.explorationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	desc, goal, _ := a.store.Root(ctx, a.explorationID)

	// Flatten the overview into the top-level response so the frontend
	// can read fields like goals, open_intents, etc. directly.
	flat := map[string]any{}
	b, _ := json.Marshal(overview)
	json.Unmarshal(b, &flat)
	flat["task_id"] = a.taskID
	flat["exploration_id"] = a.explorationID
	flat["description"] = desc
	flat["goal"] = goal
	writeJSON(w, http.StatusOK, flat)
}

func (a *API) handleGraph(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodes, err := a.store.ListNodes(ctx, a.explorationID, "", 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	edges, err := a.store.Edges(ctx, a.explorationID, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if nodes == nil {
		nodes = []tools.Node{}
	}
	if edges == nil {
		edges = []tools.Edge{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": nodes,
		"edges": edges,
	})
}

const maxReopenReason = 2000

// nodeReason reads the node id and the required reason of a reopen or waive
// request, and answers a bad one itself.
func nodeReason(w http.ResponseWriter, r *http.Request) (id int64, reason string, ok bool) {
	id, ok = parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return 0, "", false
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return 0, "", false
	}
	reason = strings.TrimSpace(body.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
		return 0, "", false
	}
	if utf8.RuneCountInString(reason) > maxReopenReason {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("reason is longer than %d characters", maxReopenReason))
		return 0, "", false
	}
	return id, reason, true
}

func nodeError(w http.ResponseWriter, action string, id int64, err error) {
	switch {
	case errors.Is(err, tools.ErrNodeNotFound):
		writeError(w, http.StatusNotFound, "node not found")
	case errors.Is(err, tools.ErrNotReopenable), errors.Is(err, tools.ErrNotWaivable):
		writeError(w, http.StatusConflict, err.Error())
	default:
		slog.Error(action, "node", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// handleWaiveGoal is the only way to waive a goal: agents have no tool for it.
func (a *API) handleWaiveGoal(w http.ResponseWriter, r *http.Request) {
	id, reason, ok := nodeReason(w, r)
	if !ok {
		return
	}
	if err := a.store.WaiveGoal(r.Context(), a.explorationID, id, "web-ui", reason); err != nil {
		nodeError(w, "waive goal", id, err)
		return
	}
	a.Broadcast(eventGraphChanged, map[string]any{"action": "waive", "node_id": id})
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (a *API) handleReopenNode(w http.ResponseWriter, r *http.Request) {
	id, reason, ok := nodeReason(w, r)
	if !ok {
		return
	}
	res, err := a.store.ReopenNode(r.Context(), a.explorationID, id, "web-ui", reason)
	if err != nil {
		nodeError(w, "reopen node", id, err)
		return
	}
	a.Broadcast(eventGraphChanged, map[string]any{"action": "reopen", "node_id": id})
	if len(res.Superseded) > 0 {
		a.Broadcast(eventFindingsChanged, map[string]any{"action": "reopen", "node_id": id})
	}
	writeJSON(w, http.StatusOK, res)
}

type searchResult struct {
	Type     string `json:"type"`
	ID       any    `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	URL      string `json:"url"`
}

func (a *API) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		writeJSON(w, http.StatusOK, map[string]any{"results": []any{}})
		return
	}

	ctx := r.Context()
	assets, _, assetsErr := a.store.ListAssets(ctx, tools.AssetFilter{
		TaskID: a.taskID,
		DSL:    q,
		Limit:  5,
	})
	if errors.Is(assetsErr, tools.ErrFilterTooLarge) {
		writeError(w, http.StatusBadRequest, assetsErr.Error())
		return
	}

	ql := strings.ToLower(q)
	var results []searchResult

	findings, err := a.store.ListFindings(ctx, a.explorationID)
	if err == nil {
		n := 0
		for _, f := range findings {
			if n >= 5 {
				break
			}
			if strings.Contains(strings.ToLower(f.VulnClass), ql) || strings.Contains(strings.ToLower(f.Summary), ql) {
				results = append(results, searchResult{
					Type:     "finding",
					ID:       f.ID,
					Title:    f.VulnClass,
					Subtitle: f.Severity + " — " + truncate(f.Summary, 60),
					URL:      "/findings?id=" + strconv.FormatInt(f.ID, 10),
				})
				n++
			}
		}
	}

	if assetsErr == nil {
		for _, asset := range assets {
			results = append(results, searchResult{
				Type:     "asset",
				ID:       asset.ID,
				Title:    asset.Label,
				Subtitle: asset.Type,
				URL:      "/assets?id=" + strconv.FormatInt(asset.ID, 10),
			})
		}
	}

	nodes, err := a.store.ListNodes(ctx, a.explorationID, "", 0)
	if err == nil {
		n := 0
		for _, nd := range nodes {
			if n >= 5 {
				break
			}
			label, _ := nd.Payload["label"].(string)
			summary, _ := nd.Payload["summary"].(string)
			if strings.Contains(strings.ToLower(label), ql) || strings.Contains(strings.ToLower(summary), ql) {
				subtitle := nd.Kind
				if nd.State != "" {
					subtitle += " — " + nd.State
				}
				results = append(results, searchResult{
					Type:     "node",
					ID:       nd.ID,
					Title:    label,
					Subtitle: subtitle,
					URL:      "/graph?node=" + strconv.FormatInt(nd.ID, 10),
				})
				n++
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "..."
}
