package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func (a *API) registerScopeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/scope", a.handleScope)
	mux.HandleFunc("POST /api/scope", a.handleAddScope)
	mux.HandleFunc("POST /api/scope/{table}/{id}/approve", a.handleApproveScope)
	mux.HandleFunc("DELETE /api/scope/{table}/{id}", a.handleDeleteScope)
}

func (a *API) handleScope(w http.ResponseWriter, r *http.Request) {
	if tg, ok := a.store.(taskGetter); ok && a.taskID > 0 {
		task, err := tg.GetTask(a.taskID)
		if err != nil {
			slog.Error("get task", "task_id", a.taskID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if task == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("engagement %d does not exist, so no target is in scope", a.taskID))
			return
		}
	}
	entries, err := a.store.ListScopeEntries(r.Context(), a.taskID)
	if err != nil {
		slog.Error("list scope", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := map[string]any{"entries": entries}
	if a.activeEng != nil {
		if id := a.activeEng(); id != a.taskID {
			eng, err := a.store.GetEngagement(r.Context(), id)
			if err != nil {
				slog.Error("get active engagement", "task_id", id, "err", err)
			} else if eng != nil {
				out["active"] = map[string]any{"id": id, "exploration_id": eng.ExplorationID, "goal": eng.Goal, "served": a.taskID}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleAddScope(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.Kind) == "" || strings.TrimSpace(body.Value) == "" {
		writeError(w, http.StatusBadRequest, "kind and value are required")
		return
	}
	if _, err := a.store.AddTaskScope(r.Context(), a.taskID, strings.TrimSpace(body.Kind), body.Value, body.Reason, "manual"); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.notifyScopeChanged()
	a.Broadcast(eventStoreChanged, map[string]any{"action": "add_scope"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) handleApproveScope(w http.ResponseWriter, r *http.Request) {
	a.changeScope(w, r, "approve_scope", a.store.ApproveScopeEntry)
}

func (a *API) handleDeleteScope(w http.ResponseWriter, r *http.Request) {
	a.changeScope(w, r, "delete_scope", a.store.DeleteScopeEntry)
}

func (a *API) changeScope(w http.ResponseWriter, r *http.Request, action string, change func(ctx context.Context, taskID int64, table string, id int64) error) {
	table := r.PathValue("table")
	id, ok := parseID(r)
	if !ok || (table != "task" && table != "company") {
		writeError(w, http.StatusBadRequest, "invalid scope entry")
		return
	}
	err := change(r.Context(), a.taskID, table, id)
	switch {
	case errors.Is(err, tools.ErrScopeEntryNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		slog.Error(action, "table", table, "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.notifyScopeChanged()
	a.Broadcast(eventStoreChanged, map[string]any{"action": action, "table": table, "id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) notifyScopeChanged() {
	if a.scopeChanged != nil {
		a.scopeChanged()
	}
}
