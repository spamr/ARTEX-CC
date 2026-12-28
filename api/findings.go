package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func (a *API) registerFindingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/findings", a.handleFindings)
	mux.HandleFunc("GET /api/findings/{id}", a.handleFindingDetail)
	mux.HandleFunc("POST /api/findings/{id}/dismiss", a.handleDismissFinding)
	mux.HandleFunc("GET /api/callbacks/{id}", a.handleCallbackDetail)
}

type dbQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type findingWithTime struct {
	tools.Finding
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

func (a *API) findingTimestamps(ctx context.Context) map[int64]time.Time {
	q, ok := a.store.(dbQuerier)
	if !ok {
		return nil
	}
	rows, err := q.QueryContext(ctx,
		`SELECT f.id, f.created_at FROM findings f JOIN tasks t ON t.id = f.task_id WHERE t.exploration_id = $1`,
		a.explorationID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	m := map[int64]time.Time{}
	for rows.Next() {
		var id int64
		var ts time.Time
		if rows.Scan(&id, &ts) == nil {
			m[id] = ts
		}
	}
	return m
}

func (a *API) handleFindings(w http.ResponseWriter, r *http.Request) {
	findings, err := a.store.ListFindings(r.Context(), a.explorationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	timestamps := a.findingTimestamps(r.Context())
	if timestamps != nil {
		result := make([]findingWithTime, len(findings))
		for i, f := range findings {
			result[i] = findingWithTime{Finding: f}
			if ts, ok := timestamps[f.ID]; ok {
				result[i].CreatedAt = &ts
			}
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (a *API) handleFindingDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	findings, err := a.store.ListFindings(r.Context(), a.explorationID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, f := range findings {
		if f.ID == id {
			bindings, _ := a.store.ListFindingTraffic(r.Context(), id)
			bound := make([]boundTraffic, len(bindings))
			for i, b := range bindings {
				bound[i] = a.describeBinding(b)
			}
			evidence, _ := a.store.ListFindingEvidence(r.Context(), id)
			result := map[string]any{}
			b, _ := json.Marshal(f)
			json.Unmarshal(b, &result)
			result["traffic_bindings"] = bound
			evidenceIDs := make([]string, 0, len(evidence))
			for _, e := range evidence {
				evidenceIDs = append(evidenceIDs, e.EvidenceID)
			}
			commands, _ := a.store.EvidenceCaptureCommands(r.Context(), evidenceIDs)
			out := make([]map[string]any, 0, len(evidence))
			for _, e := range evidence {
				m := map[string]any{
					"id": e.ID, "finding_id": e.FindingID, "evidence_id": e.EvidenceID,
					"role": e.Role, "position": e.Position,
				}
				if command, ok := commands[e.EvidenceID]; ok {
					m["capture_command"] = command
					if code, ok := a.captureExitCode(r.Context(), e.EvidenceID, command); ok {
						m["capture_exit_code"] = code
					}
				}
				out = append(out, m)
			}
			result["evidence_bindings"] = out
			callbacks, err := a.store.ListFindingOOB(r.Context(), a.taskID, id)
			if err != nil {
				slog.Error("list the callbacks bound to a finding", "finding_id", id, "err", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			if callbacks == nil {
				callbacks = []tools.OOBBinding{}
			}
			result["oob_bindings"] = callbacks
			timestamps := a.findingTimestamps(r.Context())
			if ts, ok := timestamps[f.ID]; ok {
				result["created_at"] = ts
			}
			writeJSON(w, http.StatusOK, result)
			return
		}
	}
	writeError(w, http.StatusNotFound, "finding not found")
}

// handleCallbackDetail returns one out-of-band callback with its headers and
// body. Whoever sent it wrote both.
func (a *API) handleCallbackDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid callback id")
		return
	}
	in, err := a.store.GetOOBInteraction(r.Context(), a.taskID, id)
	if err != nil {
		slog.Error("read an out-of-band callback", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if in == nil {
		writeError(w, http.StatusNotFound, "callback not found")
		return
	}
	body := in.Body
	in.Body = nil
	writeJSON(w, http.StatusOK, map[string]any{
		"interaction":    in,
		"body":           strings.ToValidUTF8(string(body), "\uFFFD"),
		"body_truncated": in.BodySize > int64(len(body)),
	})
}

// boundTraffic is a traffic binding with what the traffic store says about it.
type boundTraffic struct {
	tools.TrafficBinding
	// Missing is set when this data directory does not hold what is bound:
	// it was deleted, or recorded in another one.
	Missing   bool                  `json:"missing,omitempty"`
	TCPStream *traffic.RawTCPStream `json:"tcp_stream,omitempty"`
}

func (a *API) describeBinding(b tools.TrafficBinding) boundTraffic {
	out := boundTraffic{TrafficBinding: b}
	if a.traffic == nil {
		return out
	}
	found, err := a.traffic.Exists(b.SnapshotID)
	if err != nil {
		slog.Warn("bound traffic could not be looked up", "id", b.SnapshotID, "err", err)
		return out
	}
	out.Missing = !found
	if s, err := a.traffic.GetRawTCPStream(b.SnapshotID); err == nil && s != nil {
		s.C2SPreview, s.S2CPreview = nil, nil
		out.TCPStream = s
	}
	return out
}

func (a *API) handleDismissFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	exists, err := a.store.FindingExists(r.Context(), a.taskID, id)
	if err != nil {
		slog.Error("dismiss finding", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	if err := a.store.DismissFinding(r.Context(), a.taskID, id, body.Reason); err != nil {
		slog.Error("dismiss finding", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.Broadcast(eventFindingsChanged, map[string]any{"action": "dismiss", "finding_id": id})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// captureExitCode reads the exit code capture_command_output wrote in an
// evidence file's header for the command it records, so finding detail shows a
// capture that failed. A server without a data directory, or a file the tool
// did not write, reports none rather than 0.
func (a *API) captureExitCode(ctx context.Context, evidenceID, command string) (int, bool) {
	if a.dataDir == "" {
		return 0, false
	}
	rc, err := evidence.NewStore(a.dataDir).Read(ctx, evidenceID)
	if err != nil {
		return 0, false
	}
	defer rc.Close()
	header, err := io.ReadAll(io.LimitReader(rc, tools.CaptureHeaderLimit))
	if err != nil {
		return 0, false
	}
	return tools.CaptureExitCode(string(header), command)
}
