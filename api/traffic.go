package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func (a *API) registerTrafficRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/traffic", a.handleTraffic)
	mux.HandleFunc("GET /api/traffic/{id}", a.handleTrafficDetail)
	mux.HandleFunc("GET /api/traffic/streams", a.handleTCPStreams)
	mux.HandleFunc("GET /api/traffic/streams/{id}", a.handleTCPStreamDetail)
	mux.HandleFunc("GET /api/traffic/streams/{id}/data", a.handleTCPStreamData)
}

// filterParam is the number a query parameter filters by, or unset without one.
func filterParam(r *http.Request, name string, least, unset int64) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return unset, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < least {
		return 0, fmt.Errorf("%w: %s %q is not a whole number of %d or more", traffic.ErrFilter, name, v, least)
	}
	return n, nil
}

func (a *API) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if a.traffic == nil {
		writeJSON(w, http.StatusOK, map[string]any{"rows": []any{}, "total": 0})
		return
	}
	q := traffic.PageQuery{
		Host:     r.URL.Query().Get("host"),
		Method:   r.URL.Query().Get("method"),
		Query:    r.URL.Query().Get("q"),
		Body:     r.URL.Query().Get("body"),
		Path:     r.URL.Query().Get("path"),
		Status:   r.URL.Query().Get("status"),
		Identity: r.URL.Query().Get("identity"),
		Tag:      r.URL.Query().Get("tag"),
		Sort:     r.URL.Query().Get("sort"),
		Order:    r.URL.Query().Get("order"),
	}
	var err error
	if q.RespMin, err = filterParam(r, "resp_min", 0, -1); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if q.RespMax, err = filterParam(r, "resp_max", 0, -1); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if q.Since, q.Until, err = traffic.ParseTimes(r.URL.Query().Get("since"), r.URL.Query().Get("until")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	page := parseIntParam(r, "page", 0)
	size := parseIntParam(r, "size", 50)
	exchanges, total, err := a.traffic.Page(r.Context(), q, page, size)
	if errors.Is(err, traffic.ErrSearchTooLong) || errors.Is(err, traffic.ErrFilter) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rows":  exchanges,
		"total": total,
	})
}

func (a *API) handleTrafficDetail(w http.ResponseWriter, r *http.Request) {
	if a.traffic == nil {
		writeError(w, http.StatusNotFound, "traffic proxy not enabled")
		return
	}
	id := r.PathValue("id")
	if strings.TrimSpace(id) == "" {
		writeError(w, http.StatusBadRequest, "missing exchange id")
		return
	}
	meta, err := a.traffic.Meta(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "exchange not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	req, resp, err := a.traffic.Get(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "exchange not found")
		return
	}
	head, dec, decoded := a.traffic.DecodedResponse(id)
	if decoded {
		resp = head + "\n" + string(dec)
	}
	writeJSON(w, http.StatusOK, struct {
		traffic.ExchangeMeta
		Request         string `json:"request"`
		Response        string `json:"response"`
		ResponseDecoded bool   `json:"response_decoded,omitempty"`
	}{meta, req, resp, decoded})
}

func (a *API) handleTCPStreams(w http.ResponseWriter, r *http.Request) {
	if a.traffic == nil {
		writeJSON(w, http.StatusOK, map[string]any{"rows": []any{}, "total": 0})
		return
	}
	size := parseIntParam(r, "size", 50)
	if size <= 0 || size > 500 {
		size = 50
	}
	port, err := filterParam(r, "port", 1, 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rows, total, err := a.traffic.ListRawTCPStreams(traffic.RawTCPFilter{
		Host:     r.URL.Query().Get("host"),
		Port:     int(port),
		Identity: r.URL.Query().Get("identity"),
		Tag:      r.URL.Query().Get("tag"),
		Limit:    size,
		Offset:   parseIntParam(r, "page", 0) * size,
	})
	if errors.Is(err, traffic.ErrFilter) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "total": total})
}

// tcpStream answers the request itself and returns nil when there is no such
// stream.
func (a *API) tcpStream(w http.ResponseWriter, r *http.Request) *traffic.RawTCPStream {
	if a.traffic == nil {
		writeError(w, http.StatusNotFound, "traffic proxy not enabled")
		return nil
	}
	s, err := a.traffic.GetRawTCPStream(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return nil
	}
	if s == nil {
		writeError(w, http.StatusNotFound, "TCP stream not found")
	}
	return s
}

func (a *API) handleTCPStreamDetail(w http.ResponseWriter, r *http.Request) {
	s := a.tcpStream(w, r)
	if s == nil {
		return
	}
	var kept [2]int64
	for i, direction := range []string{traffic.RawTCPClientToServer, traffic.RawTCPServerToClient} {
		var err error
		if _, kept[i], err = a.traffic.RawTCPRange(s, direction, 0, 1); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.C2SPreview, s.S2CPreview = nil, nil
	writeJSON(w, http.StatusOK, struct {
		*traffic.RawTCPStream
		C2SKept int64 `json:"c2s_kept"`
		S2CKept int64 `json:"s2c_kept"`
	}{s, kept[0], kept[1]})
}

const maxStreamChunk = 256 << 10

// handleTCPStreamData serves the recorded bytes as they are. They come from the
// target, so a browser must only ever download them.
func (a *API) handleTCPStreamData(w http.ResponseWriter, r *http.Request) {
	s := a.tcpStream(w, r)
	if s == nil {
		return
	}
	direction := r.URL.Query().Get("direction")
	if direction != traffic.RawTCPClientToServer && direction != traffic.RawTCPServerToClient {
		writeError(w, http.StatusBadRequest, "direction must be c2s or s2c")
		return
	}
	limit := parseIntParam(r, "limit", maxStreamChunk)
	if limit <= 0 || limit > maxStreamChunk {
		limit = maxStreamChunk
	}
	data, _, err := a.traffic.RawTCPRange(s, direction, int64(parseIntParam(r, "offset", 0)), int64(limit))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	_, _ = w.Write(data) //nolint:gosec // an attachment, with nosniff on every response
}
