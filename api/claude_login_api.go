package api

import (
	"context"
	"errors"
	"net/http"
	"time"
)

const (
	ClaudeLoginLocal       = "local"
	ClaudeLoginSidecar     = "sidecar"
	ClaudeLoginUnavailable = "unavailable"

	// ClaudeLoginUnsupported: the platform cannot run the BROWSER script.
	ClaudeLoginUnsupported = "unsupported"
)

var errClaudeLoginUnavailable = errors.New("signing in from the web UI is not available on this server; use artex-cc claude-account add")

type claudeLoginInfo struct {
	Mode   string            `json:"mode"`
	Reason string            `json:"reason,omitempty"`
	Error  string            `json:"error,omitempty"`
	Login  ClaudeLoginStatus `json:"login"`
}

func (a *API) handleClaudeLoginStatus(w http.ResponseWriter, r *http.Request) {
	if a.logins == nil {
		writeJSON(w, http.StatusOK, claudeLoginInfo{Mode: ClaudeLoginUnavailable, Reason: a.loginUnavailable})
		return
	}
	info := claudeLoginInfo{Mode: a.loginMode}
	st, err := a.logins.Status(r.Context())
	if err != nil {
		info.Error = err.Error()
	}
	info.Login = st
	writeJSON(w, http.StatusOK, info)
}

func (a *API) handleStartClaudeLogin(w http.ResponseWriter, r *http.Request) {
	if a.logins == nil {
		writeError(w, http.StatusServiceUnavailable, errClaudeLoginUnavailable.Error())
		return
	}
	var req ClaudeLoginRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	start := time.Now()
	st, err := a.logins.Start(r.Context(), req)
	if err == nil && st.Active() {
		a.loginAudit.started(st, req.Method)
		go a.loginAudit.watchCompletion(context.WithoutCancel(r.Context()), a.logins, st.ID, req.Method, start)
	}
	writeClaudeLogin(w, http.StatusCreated, st, err)
}

func (a *API) handleCancelClaudeLogin(w http.ResponseWriter, r *http.Request) {
	if a.logins == nil {
		writeError(w, http.StatusServiceUnavailable, errClaudeLoginUnavailable.Error())
		return
	}
	st, err := a.logins.Cancel(r.Context(), r.PathValue("id"))
	writeClaudeLogin(w, http.StatusOK, st, err)
}
