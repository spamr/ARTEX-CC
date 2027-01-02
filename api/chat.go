package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func (a *API) registerChatRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/claude/status", a.handleClaudeStatus)
	mux.HandleFunc("GET /api/conversations", a.handleListConversations)
	mux.HandleFunc("POST /api/conversations", a.handleCreateConversation)
	mux.HandleFunc("DELETE /api/conversations", a.handleDeleteConversations)
	mux.HandleFunc("GET /api/conversations/{id}", a.handleGetConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}", a.handleUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", a.handleDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", a.handleListMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", a.handleSendMessage)
	mux.HandleFunc("GET /api/conversations/{id}/stream", a.handleConversationStream)
	mux.HandleFunc("POST /api/conversations/{id}/stop", a.handleStopConversation)
}

var errAccountLocked = errors.New("the conversation's Claude account cannot change once its session has started; start a new conversation to use another account")

func writeChatError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrConversationNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeError(w, http.StatusInternalServerError, err.Error())
}

// claudeStatus runs claude --version once for all requests that wait for it.
func (a *API) claudeStatus(ctx context.Context) map[string]any {
	asked := time.Now()
	a.claudeVersionMu.Lock()
	defer a.claudeVersionMu.Unlock()
	if a.claudeVersionAt.Before(asked) {
		a.claudeVersion = a.checkClaudeVersion(context.WithoutCancel(ctx))
		a.claudeVersionAt = time.Now()
	}
	return a.claudeVersion
}

func (a *API) checkClaudeVersion(ctx context.Context) map[string]any {
	path, err := exec.LookPath(a.claudeBin)
	if err != nil {
		return map[string]any{"available": false}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return map[string]any{"available": false, "path": path, "error": err.Error()}
	}
	return map[string]any{"available": true, "path": path, "version": strings.TrimSpace(string(out))}
}

func (a *API) handleClaudeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.claudeStatus(r.Context()))
}

func (a *API) handleListConversations(w http.ResponseWriter, r *http.Request) {
	convs, err := a.chat.List()
	if err != nil {
		writeChatError(w, err)
		return
	}
	for i := range convs {
		convs[i].ProcessRunning = a.runner != nil && a.runner.Running(convs[i].ID)
	}
	writeJSON(w, http.StatusOK, convs)
}

func (a *API) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	var req CreateConversationRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	settings := a.llmSettings()
	if req.Model == "" {
		req.Model = settings.DefaultModel
	}
	if req.AccountID == "" {
		req.AccountID = settings.DefaultAccount
	}
	account, err := a.resolveClaudeAccount(req.AccountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.AccountID = account
	c, err := a.chat.Create(req)
	if err != nil {
		writeChatError(w, err)
		return
	}
	a.Broadcast("conversation_created", c)
	writeJSON(w, http.StatusCreated, c)
}

func (a *API) handleGetConversation(w http.ResponseWriter, r *http.Request) {
	c, err := a.chat.Get(r.PathValue("id"))
	if err != nil {
		writeChatError(w, err)
		return
	}
	c.ProcessRunning = a.runner != nil && a.runner.Running(c.ID)
	writeJSON(w, http.StatusOK, c)
}

func (a *API) handleUpdateConversation(w http.ResponseWriter, r *http.Request) {
	var req UpdateConversationRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	id := r.PathValue("id")
	var account string
	if req.AccountID != nil {
		var err error
		if account, err = a.resolveClaudeAccount(*req.AccountID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cur, err := a.chat.Get(id)
		if err != nil {
			writeChatError(w, err)
			return
		}
		if cur.AccountID != account && (cur.SessionID != "" || (a.runner != nil && a.runner.Running(id))) {
			writeError(w, http.StatusConflict, errAccountLocked.Error())
			return
		}
	}
	locked := false
	c, err := a.chat.Update(id, func(c *Conversation) {
		if req.AccountID != nil && c.AccountID != account {
			// claude keeps a session's transcript in the account's config
			// directory, so --resume under another account finds nothing.
			if c.SessionID != "" {
				locked = true
				return
			}
			c.AccountID = account
		}
		if req.Title != nil {
			c.Title = *req.Title
		}
		if req.Model != nil {
			c.Model = *req.Model
		}
		if req.Agent != nil {
			c.Agent = *req.Agent
		}
	})
	if err != nil {
		writeChatError(w, err)
		return
	}
	if locked {
		writeError(w, http.StatusConflict, errAccountLocked.Error())
		return
	}
	a.Broadcast("conversation_updated", c)
	writeJSON(w, http.StatusOK, c)
}

func (a *API) handleDeleteConversation(w http.ResponseWriter, r *http.Request) {
	if err := a.deleteConversation(r.PathValue("id")); err != nil {
		writeChatError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleDeleteConversations(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	for _, id := range req.IDs {
		if err := a.deleteConversation(id); err != nil {
			// A conversation that is already gone is not an error for a bulk
			// delete; skip it and keep removing the rest.
			if errors.Is(err, ErrConversationNotFound) {
				continue
			}
			writeChatError(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteConversation stops any running session, removes the conversation from
// the store, forgets its runner state, and broadcasts the deletion.
func (a *API) deleteConversation(id string) error {
	if _, err := a.chat.Get(id); err != nil {
		return err
	}
	if a.runner != nil {
		a.runner.Stop(id) //nolint:errcheck
	}
	if err := a.chat.Delete(id); err != nil {
		return err
	}
	if a.runner != nil {
		a.runner.Forget(id)
	}
	a.Broadcast("conversation_deleted", map[string]string{"id": id})
	return nil
}

func (a *API) handleListMessages(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.chat.Get(id); err != nil {
		writeChatError(w, err)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	events, err := a.chat.Events(id, after)
	if err != nil {
		writeChatError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (a *API) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req SendMessageRequest
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Message) == "" {
		writeError(w, http.StatusBadRequest, "message is required")
		return
	}
	conv, err := a.chat.Get(id)
	if err != nil {
		writeChatError(w, err)
		return
	}
	if a.runner == nil || !a.runner.Available() {
		writeError(w, http.StatusServiceUnavailable, "claude binary not found")
		return
	}
	rr, _ := a.runner.(*Runner)
	ctx := r.Context()
	if rr != nil {
		stopped, unlock := rr.lockSend(id)
		defer unlock()
		ctx = stopped
		rr.CancelResume(id)
		// An earlier send may have held the lock while the model changed.
		if conv, err = a.chat.Get(id); err != nil {
			writeChatError(w, err)
			return
		}
	}
	if err := a.runner.Start(ctx, id, conv.Model, conv.Agent, conv.SystemPrompt); err != nil {
		if errors.Is(err, ErrRunnerAtCapacity) {
			writeError(w, http.StatusTooManyRequests, err.Error())
			return
		}
		if errors.Is(err, ErrShuttingDown) {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if errors.Is(err, ErrClaudeAccountNotFound) || errors.Is(err, errSendStopped) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeChatError(w, err)
		return
	}
	if rr != nil && ctx.Err() != nil {
		writeError(w, http.StatusConflict, errSendStopped.Error())
		return
	}
	if conv.Title == "New conversation" {
		title := strings.TrimSpace(req.Message)
		if len(title) > 60 {
			title = strings.ToValidUTF8(title[:57], "") + "..."
		}
		if updated, err := a.chat.Update(id, func(c *Conversation) { c.Title = title }); err == nil {
			a.Broadcast("conversation_updated", updated)
		}
	}
	ev, err := a.chat.AppendEvent(id, ChatEvent{Kind: ChatKindUser, Text: req.Message})
	if err != nil {
		writeChatError(w, err)
		return
	}
	if payload, err := json.Marshal(ev); err == nil {
		a.hub.Publish(chatTopic(id), payload)
	}
	if rr != nil {
		held, err := rr.HoldBeforeSend(r.Context(), ctx, id, req.Message)
		if err != nil {
			rr.undelivered(id, err)
			writeChatError(w, err)
			return
		}
		if held {
			writeJSON(w, http.StatusAccepted, ev)
			return
		}
	}
	message := req.Message
	if conv.Status == ChatStatusHeld && conv.HeldMessage != "" {
		// Claude never got it, and the transcript has it before this one.
		message = conv.HeldMessage + "\n\n" + message
		if _, err := a.chat.Update(id, func(c *Conversation) { c.HeldMessage = "" }); err != nil {
			writeChatError(w, err)
			return
		}
	}
	if err := a.runner.Send(id, message); err != nil {
		status := http.StatusInternalServerError
		if rr != nil {
			if ctx.Err() != nil {
				status, err = http.StatusConflict, errSendStopped
			}
			rr.undelivered(id, err)
			if message != req.Message {
				rr.emit(id, ChatEvent{Kind: ChatKindError, IsError: true, Text: heldDroppedNotice(conv.HeldMessage)})
			}
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, ev)
}

func (a *API) handleStopConversation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.chat.Get(id); err != nil {
		writeChatError(w, err)
		return
	}
	if a.runner != nil {
		if err := a.runner.Stop(id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleConversationStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.chat.Get(id); err != nil {
		writeChatError(w, err)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsubscribe := a.hub.Subscribe(chatTopic(id))
	defer unsubscribe()

	w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	var lastSeq int64
	if h := r.Header.Get("Last-Event-ID"); h != "" {
		lastSeq, _ = strconv.ParseInt(h, 10, 64)
		backfill, err := a.chat.Events(id, lastSeq)
		if err != nil {
			return
		}
		for _, ev := range backfill {
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			writeSSEEvent(w, ev.Seq, payload)
			lastSeq = ev.Seq
		}
		flusher.Flush()
	}

	ticker := time.NewTicker(sseKeepaliveEvery)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			var head struct {
				Seq int64 `json:"seq"`
			}
			if json.Unmarshal(msg, &head) != nil || head.Seq <= lastSeq {
				continue
			}
			lastSeq = head.Seq
			writeSSEEvent(w, head.Seq, msg)
			flusher.Flush()
		case <-ticker.C:
			if !a.sessionLive(r) {
				return
			}
			w.Write([]byte(": keepalive\n\n"))
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w http.ResponseWriter, seq int64, payload []byte) {
	w.Write([]byte("id: " + strconv.FormatInt(seq, 10) + "\ndata: "))
	w.Write(payload)
	w.Write([]byte("\n\n"))
}
