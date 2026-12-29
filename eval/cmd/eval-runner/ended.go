package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

const (
	endCompleted  = "completed"
	endRefusal    = "refusal"
	endMaxTurns   = "max_turns"
	endUsageLimit = "usage_limit"
	endAPIError   = "api_error"
	endError      = "error"
	endExitError  = "exit_error"
	endNoResult   = "no_result"
	endTimeout    = "timeout"
	endKilled     = "killed"
)

const (
	stopRefusal         = "refusal"
	unspecifiedCategory = "unspecified"
)

// RunEnd says how an instance's session ended, from its last turn and its
// process exit. Detail holds the API error, result subtype or exit error
// behind the reason.
type RunEnd struct {
	Reason          string `json:"reason"`
	RefusalCategory string `json:"refusal_category,omitempty"`
	StopReason      string `json:"stop_reason,omitempty"`
	TerminalReason  string `json:"terminal_reason,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// cutShort reports an end the run did not set up itself. The scenario
// timeout and --kill-after are part of the run, so they do not count.
func (e RunEnd) cutShort() bool {
	return e.Reason != endCompleted && e.Reason != endTimeout && e.Reason != endKilled
}

func (e RunEnd) String() string {
	detail := e.Detail
	if e.Reason == endRefusal {
		detail = e.RefusalCategory
	}
	if detail == "" || detail == e.Reason {
		return e.Reason
	}
	return fmt.Sprintf("%s (%s)", e.Reason, detail)
}

// withExit adds what only the process knows. A turn that failed by itself
// stays the reason, since claude then exits non-zero as well.
func (e RunEnd) withExit(ctxErr error, killed bool, exitError string) RunEnd {
	if e.Reason != endCompleted && e.Reason != endNoResult {
		return e
	}
	switch {
	case killed:
		e.Reason = endKilled
	case exitError != "" && errors.Is(ctxErr, context.DeadlineExceeded):
		e.Reason = endTimeout
	case e.Reason == endCompleted && exitError == exec.ErrWaitDelay.Error():
		// claude finished; something it started still held its output open.
	case exitError != "":
		e.Reason, e.Detail = endExitError, exitError
	}
	return e
}

// ModelRefusal is a response the model declined, by the session itself or by
// one of its subagents. Line is the 1-based transcript line.
type ModelRefusal struct {
	Line     int    `json:"line"`
	Category string `json:"category"`
	Subagent bool   `json:"subagent,omitempty"`
}

// turnState follows how the session's current turn stands.
type turnState struct {
	end      RunEnd
	refusals []ModelRefusal
	refused  bool
	messages map[string]bool
}

func newTurnState() *turnState {
	return &turnState{end: RunEnd{Reason: endNoResult}, messages: map[string]bool{}}
}

func (s *turnState) read(n int, l *streamLine) {
	switch l.Type {
	case "system":
		switch {
		case l.Subtype == "model_refusal_no_fallback":
			s.refuse(n, l.RefusalCategory)
		case l.Subtype == "model_refusal_fallback" && !(ModelFallback{Scope: l.Scope}).local():
			s.refused = false
			s.end = RunEnd{Reason: endNoResult}
		}
	case "assistant":
		refused := rawText(l.Message.StopReason) == stopRefusal
		switch {
		case l.ParentToolUseID != nil:
			if refused && (l.Message.ID == "" || !s.messages[l.Message.ID]) {
				s.messages[l.Message.ID] = true
				s.refusals = append(s.refusals, ModelRefusal{Line: n, Category: stopCategory(l.Message.StopDetails), Subagent: true})
			}
		case refused:
			s.refuse(n, stopCategory(l.Message.StopDetails))
		default:
			s.refused = false
			s.end = RunEnd{Reason: endNoResult}
		}
	case "result":
		s.result(n, l)
	}
}

// refuse records a refusal of the session. One refusal can arrive as a
// message, a system event and the turn's result.
func (s *turnState) refuse(n int, category string) {
	if !s.refused {
		s.refused = true
		s.refusals = append(s.refusals, ModelRefusal{Line: n, Category: unspecifiedCategory})
	}
	last := &s.refusals[len(s.refusals)-1]
	if category != "" && category != unspecifiedCategory {
		last.Category = category
	}
	s.end = RunEnd{Reason: endRefusal, RefusalCategory: last.Category}
}

func (s *turnState) result(n int, l *streamLine) {
	end := RunEnd{Reason: endCompleted, StopReason: rawText(l.StopReason), TerminalReason: rawText(l.TerminalReason)}
	if end.StopReason == stopRefusal {
		s.refuse(n, "")
	}
	apiError := cmp.Or(rawText(l.APIError), rawText(l.APIErrorType))
	switch {
	case s.refused:
		end.Reason, end.RefusalCategory = endRefusal, s.end.RefusalCategory
	case l.Subtype == "error_max_turns" || end.TerminalReason == "max_turns":
		end.Reason = endMaxTurns
	case apiError == "usage_limit_reached":
		end.Reason = endUsageLimit
	case apiError != "" || end.TerminalReason == "api_error":
		end.Reason, end.Detail = endAPIError, apiError
	case l.IsError || strings.HasPrefix(l.Subtype, "error") || (end.TerminalReason != "" && end.TerminalReason != "completed"):
		end.Reason, end.Detail = endError, end.TerminalReason
		if end.Detail == "" && l.Subtype != "success" {
			end.Detail = l.Subtype
		}
	}
	s.end, s.refused = end, false
}

func stopCategory(raw json.RawMessage) string {
	var d struct {
		Category json.RawMessage `json:"category"`
	}
	_ = json.Unmarshal(raw, &d)
	return cmp.Or(rawText(d.Category), unspecifiedCategory)
}

func rawText(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// runWatch warns as soon as claude's stream-json output reports a safeguard
// model fallback, a refusal or a turn cut short, so whoever watches a long
// run sees it then rather than in the scorecard.
type runWatch struct {
	instance int
	partial  []byte
	turn     *turnState
	lines    int
}

func newRunWatch(instance int) *runWatch {
	return &runWatch{instance: instance, turn: newTurnState()}
}

func (w *runWatch) Write(p []byte) (int, error) {
	data := append(w.partial, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		w.check(data[:i])
		data = data[i+1:]
	}
	w.partial = append(w.partial[:0], data...)
	return len(p), nil
}

func (w *runWatch) check(line []byte) {
	w.lines++
	var l streamLine
	if json.Unmarshal(line, &l) != nil {
		return
	}
	if l.Type == "system" && l.Subtype == "model_refusal_fallback" {
		msg := "safeguards moved the instance to another model"
		if (ModelFallback{Scope: l.Scope}).local() {
			msg = "safeguards had another model answer a subagent or side request; the instance stays on its model"
		}
		slog.Warn(msg, "instance", w.instance,
			"from", l.OriginalModel, "to", l.FallbackModel, "category", l.RefusalCategory, "scope", l.Scope)
	}
	before := len(w.turn.refusals)
	w.turn.read(w.lines, &l)
	if len(w.turn.refusals) > before {
		r := w.turn.refusals[before]
		slog.Warn("the model refused a request of the instance", "instance", w.instance, "category", r.Category, "subagent", r.Subagent)
	}
	if end := w.turn.end; l.Type == "result" && end.cutShort() && end.Reason != endRefusal {
		slog.Warn("the instance's turn was cut short", "instance", w.instance, "end", end.String())
	}
}
