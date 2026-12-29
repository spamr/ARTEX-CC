package main

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	lineInit    = `{"type":"system","subtype":"init","model":"claude-opus-5-5","session_id":"s"}`
	lineLead    = `{"type":"assistant","message":{"id":"m1","model":"claude-opus-5-5","stop_reason":null,"content":[{"type":"text","text":"x"}]},"parent_tool_use_id":null}`
	lineRefused = `{"type":"assistant","message":{"id":"m2","model":"<synthetic>","stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber"},"content":[{"type":"text","text":"API Error"}]},"parent_tool_use_id":null}`
	lineNoFall  = `{"type":"system","subtype":"model_refusal_no_fallback","original_model":"claude-opus-5-5","api_refusal_category":"cyber","content":""}`
	lineRefusal = `{"type":"result","subtype":"success","is_error":true,"stop_reason":"refusal","terminal_reason":"api_error"}`
	lineSubRef  = `{"type":"assistant","message":{"id":"m3","model":"claude-opus-5-5","stop_reason":"refusal","stop_details":null,"content":[]},"parent_tool_use_id":"toolu_1"}`
	lineDone    = `{"type":"result","subtype":"success","is_error":false,"stop_reason":"end_turn","terminal_reason":"completed"}`
	lineLimit   = `{"type":"result","subtype":"success","is_error":true,"stop_reason":"stop_sequence","terminal_reason":"api_error","api_error_status":429,"api_error_type":"rate_limit_error","api_error":"usage_limit_reached"}`
	lineTurns   = `{"type":"result","subtype":"error_max_turns","is_error":false,"stop_reason":"tool_use","terminal_reason":"max_turns"}`
	lineFellBk  = `{"type":"system","subtype":"model_refusal_fallback","scope":"session","original_model":"claude-opus-5-5","fallback_model":"claude-opus-4-8","api_refusal_category":"cyber"}`
	lineBadAPI  = `{"type":"result","subtype":"success","is_error":true,"terminal_reason":"api_error","api_error":{"kind":"x"},"api_error_type":"overloaded_error"}`
)

func TestRunEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lines    []string
		want     string
		cut      bool
		refusals []ModelRefusal
	}{
		{"completed", []string{lineInit, lineLead, lineDone}, "completed", false, nil},
		{"old transcript without reasons", []string{lineLead, `{"type":"result","subtype":"success","is_error":false}`}, "completed", false, nil},
		{"refusal told three ways", []string{lineInit, lineLead, lineRefused, lineNoFall, lineRefusal}, "refusal (cyber)", true, []ModelRefusal{{Line: 3, Category: "cyber"}}},
		{"refusal in the result only", []string{lineLead, lineRefusal}, "refusal (unspecified)", true, []ModelRefusal{{Line: 2, Category: "unspecified"}}},
		{"refusal without a result", []string{lineLead, lineNoFall}, "refusal (cyber)", true, []ModelRefusal{{Line: 2, Category: "cyber"}}},
		{"new category", []string{strings.ReplaceAll(lineRefused, "cyber", "other_new"), lineRefusal}, "refusal (other_new)", true, []ModelRefusal{{Line: 1, Category: "other_new"}}},
		{"refusal, then another turn", []string{lineRefused, lineRefusal, lineLead, lineDone}, "completed", false, []ModelRefusal{{Line: 1, Category: "cyber"}}},
		{"refusal answered by the fallback", []string{lineRefused, lineFellBk, lineLead, lineDone}, "completed", false, []ModelRefusal{{Line: 1, Category: "cyber"}}},
		{"subagent refused", []string{lineLead, lineSubRef, lineSubRef, lineLead, lineDone}, "completed", false, []ModelRefusal{{Line: 2, Category: "unspecified", Subagent: true}}},
		{"max turns", []string{lineLead, lineTurns}, "max_turns", true, nil},
		{"usage limit", []string{lineLead, lineLimit}, "usage_limit", true, nil},
		{"API error of an unexpected shape", []string{lineLead, lineBadAPI}, "api_error (overloaded_error)", true, nil},
		{"budget", []string{lineLead, `{"type":"result","subtype":"error_max_budget_usd","is_error":true}`}, "error (error_max_budget_usd)", true, nil},
		{"stopped in a later turn", []string{lineLead, lineDone, lineLead}, "no_result", true, nil},
		{"empty", nil, "no_result", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := parseLines(t, tc.lines...)
			if tr.End.String() != tc.want || tr.End.cutShort() != tc.cut {
				t.Errorf("end %q cut short %t, want %q %t", tr.End, tr.End.cutShort(), tc.want, tc.cut)
			}
			if !slices.Equal(tr.Refusals, tc.refusals) {
				t.Errorf("refusals %+v, want %+v", tr.Refusals, tc.refusals)
			}
		})
	}
}

func TestRunEndWithExit(t *testing.T) {
	completed, none := RunEnd{Reason: endCompleted}, RunEnd{Reason: endNoResult}
	refused := RunEnd{Reason: endRefusal, RefusalCategory: "cyber"}
	for _, tc := range []struct {
		end    RunEnd
		ctxErr error
		killed bool
		exit   string
		want   string
		cut    bool
	}{
		{completed, nil, false, "", "completed", false},
		{completed, nil, false, exec.ErrWaitDelay.Error(), "completed", false},
		{completed, nil, false, "exit status 1", "exit_error (exit status 1)", true},
		{none, nil, false, "exit status 1", "exit_error (exit status 1)", true},
		{none, nil, false, "", "no_result", true},
		{none, nil, true, "signal: killed", "killed", false},
		{none, context.DeadlineExceeded, false, "signal: killed", "timeout", false},
		{completed, context.DeadlineExceeded, false, "", "completed", false},
		{refused, nil, false, "exit status 1", "refusal (cyber)", true},
		{refused, context.DeadlineExceeded, false, "signal: killed", "refusal (cyber)", true},
	} {
		got := tc.end.withExit(tc.ctxErr, tc.killed, tc.exit)
		if got.String() != tc.want || got.cutShort() != tc.cut {
			t.Errorf("%s exit %q killed %t ctx %v: %q cut short %t, want %q %t", tc.end, tc.exit, tc.killed, tc.ctxErr, got, got.cutShort(), tc.want, tc.cut)
		}
	}
}

func TestCutShortSummary(t *testing.T) {
	refused := parseLines(t, lineInit, lineLead, lineRefused, lineNoFall, lineRefusal)
	clean := parseLines(t, lineInit, lineLead, lineSubRef, lineDone)
	clean.Instance = 2
	c := scoreCoordination(CoordinationInput{Transcripts: []*Transcript{refused, clean}, Model: "claude-opus-5-5"})
	if !slices.Equal(c.CutShort, []int{1}) || c.ModelMismatches != 0 {
		t.Fatalf("cut short %v, mismatches %d", c.CutShort, c.ModelMismatches)
	}
	s := c.Summary()
	for _, line := range []string{
		"Runs cut short: 1 of 2 (FAIL)\n",
		"  instance 1: refusal (cyber)\n    refusal at line 3 (cyber)\n",
		"  instance 2: completed\n    refusal at line 3 (unspecified, by a subagent)\n",
		"do not read them as a full run of the requested model",
	} {
		if !strings.Contains(s, line) {
			t.Errorf("summary lacks %q:\n%s", line, s)
		}
	}
	c = scoreCoordination(CoordinationInput{Transcripts: []*Transcript{clean}, Model: "claude-opus-5-5"})
	if s := c.Summary(); !strings.Contains(s, "Runs cut short: 0 of 1 (pass)\n") || strings.Contains(s, "full run") {
		t.Errorf("clean run:\n%s", s)
	}
}

func captureLogs(t *testing.T) *strings.Builder {
	t.Helper()
	logs := &strings.Builder{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return logs
}

func TestRunWatchWarnsLive(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  []string
	}{
		{"completed", []string{lineInit, lineLead, lineDone}, nil},
		{"refusal", []string{lineLead, lineRefused, lineNoFall, lineRefusal}, []string{"the model refused", "category=cyber"}},
		{"subagent refusal", []string{lineLead, lineSubRef, lineDone}, []string{"the model refused", "subagent=true"}},
		{"usage limit", []string{lineLead, lineLimit}, []string{"cut short", "end=usage_limit"}},
		{"max turns", []string{lineLead, lineTurns}, []string{"cut short", "end=max_turns"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			if _, err := newRunWatch(2).Write([]byte(strings.Join(tc.lines, "\n") + "\n")); err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(logs.String(), "level=WARN"); got != min(len(tc.want), 1) {
				t.Errorf("%d warnings:\n%s", got, logs)
			}
			for _, w := range tc.want {
				if !strings.Contains(logs.String(), w) {
					t.Errorf("no %q in:\n%s", w, logs)
				}
			}
		})
	}
}

func TestInstanceRecordsHowItEnded(t *testing.T) {
	t.Setenv(fakeEnv, "1")
	run := func(t *testing.T, timeout time.Duration, lines ...string) (InstanceRun, string) {
		logs := captureLogs(t)
		t.Setenv(fakeStreamEnv, strings.Join(lines, "\n")+"\n")
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		rc := runConfig{claudeBin: os.Args[0], dataDir: dir, transcriptsDir: filepath.Join(dir, "transcripts"), instances: 1}
		if err := os.MkdirAll(rc.transcriptsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		r := runInstance(ctx, rc, Scenario{}, "mcp.json", 1, timeout)
		return r, logs.String()
	}
	r, logs := run(t, time.Minute, lineInit, lineLead, lineRefused, lineRefusal)
	if r.Ended.String() != "refusal (cyber)" || r.ExitError != "exit status 1" || len(r.Refusals) != 1 {
		t.Errorf("refused run: %+v", r)
	}
	if !strings.Contains(logs, "instance was cut short") {
		t.Errorf("no warning at the end:\n%s", logs)
	}
	if r, logs := run(t, time.Minute, lineInit, lineLead, lineDone); r.Ended.Reason != endCompleted || strings.Contains(logs, "level=WARN") {
		t.Errorf("clean run: %+v\n%s", r, logs)
	}
	t.Setenv(fakeHangEnv, "1")
	if r, logs := run(t, 2*time.Second, lineInit, lineLead); r.Ended.Reason != endTimeout || strings.Contains(logs, "cut short") {
		t.Errorf("timed out run: %+v\n%s", r, logs)
	}
}

func TestLoadTranscriptsKeepsHowTheRunEnded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(path, []byte(`{"type":"system","subtype":"init"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts, _, err := loadTranscripts([]InstanceRun{{Instance: 1, Transcript: path, Ended: RunEnd{Reason: endKilled}}})
	if err != nil {
		t.Fatal(err)
	}
	if ts[0].End.Reason != endKilled {
		t.Errorf("End.Reason = %q, want %q", ts[0].End.Reason, endKilled)
	}
}
