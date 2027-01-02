package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// newResumeHarness is a wrap-up harness with automatic resume on, a store on
// the fake clock and conversations that end their turns when told to.
func newResumeHarness(t *testing.T) *wrapupHarness {
	t.Helper()
	h := newWrapupHarness(t)
	h.store.wrapupClock = h.clock.Now
	h.set(func(s *WrapupSettings) { s.Resume = true })
	return h
}

func (h *wrapupHarness) feed(id string, lines ...string) {
	h.r.mu.Lock()
	rc := h.r.processes[id]
	h.r.mu.Unlock()
	for _, l := range lines {
		h.r.handleLine(id, rc, []byte(l))
	}
}

// tick lets time pass and runs the runner's periodic check.
func (h *wrapupHarness) tick(d time.Duration) {
	h.clock.Advance(d)
	h.r.checkWrapup(context.Background())
}

func (h *wrapupHarness) resumes() int { return h.linesContaining("The usage limit has reset") }

func (h *wrapupHarness) notices(t *testing.T, id, text string) int {
	t.Helper()
	evs, err := h.chat.Events(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range evs {
		if e.Kind == ChatKindNotice && strings.Contains(e.Text, text) {
			n++
		}
	}
	return n
}

func (h *wrapupHarness) signal(t *testing.T, sig tools.WrapupSignal) {
	t.Helper()
	if _, err := tools.SignalWrapup(context.Background(), h.store, 1, sig); err != nil {
		t.Fatal(err)
	}
}

// windDown starts a conversation, has the five-hour window tell it to wrap up
// and lets it end its turn. The window resets in an hour.
func (h *wrapupHarness) windDown(t *testing.T) string {
	t.Helper()
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") > 0 })
	h.feed(id, cleanLine)
	return id
}

func TestAWindDownIsResumedAfterTheReset(t *testing.T) {
	h := newResumeHarness(t)
	id := h.windDown(t)
	if s := h.status(t, id); s != ChatStatusLimited {
		t.Fatalf("status after the wind-down = %s", s)
	}
	if n := h.notices(t, id, "ARTEX resumes this conversation once the limit has reset"); n != 1 {
		t.Errorf("%d notices of the resume, want 1", n)
	}
	h.tick(59 * time.Minute)
	h.tick(90 * time.Second)
	settle()
	if h.resumes() != 0 {
		t.Fatal("resumed before a minute after the reset")
	}
	h.tick(time.Minute)
	waitFor(t, func() bool { return h.resumes() == 1 })
	h.tick(time.Minute)
	h.tick(24 * time.Hour)
	settle()
	if n := h.resumes(); n != 1 {
		t.Errorf("resumed %d times", n)
	}
	if n := h.linesContaining(`"go"`); n != 1 {
		t.Errorf("the first message was sent %d times", n)
	}
	h.feed(id, cleanLine)
	if s := h.status(t, id); s != ChatStatusIdle {
		t.Errorf("status after the resumed turn = %s, want idle for good", s)
	}
}

func TestAWindDownInItsOwnTurnIsResumedOnce(t *testing.T) {
	h := newResumeHarness(t)
	id := h.windDown(t)
	// The wrap-up message was queued, so claude answers it in a second turn.
	h.feed(id, initLine)
	if s := h.status(t, id); s != ChatStatusRunning {
		t.Fatalf("status during the second turn = %s", s)
	}
	h.tick(62 * time.Minute)
	settle()
	if h.resumes() != 0 {
		t.Fatal("resumed during a turn")
	}
	h.feed(id, cleanLine)
	if s := h.status(t, id); s != ChatStatusLimited {
		t.Fatalf("a wind-down that ended just after the reset left it %s", s)
	}
	h.tick(time.Second)
	waitFor(t, func() bool { return h.resumes() == 1 })
}

func TestNoResumeAfterAWindDown(t *testing.T) {
	stop := func(level string) tools.WrapupSignal {
		return tools.WrapupSignal{Level: level, Reason: "enough", Window: tools.WindowManual, Source: "web-ui"}
	}
	for name, tc := range map[string]struct {
		before func(t *testing.T, h *wrapupHarness)
		// after runs once the conversation has ended its turn.
		after func(t *testing.T, h *wrapupHarness, id string)
	}{
		"resume off when it ends": {before: func(_ *testing.T, h *wrapupHarness) {
			h.set(func(s *WrapupSettings) { s.Resume = false })
		}, after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.set(func(s *WrapupSettings) { s.Resume = true })
		}},
		"resume turned off later": {after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.set(func(s *WrapupSettings) { s.Resume = false })
		}},
		"operator stop": {after: func(t *testing.T, h *wrapupHarness, id string) {
			if err := h.r.Stop(id); err != nil {
				t.Fatal(err)
			}
		}},
		"operator wrap-up before": {before: func(t *testing.T, h *wrapupHarness) { h.signal(t, stop(tools.WrapupSoft)) }},
		"operator wrap-up after": {after: func(t *testing.T, h *wrapupHarness, _ string) {
			h.signal(t, stop(tools.WrapupSoft))
		}},
		"operator wrap-up after, then cleared": {after: func(t *testing.T, h *wrapupHarness, _ string) {
			h.signal(t, stop(tools.WrapupSoft))
			h.tick(time.Second)
			h.signal(t, stop(tools.WrapupNone))
		}},
		"agent wrap-up": {after: func(t *testing.T, h *wrapupHarness, _ string) {
			h.signal(t, tools.WrapupSignal{Level: tools.WrapupSoft, Reason: "done", Window: tools.WindowManual, Source: "agent", ByAgent: true})
		}},
		"operator chose to wrap up": {after: func(t *testing.T, h *wrapupHarness, _ string) {
			if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, ""); err != nil {
				t.Fatal(err)
			}
		}},
		"budget used up": {after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.set(func(s *WrapupSettings) { s.BudgetUSD = 1 })
			h.r.wrapup.mu.Lock()
			h.r.wrapup.spend, h.r.wrapup.spendRead, h.r.wrapup.spendAt = 2, true, h.clock.Now()
			h.r.wrapup.mu.Unlock()
			h.tick(time.Second)
			h.set(func(s *WrapupSettings) { s.BudgetUSD = 0 })
			h.tick(time.Second)
		}},
		"weekly window over its threshold": {after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.r.wrapupRateLimit("", weekly(0.97, h.clock.Now().Add(72*time.Hour)))
		}},
		"the reset moved": {after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(5*time.Hour)))
		}},
		"restart of serve": {after: func(_ *testing.T, h *wrapupHarness, _ string) {
			h.restart()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			if tc.before != nil {
				tc.before(t, h)
			}
			id := h.windDown(t)
			if tc.after != nil {
				tc.after(t, h, id)
			}
			h.tick(time.Second)
			h.tick(62 * time.Minute)
			h.tick(time.Minute)
			settle()
			if n := h.resumes(); n != 0 {
				t.Errorf("resumed %d times", n)
			}
		})
	}
}

func TestNoResumeWhenTheTurnEndsOtherwise(t *testing.T) {
	for name, lines := range map[string][]string{
		"refused":                    {refusalLine, refusedLine},
		"wound down, then refused":   {cleanLine, initLine, refusalLine, refusedLine},
		"refused, then a clean turn": {refusalLine, refusedLine, initLine, cleanLine},
		"max turns":                  {maxTurnsLine},
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			id := h.startBusy(t)
			h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
			h.feed(id, lines...)
			if s := h.status(t, id); s != ChatStatusIdle {
				t.Errorf("status = %s", s)
			}
			h.tick(62 * time.Minute)
			settle()
			if n := h.resumes(); n != 0 {
				t.Errorf("resumed %d times", n)
			}
		})
	}
	t.Run("long after the reset", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		h.tick(2 * time.Hour)
		h.feed(id, cleanLine)
		if s := h.status(t, id); s != ChatStatusIdle {
			t.Errorf("status = %s", s)
		}
	})
	t.Run("the operator cleared the wrap-up", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		h.signal(t, tools.WrapupSignal{Level: tools.WrapupNone, Window: tools.WindowManual, Source: "web-ui"})
		h.feed(id, cleanLine)
		h.tick(62 * time.Minute)
		settle()
		if s := h.status(t, id); s != ChatStatusIdle || h.resumes() != 0 {
			t.Errorf("status = %s, resumed %d times", s, h.resumes())
		}
	})
	t.Run("the operator cleared it, and the turn ends after the reset", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		h.signal(t, tools.WrapupSignal{Level: tools.WrapupNone, Window: tools.WindowManual, Source: "web-ui"})
		h.tick(61 * time.Minute)
		h.feed(id, cleanLine)
		if s := h.status(t, id); s != ChatStatusIdle {
			t.Errorf("status = %s", s)
		}
	})
	t.Run("the operator asked for a wrap-up just before", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		until := h.clock.Now().Add(2 * time.Hour)
		h.signal(t, tools.WrapupSignal{Level: tools.WrapupSoft, Reason: "enough", Window: tools.WindowManual, Source: "web-ui", ResetsAt: &until})
		h.feed(id, cleanLine)
		if s := h.status(t, id); s != ChatStatusIdle {
			t.Errorf("status = %s", s)
		}
	})
	t.Run("the wrap-up state cannot be read", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		h.store.wrapupMu.Lock()
		h.store.wrapupErr = errors.New("db down")
		h.store.wrapupMu.Unlock()
		h.feed(id, cleanLine)
		if s := h.status(t, id); s != ChatStatusIdle {
			t.Errorf("status = %s", s)
		}
	})
	t.Run("the operator wrote during the turn", func(t *testing.T) {
		h := newResumeHarness(t)
		id := h.startBusy(t)
		h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
		h.r.CancelResume(id)
		h.feed(id, cleanLine)
		if s := h.status(t, id); s != ChatStatusIdle {
			t.Errorf("status = %s", s)
		}
	})
}

func TestAMovedResetMovesTheResume(t *testing.T) {
	h := newResumeHarness(t)
	id := h.windDown(t)
	later := h.clock.Now().Add(3 * time.Hour)
	h.r.wrapupRateLimit("", fiveHour(0.9, later))
	h.tick(time.Second)
	h.r.wrapup.mu.Lock()
	at := h.r.wrapup.resumeAt[id]
	h.r.wrapup.mu.Unlock()
	if at.Unix() != later.Unix() {
		t.Fatalf("resume at %v, want %v", at, later)
	}
	h.tick(3 * time.Hour)
	settle()
	if h.resumes() != 0 {
		t.Error("resumed within a minute of the moved reset")
	}
	h.tick(time.Minute)
	waitFor(t, func() bool { return h.resumes() == 1 })
}

func TestSeveralWindDownsResumeWithinTheLimit(t *testing.T) {
	h := newResumeHarness(t)
	ids := []string{h.startBusy(t), h.startBusy(t), h.startBusy(t)}
	h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
	for _, id := range ids {
		h.feed(id, cleanLine)
		h.r.stopProcess(id)
	}
	h.r.SetSettings(func() LLMSettings {
		s := defaultLLMSettings()
		s.MaxConversations = 2
		s.Resume = true
		return s
	})
	h.tick(61*time.Minute + time.Second)
	waitFor(t, func() bool { return h.resumes() == 2 })
	settle()
	running, limited := 0, ""
	for _, id := range ids {
		if h.status(t, id) == ChatStatusLimited {
			limited = id
		} else {
			running++
			h.r.stopProcess(id)
		}
	}
	if running != 2 || limited == "" {
		t.Fatalf("%d resumed, limited %q; want two resumed and one waiting for a place", running, limited)
	}
	h.tick(2 * time.Minute)
	waitFor(t, func() bool { return h.resumes() == 3 })
}

// held holds a message sent while the five-hour window, which resets in an
// hour, is over its threshold, or with no text a session that started then.
func (h *wrapupHarness) held(t *testing.T, text string) string {
	t.Helper()
	reading := fiveHour(0.9, h.clock.Now().Add(time.Hour))
	if text == "" {
		id := h.startBusy(t)
		h.r.wrapupRateLimit(id, reading)
		waitFor(t, func() bool { return holdEvent(t, h.chat, id) != nil })
		return id
	}
	h.r.wrapupRateLimit("", reading)
	conv, err := h.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if held, err := h.r.HoldBeforeSend(context.Background(), context.Background(), conv.ID, text); !held {
		t.Fatal("not held", err)
	}
	return conv.ID
}

func TestAHeldConversationGoesOnAfterTheReset(t *testing.T) {
	for text, want := range map[string]string{"": "The usage limit has reset", "scan 10.0.20.0/24": "scan 10.0.20.0/24"} {
		for _, restart := range []bool{false, true} {
			h := newResumeHarness(t)
			id := h.held(t, text)
			if restart {
				h.restart()
			}
			h.tick(60*time.Minute + 30*time.Second)
			settle()
			if h.status(t, id) != ChatStatusHeld {
				t.Fatal("went on within a minute of the reset")
			}
			h.tick(time.Minute)
			waitFor(t, func() bool { return h.linesContaining(want) == 1 })
			h.tick(time.Minute)
			h.feed(id, cleanLine)
			h.tick(time.Hour)
			settle()
			c, _ := h.chat.Get(id)
			if n := h.linesContaining(want); n != 1 || c.Status != ChatStatusIdle || c.HeldMessage != "" {
				t.Errorf("%q, restart %v: sent %d times, status %s, still holds %q", text, restart, n, c.Status, c.HeldMessage)
			}
			if want := min(len(text), 1); h.notices(t, id, "ARTEX sends the message on hold") != want {
				t.Errorf("%q: the transcript does not say who sent the message", text)
			}
			if text != "" && h.resumes() != 0 {
				t.Error("sent the resume message as well as the held one")
			}
		}
	}
}

func TestAHeldConversationWithoutResumeSaysTheLimitReset(t *testing.T) {
	h := newResumeHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = false })
	id := h.held(t, "scan 10.0.20.0/24")
	h.tick(30 * time.Minute)
	if h.notices(t, id, heldResetNotice) != 0 {
		t.Fatal("said the limit has reset before it did")
	}
	h.tick(32 * time.Minute)
	h.tick(time.Minute)
	h.restart()
	h.tick(time.Minute)
	if n := h.notices(t, id, heldResetNotice); n != 1 {
		t.Errorf("said %d times that the limit has reset, want once, also after a restart", n)
	}
	settle()
	if c, _ := h.chat.Get(id); c.Status != ChatStatusHeld || h.linesContaining("scan") != 0 {
		t.Fatalf("status = %s, sent %d messages", c.Status, h.linesContaining("scan"))
	}
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("scan 10.0.20.0/24") == 1 })
}

func TestAHeldConversationStaysHeldOrStopped(t *testing.T) {
	for name, tc := range map[string]struct {
		act    func(t *testing.T, h *wrapupHarness, id string)
		status string
	}{
		"weekly window over its threshold": {func(_ *testing.T, h *wrapupHarness, _ string) {
			h.r.wrapupRateLimit("", weekly(0.97, h.clock.Now().Add(72*time.Hour)))
		}, ChatStatusHeld},
		"the reset moved": {func(_ *testing.T, h *wrapupHarness, _ string) {
			h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(5*time.Hour)))
		}, ChatStatusHeld},
		"operator wrap-up": {func(t *testing.T, h *wrapupHarness, _ string) {
			h.signal(t, tools.WrapupSignal{Level: tools.WrapupSoft, Reason: "enough", Window: tools.WindowManual, Source: "web-ui"})
		}, ChatStatusHeld},
		"operator stop": {func(t *testing.T, h *wrapupHarness, id string) {
			if err := h.r.Stop(id); err != nil {
				t.Fatal(err)
			}
		}, ChatStatusIdle},
		"deleted": {func(t *testing.T, h *wrapupHarness, id string) {
			if err := h.chat.Delete(id); err != nil {
				t.Fatal(err)
			}
		}, ""},
		"held for the budget": {func(t *testing.T, h *wrapupHarness, id string) {
			reset := h.clock.Now().Add(time.Hour)
			h.r.markHeld(context.Background(), id, tools.WrapupRow{Window: tools.WindowBudget, Level: tools.WrapupHard, Reason: "spent", ResetsAt: &reset}, nil, nil)
		}, ChatStatusHeld},
		"no reset time": {func(t *testing.T, h *wrapupHarness, id string) {
			h.r.markHeld(context.Background(), id, tools.WrapupRow{Window: tools.WindowFiveHour, Level: tools.WrapupHard, Reason: "near"}, nil, nil)
		}, ChatStatusHeld},
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			id := h.held(t, "scan 10.0.20.0/24")
			tc.act(t, h, id)
			h.tick(time.Second)
			h.tick(62 * time.Minute)
			settle()
			if n := h.linesContaining("scan"); n != 0 || h.resumes() != 0 {
				t.Errorf("sent the held message %d times, resumed %d times", n, h.resumes())
			}
			if tc.status != "" && h.status(t, id) != tc.status {
				t.Errorf("status = %s, want %s", h.status(t, id), tc.status)
			}
		})
	}
}

func TestSeveralHeldConversationsGoOnWithinTheLimit(t *testing.T) {
	h := newResumeHarness(t)
	var ids []string
	for range 3 {
		ids = append(ids, h.held(t, "scan 10.0.20.0/24"))
	}
	h.r.SetSettings(func() LLMSettings {
		s := defaultLLMSettings()
		s.MaxConversations = 2
		s.Resume = true
		return s
	})
	h.tick(61*time.Minute + time.Second)
	waitFor(t, func() bool { return h.linesContaining("scan") == 2 })
	settle()
	held := 0
	for _, id := range ids {
		c, _ := h.chat.Get(id)
		if c.Status == ChatStatusHeld && c.HeldMessage != "" {
			held++
		} else {
			h.r.stopProcess(id)
		}
	}
	if held != 1 {
		t.Fatalf("%d conversations still hold their message, want the one without a place", held)
	}
	h.tick(2 * time.Minute)
	waitFor(t, func() bool { return h.linesContaining("scan") == 3 })
}

// storedHold writes a held conversation the way an earlier version left it.
func (h *wrapupHarness) storedHold(t *testing.T, held, reset time.Time) string {
	t.Helper()
	id := uuid.NewString()
	dir := filepath.Join(h.chat.files.root, "conversations", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	at, resets := held.UTC().Format(time.RFC3339), reset.UTC().Format(time.RFC3339)
	for name, text := range map[string]string{
		"meta.json": `{"id":"` + id + `","title":"old","status":"held","held_message":"scan 10.0.20.0/24","created_at":"` + at + `","updated_at":"` + at + `"}`,
		"events.jsonl": `{"seq":1,"kind":"user","text":"scan 10.0.20.0/24","time":"` + at + `"}` + "\n" +
			`{"seq":2,"kind":"wrapup_hold","text":"Paused","wrapup":{"level":"soft","window":"five_hour","reason":"near","utilization":0.9,"resets_at":"` + resets + `"},"time":"` + at + `"}` + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestOldHeldConversationsWaitForTheOperator(t *testing.T) {
	h := newResumeHarness(t)
	now := h.clock.Now()
	ancient := h.storedHold(t, now.Add(-60*24*time.Hour), now.Add(-60*24*time.Hour+time.Hour))
	yesterday := h.storedHold(t, now.Add(-26*time.Hour), now.Add(-autoResumeMax))
	recent := h.storedHold(t, now.Add(-24*time.Hour), now.Add(-autoResumeMax+time.Minute))
	h.tick(0)
	waitFor(t, func() bool { return h.linesContaining("scan") == 1 })
	h.tick(time.Minute)
	if s := h.status(t, recent); s != ChatStatusRunning {
		t.Errorf("the recent hold is %s", s)
	}
	h.restart()
	h.tick(time.Minute)
	settle()
	if n := h.linesContaining("scan"); n != 1 || h.status(t, recent) == ChatStatusHeld {
		t.Errorf("sent %d held messages, the recent one is %s", n, h.status(t, recent))
	}
	for _, id := range []string{ancient, yesterday} {
		if s, n := h.status(t, id), h.notices(t, id, heldOldNotice); s != ChatStatusHeld || n != 1 {
			t.Errorf("an old hold is %s with %d notices", s, n)
		}
	}
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, ancient); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("scan") == 2 })
	settle()
	if h.linesContaining("scan") != 2 || h.status(t, yesterday) != ChatStatusHeld {
		t.Errorf("a click in one old chat sent %d messages, the other old one is %s", h.linesContaining("scan"), h.status(t, yesterday))
	}
}

func TestProceedReleasesTheClickedChatAndRecentHolds(t *testing.T) {
	for _, resume := range []bool{false, true} {
		for _, clicked := range []string{"recent", "old", "budget", ""} {
			h := newResumeHarness(t)
			h.set(func(s *WrapupSettings) { s.Resume = resume })
			now := h.clock.Now()
			ids := map[string]string{
				"recent":       h.storedHold(t, now.Add(-time.Hour), now.Add(time.Hour)),
				"other recent": h.storedHold(t, now.Add(-30*time.Hour), now.Add(-23*time.Hour)),
				"old":          h.storedHold(t, now.Add(-60*24*time.Hour), now.Add(-59*24*time.Hour)),
				"other old":    h.storedHold(t, now.Add(-30*time.Hour), now.Add(-25*time.Hour)),
				"budget":       h.storedHold(t, now.Add(-time.Hour), now),
			}
			h.r.markHeld(context.Background(), ids["budget"], tools.WrapupRow{Window: tools.WindowBudget, Level: tools.WrapupHard, Reason: "spent"}, nil, nil)
			released, waiting := h.r.HeldByDecision()
			if len(released) != 2 || len(waiting) != 3 {
				t.Errorf("announced %d released and %d waiting, want 2 and 3", len(released), len(waiting))
			}
			if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, ids[clicked]); err != nil {
				t.Fatal(err)
			}
			for name, id := range ids {
				want := ChatStatusHeld
				if name == clicked || strings.HasSuffix(name, "recent") {
					want = ChatStatusRunning
				}
				if s := h.status(t, id); s != want {
					t.Errorf("resume %v, click in %q: the %s one is %s, want %s", resume, clicked, name, s, want)
				}
				if c, _ := h.chat.Get(id); (c.HeldMessage == "") != (want == ChatStatusRunning) {
					t.Errorf("resume %v, click in %q: the %s one holds %q", resume, clicked, name, c.HeldMessage)
				}
				h.r.stopProcess(id)
			}
		}
	}
}

func TestWrapUpLeavesOldHoldsAndTheirMessagesAlone(t *testing.T) {
	for _, clicked := range []string{"recent", "old", "budget", ""} {
		h := newResumeHarness(t)
		now := h.clock.Now()
		h.r.wrapupRateLimit("", fiveHour(0.9, now.Add(time.Hour)))
		ids := map[string]string{
			"recent": h.storedHold(t, now.Add(-time.Hour), now.Add(time.Hour)),
			"old":    h.storedHold(t, now.Add(-30*time.Hour), now.Add(-25*time.Hour)),
			"budget": h.storedHold(t, now.Add(-time.Hour), now),
		}
		h.r.markHeld(context.Background(), ids["budget"], tools.WrapupRow{Window: tools.WindowBudget, Level: tools.WrapupHard, Reason: "spent"}, nil, nil)
		if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, ids[clicked]); err != nil {
			t.Fatal(err)
		}
		reached := 0
		for name, id := range ids {
			status, message, dropped := ChatStatusHeld, "scan 10.0.20.0/24", 0
			if name == clicked || name == "recent" {
				status, message, dropped = ChatStatusRunning, "", 1
				reached++
			}
			c, _ := h.chat.Get(id)
			if n := h.notices(t, id, "Claude never got it"); c.Status != status || c.HeldMessage != message || n != dropped {
				t.Errorf("click in %q: the %s one is %s, holds %q and has %d notices, want %s", clicked, name, c.Status, c.HeldMessage, n, status)
			}
		}
		waitFor(t, func() bool { return h.linesContaining("wrapping up") == reached })
	}
}

func TestHoldsWithoutAPlaceStayHeld(t *testing.T) {
	for _, decision := range []string{WrapupDecisionProceed, WrapupDecisionWrapup} {
		h := newResumeHarness(t)
		h.r.SetSettings(func() LLMSettings {
			s := defaultLLMSettings()
			s.MaxConversations = 2
			return s
		})
		now := h.clock.Now()
		var ids []string
		for range 4 {
			ids = append(ids, h.storedHold(t, now.Add(-time.Hour), now.Add(time.Hour)))
		}
		if _, err := h.r.DecideWrapup(context.Background(), decision, ids[2]); err != nil {
			t.Fatal(err)
		}
		if s := h.status(t, ids[2]); s != ChatStatusRunning {
			t.Errorf("%s: the clicked one is %s", decision, s)
		}
		var held []string
		for _, id := range ids {
			evs, _ := h.chat.Events(id, 0)
			c, _ := h.chat.Get(id)
			if c.Status == ChatStatusRunning {
				h.r.stopProcess(id)
			} else if c.Status == ChatStatusHeld && c.HeldMessage != "" && len(evs) == 2 {
				held = append(held, id)
			}
		}
		if len(held) != 2 {
			t.Fatalf("%s: %d stay held with their message and an unchanged transcript, want 2", decision, len(held))
		}
		if _, err := h.r.DecideWrapup(context.Background(), decision, held[0]); err != nil {
			t.Fatal(err)
		}
		if s := h.status(t, held[0]); s != ChatStatusRunning {
			t.Errorf("%s: clicked later it is %s", decision, s)
		}
	}
}

func TestTheDecisionEndpointTakesTheClickedChat(t *testing.T) {
	h := newRestartHarness(t)
	ms := &mockStore{}
	h.r.SetWrapup(ms, 1, nil)
	h.r.wrapupRateLimit("", weekly(0.95, time.Now().Add(72*time.Hour)))
	a := New(ms, nil, 1, 1, WithDataDir(t.TempDir()))
	a.chat, a.runner = h.store, h.r
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	hold := func(window string) string {
		id := h.create("claude-opus-5-5")
		h.r.markHeld(context.Background(), id, tools.WrapupRow{Window: window, Level: tools.WrapupSoft, Reason: "near"}, nil, nil)
		return id
	}
	clicked, other := hold(tools.WindowBudget), hold(tools.WindowBudget)
	_, body := doJSON(t, "GET", srv.URL+"/api/wrapup", nil)
	var got wrapupResponse
	if err := json.Unmarshal(body, &got); err != nil || len(got.HeldWaiting) != 2 || len(got.HeldReleased) != 0 {
		t.Fatalf("wrap-up state = %s (%v)", body, err)
	}
	if resp, body := doJSON(t, "POST", srv.URL+"/api/wrapup/decision", map[string]string{"decision": "proceed", "conversation_id": clicked}); resp.StatusCode != http.StatusOK {
		t.Fatalf("decision = %d %s", resp.StatusCode, body)
	}
	h.waitIdle(clicked, 1)
	if c, _ := h.store.Get(other); c.Status != ChatStatusHeld {
		t.Errorf("the other one is %s", c.Status)
	}
}

func TestTurningResumeOnLaterStartsOnlyRecentOnes(t *testing.T) {
	for age, want := range map[time.Duration]int{2 * time.Hour: 2, 26 * time.Hour: 0} {
		h := newResumeHarness(t)
		h.set(func(s *WrapupSettings) { s.Resume = false })
		held := h.held(t, "scan 10.0.20.0/24")
		conv, _ := h.chat.Create(CreateConversationRequest{})
		h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
		h.r.wrapup.mu.Lock()
		h.r.wrapup.resumeAt[conv.ID] = h.clock.Now().Add(time.Hour)
		h.r.wrapup.mu.Unlock()
		h.tick(time.Hour + time.Minute)
		h.tick(age)
		h.set(func(s *WrapupSettings) { s.Resume = true })
		h.tick(time.Second)
		h.tick(time.Minute)
		settle()
		if n := h.linesContaining("scan") + h.resumes(); n != want {
			t.Errorf("turned on %s after the reset: %d conversations went on, want %d", age, n, want)
		}
		if want == 0 && (h.status(t, held) != ChatStatusHeld || h.status(t, conv.ID) != ChatStatusLimited) {
			t.Errorf("held one is %s, limited one %s", h.status(t, held), h.status(t, conv.ID))
		}
	}
}

func TestAHoldCountsFromTheLastResetInForce(t *testing.T) {
	h := newResumeHarness(t)
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(time.Hour)))
	h.r.wrapupRateLimit("", weekly(0.97, h.clock.Now().Add(40*time.Hour)))
	conv, _ := h.chat.Create(CreateConversationRequest{})
	h.r.HoldBeforeSend(context.Background(), context.Background(), conv.ID, "scan 10.0.20.0/24")
	if ev := holdEvent(t, h.chat, conv.ID); ev.Wrapup.Window != tools.WindowSevenDay {
		t.Errorf("held for %s, want the window that resets last", ev.Wrapup.Window)
	}
	h.tick(2 * time.Hour)
	settle()
	if h.linesContaining("scan") != 0 {
		t.Fatal("went on with the weekly window over its threshold")
	}
	h.tick(38*time.Hour + 2*time.Minute)
	waitFor(t, func() bool { return h.linesContaining("scan") == 1 })
}

func TestAStopWinsOverAReleaseThatFallsDue(t *testing.T) {
	for _, status := range []string{ChatStatusHeld, ChatStatusLimited} {
		h := newResumeHarness(t)
		h.slowExit(t)
		id := h.startBusy(t)
		waitFor(t, func() bool { return h.linesContaining(`"go"`) == 1 })
		reset := h.clock.Now().Add(-time.Hour)
		if status == ChatStatusHeld {
			h.r.markHeld(context.Background(), id, tools.WrapupRow{Window: tools.WindowFiveHour, Level: tools.WrapupSoft, Reason: "near", ResetsAt: &reset}, nil,
				func(c *Conversation) { c.HeldMessage = "scan 10.0.20.0/24" })
		} else {
			h.chat.Update(id, func(c *Conversation) { c.Status = ChatStatusLimited })
		}
		stopped := make(chan struct{})
		go func() { h.r.Stop(id); close(stopped) }() //nolint:errcheck
		waitFor(t, func() bool { return h.processStopping(id) })
		h.r.wrapup.mu.Lock()
		h.r.wrapup.resumeAt[id] = reset
		h.r.wrapup.mu.Unlock()
		h.tick(0)
		<-stopped
		h.tick(time.Second)
		settle()
		c, _ := h.chat.Get(id)
		if h.r.Running(id) || c.Status != ChatStatusIdle || c.HeldMessage != "" || h.linesContaining("scan")+h.resumes() != 0 {
			t.Errorf("%s: after the stop running %v, status %s, held message %q, sent %d", status, h.r.Running(id), c.Status, c.HeldMessage, h.linesContaining("scan")+h.resumes())
		}
	}
}

func TestANewMessageTakesTheHeldOneAlong(t *testing.T) {
	h := newRestartHarness(t)
	ms := &mockStore{}
	h.r.SetWrapup(ms, 1, nil)
	h.r.wrapupRateLimit("", weekly(0.95, time.Now().Add(72*time.Hour)))
	id := h.create("claude-opus-5-5")
	h.send(id, "first")
	h.send(id, "second")
	if c, _ := h.store.Get(id); c.Status != ChatStatusHeld || h.received() != "" {
		t.Fatalf("status = %s, claude got %q", c.Status, h.received())
	}
	ms.wrapupMu.Lock()
	ms.wrapup = nil
	ms.wrapupMu.Unlock()
	if code := h.send(id, "third"); code != http.StatusAccepted {
		t.Fatalf("send = %d", code)
	}
	h.waitIdle(id, 1)
	if got := h.received(); got != `first\n\nsecond\n\nthird` {
		t.Errorf("claude got %q", got)
	}
	if got := h.userTexts(id); got != "first,second,third" {
		t.Errorf("transcript has %s", got)
	}
	if c, _ := h.store.Get(id); c.HeldMessage != "" {
		t.Errorf("still holds %q", c.HeldMessage)
	}
	h.send(id, "fourth")
	h.waitIdle(id, 2)
	if got := h.received(); !strings.HasSuffix(got, ",fourth") {
		t.Errorf("claude got %q", got)
	}
}

func TestAMessageHeldDuringATurnSurvivesItsEnd(t *testing.T) {
	for _, next := range []string{"proceed", "send"} {
		h := newRestartHarness(t)
		ms := &mockStore{}
		h.r.SetWrapup(ms, 1, nil)
		id := h.create("claude-opus-5-5")
		h.send(id, "slow start")
		waitFor(t, func() bool { return h.received() == "slow start" })
		h.r.wrapupRateLimit("", weekly(0.95, time.Now().Add(72*time.Hour)))
		h.send(id, "check port 8443")
		h.touch("go")
		// The second turn answers the wrap-up message.
		waitFor(t, func() bool { return h.results(id) == 2 })
		settle()
		if c, _ := h.store.Get(id); c.Status != ChatStatusHeld || c.HeldMessage != "check port 8443" {
			t.Fatalf("after the turn it is %s and holds %q", c.Status, c.HeldMessage)
		}
		want := ",check port 8443"
		if next == "proceed" {
			if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, id); err != nil {
				t.Fatal(err)
			}
		} else {
			ms.wrapupMu.Lock()
			ms.wrapup = nil
			ms.wrapupMu.Unlock()
			h.send(id, "and 9443")
			want += `\n\nand 9443`
		}
		h.waitIdle(id, 3)
		if got := h.received(); !strings.HasSuffix(got, want) || strings.Count(got, "8443") != 1 {
			t.Errorf("%s: claude got %q, want %q", next, got, want)
		}
		if c, _ := h.store.Get(id); c.HeldMessage != "" {
			t.Errorf("%s: still holds %q", next, c.HeldMessage)
		}
	}
}

func TestATurnTheLimitEndsLeavesAHeldChatHeld(t *testing.T) {
	h := newRestartHarness(t)
	id := h.create("claude-opus-5-5")
	h.store.Update(id, func(c *Conversation) { c.Status, c.HeldMessage = ChatStatusHeld, "check port 8443" })
	p, err := parseClaudeLine([]byte(`{"type":"result","is_error":true,"terminal_reason":"api_error","api_error":"usage_limit_reached","session_id":"s"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, release := h.r.observe(id, p)
	if c, _ := h.store.Get(id); c.Status != ChatStatusHeld || c.HeldMessage == "" || release != ReleaseStuck {
		t.Errorf("status %s, holds %q, claims released as %q", c.Status, c.HeldMessage, release)
	}
}

func TestWrappingUpSaysThatTheHeldMessageWasNotSent(t *testing.T) {
	h := newResumeHarness(t)
	id := h.held(t, "scan 10.0.20.0/24")
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	c, _ := h.chat.Get(id)
	if n := h.notices(t, id, "Claude never got it"); n != 1 || c.HeldMessage != "" || h.linesContaining("scan") != 0 {
		t.Errorf("%d notices, holds %q, sent %d", n, c.HeldMessage, h.linesContaining("scan"))
	}
}

func TestARejectedResumeDoesNotLoop(t *testing.T) {
	h := newResumeHarness(t)
	id := h.startBusy(t)
	rejected := func(reset time.Time) {
		h.feed(id, fmt.Sprintf(`{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","rateLimitType":"five_hour","resetsAt":%d}}`, reset.Unix()),
			`{"type":"result","is_error":true,"terminal_reason":"api_error","api_error":"usage_limit_reached","session_id":"s"}`)
		// The reading also sets the engagement's window, which ends with it.
		h.store.wrapupMu.Lock()
		h.store.wrapup = nil
		h.store.wrapupMu.Unlock()
	}
	h.r.mu.Lock()
	h.r.processes[id].readUsage.Store(true)
	h.r.mu.Unlock()
	past := h.clock.Now().Add(-time.Minute)
	rejected(past)
	step := func(d time.Duration) (resumed bool) {
		before := h.resumes()
		h.tick(d)
		if h.status(t, id) != ChatStatusRunning {
			return false
		}
		waitFor(t, func() bool { return h.resumes() == before+1 })
		h.feed(id, initLine)
		rejected(past)
		return true
	}
	if step(10*time.Second) || step(9*time.Minute) {
		t.Fatal("resumed within ten minutes of a rejection after the reset")
	}
	for range 24 * 6 {
		step(10 * time.Minute)
	}
	if n := h.resumes(); n != maxRejections-1 {
		t.Errorf("%d resumes in a day, want %d", n, maxRejections-1)
	}
	if n := h.notices(t, id, "does not resume it by itself any more"); n != 1 {
		t.Errorf("%d notices that it stopped trying", n)
	}

	h.r.CancelResume(id)
	rejected(past)
	if !h.resumeScheduled(id) {
		t.Error("a message from the operator does not start the count afresh")
	}
	for range maxRejections {
		h.feed(id, `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"ok"}]},"parent_tool_use_id":null,"session_id":"s"}`)
		rejected(past)
	}
	if !h.resumeScheduled(id) {
		t.Error("a conversation that gets work done between limits is given up")
	}
}

func (h *wrapupHarness) resumeTime(id string) time.Time {
	h.r.wrapup.mu.Lock()
	defer h.r.wrapup.mu.Unlock()
	return h.r.wrapup.resumeAt[id]
}

func TestAResumeFollowsTheWindowsBothWays(t *testing.T) {
	h := newResumeHarness(t)
	five := h.clock.Now().Add(time.Hour)
	id := h.windDown(t)
	h.r.wrapupRateLimit("", weekly(0.97, h.clock.Now().Add(72*time.Hour)))
	h.tick(time.Minute)
	if at := h.resumeTime(id); at.Sub(five) < 70*time.Hour {
		t.Fatalf("resume at %v with the weekly window over its threshold", at)
	}
	h.r.wrapupRateLimit("", weekly(0.5, h.clock.Now().Add(72*time.Hour)))
	h.tick(time.Minute)
	if at := h.resumeTime(id); at.Unix() != five.Unix() {
		t.Fatalf("resume at %v once the weekly window is healthy, want %v", at, five)
	}
	h.tick(time.Second)
	if n := h.notices(t, id, "ARTEX now resumes this conversation after"); n != 2 {
		t.Errorf("%d notices of a moved resume, want one each way", n)
	}
	h.tick(60 * time.Minute)
	waitFor(t, func() bool { return h.resumes() == 1 })
}

func TestAResumeComesEarlyWhenAReadingEndsTheWrapup(t *testing.T) {
	h := newResumeHarness(t)
	id := h.windDown(t)
	h.r.wrapupRateLimit("", fiveHour(0.5, h.clock.Now().Add(time.Hour)))
	h.tick(time.Second)
	if n := h.notices(t, id, "ARTEX now resumes this conversation after"); n != 1 {
		t.Errorf("%d notices of the earlier resume", n)
	}
	h.tick(time.Minute)
	waitFor(t, func() bool { return h.resumes() == 1 })
}

func TestReadingsThatDisagreeResumeAWindDownEarlyOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		other float64
		drift time.Duration
	}{
		"another account":                   {0.10, 0},
		"the same account":                  {0.84, 0},
		"another account, drifting resets":  {0.10, time.Second},
		"another account, alternate resets": {0.10, -30 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			start := h.clock.Now()
			reset := start.Add(4 * time.Hour)
			reading := func(id string, used float64, resets time.Time) {
				h.feed(id, fmt.Sprintf(`{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","rateLimitType":"five_hour","utilization":%v,"resetsAt":%d}}`, used, resets.Unix()))
			}
			over, under := h.startBusy(t), h.startBusy(t)
			reading(over, 0.5, reset)
			reading(under, tc.other, reset)
			reading(over, 0.87, reset)
			h.feed(over, cleanLine)
			turns := 0
			for h.clock.Now().Before(start.Add(3 * time.Hour)) {
				reading(under, tc.other, reset)
				for range 5 {
					h.tick(time.Minute)
					if h.r.inTurn(over) {
						turns++
						h.feed(over, initLine)
						reading(over, 0.87, reset.Add(time.Duration(turns%2)*tc.drift))
						h.feed(over, cleanLine)
					}
				}
			}
			if turns != 1 {
				t.Errorf("resumed %d times before the reset, want 1", turns)
			}
			if s := h.status(t, over); s != ChatStatusLimited {
				t.Errorf("status before the reset = %s", s)
			}
			h.tick(62 * time.Minute)
			h.tick(time.Minute)
			if !h.r.inTurn(over) {
				t.Errorf("not resumed after the reset, status %s", h.status(t, over))
			}
		})
	}
}

func TestALimitedConversationWaitsForALongerWindow(t *testing.T) {
	h := newResumeHarness(t)
	conv, _ := h.chat.Create(CreateConversationRequest{})
	h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
	h.r.wrapup.resumeAt[conv.ID] = h.clock.Now().Add(time.Hour)
	h.r.wrapupRateLimit("", weekly(0.97, h.clock.Now().Add(40*time.Hour)))
	for range 40 {
		h.tick(time.Hour - time.Second)
	}
	settle()
	if h.resumes() != 0 {
		t.Fatal("resumed with the weekly window over its threshold")
	}
	h.tick(2 * time.Minute)
	waitFor(t, func() bool { return h.resumes() == 1 })
}

func TestALaterWrapupDoesNotReviveAnOldResume(t *testing.T) {
	h := newResumeHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = false })
	conv, _ := h.chat.Create(CreateConversationRequest{})
	h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
	h.r.wrapup.resumeAt[conv.ID] = h.clock.Now().Add(time.Hour)
	h.tick(72 * time.Hour)
	h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
	h.tick(time.Minute)
	h.set(func(s *WrapupSettings) { s.Resume = true })
	h.tick(time.Minute)
	h.tick(time.Hour)
	h.tick(time.Minute)
	settle()
	if n := h.resumes(); n != 0 {
		t.Errorf("resumed %d times, three days after its reset", n)
	}
}

func TestAnAnnouncedResumeIsTakenBack(t *testing.T) {
	for name, tc := range map[string]struct {
		act func(h *wrapupHarness, id string)
		why string
	}{
		"restart": {func(h *wrapupHarness, _ string) {
			h.restart()
			h.r.SettleInterrupted()
			h.r.SettleInterrupted()
		}, "ARTEX was restarted"},
		"resume turned off": {func(h *wrapupHarness, _ string) {
			h.set(func(s *WrapupSettings) { s.Resume = false })
			h.tick(time.Second)
			h.set(func(s *WrapupSettings) { s.Resume = true })
		}, "automatic resume is turned off"},
		"a later turn failed":  {func(h *wrapupHarness, id string) { h.feed(id, initLine, maxTurnsLine) }, "its last turn failed"},
		"a later turn refused": {func(h *wrapupHarness, id string) { h.feed(id, initLine, refusalLine, refusedLine) }, "the model refused its last turn"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			id := h.windDown(t)
			tc.act(h, id)
			if n := h.notices(t, id, noResumePrefix+" after all: "+tc.why); n != 1 || h.status(t, id) != ChatStatusIdle {
				t.Errorf("%d notices, status %s", n, h.status(t, id))
			}
			h.tick(62 * time.Minute)
			settle()
			if n := h.resumes(); n != 0 {
				t.Errorf("resumed %d times", n)
			}
		})
	}
	t.Run("a conversation the limit stopped keeps its status", func(t *testing.T) {
		h := newResumeHarness(t)
		conv, _ := h.chat.Create(CreateConversationRequest{})
		h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
		h.r.SettleInterrupted()
		if evs, _ := h.chat.Events(conv.ID, 0); len(evs) != 0 || h.status(t, conv.ID) != ChatStatusLimited {
			t.Errorf("status %s, events %+v", h.status(t, conv.ID), evs)
		}
	})
}

func TestOnlyAUsageWrapupTellsAConversation(t *testing.T) {
	told := func(h *wrapupHarness, id string) bool {
		h.r.wrapup.mu.Lock()
		defer h.r.wrapup.mu.Unlock()
		_, ok := h.r.wrapup.told[id]
		return ok
	}
	h := newResumeHarness(t)
	h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
	first := h.startBusy(t)
	h.r.checkWrapup(context.Background())
	if !told(h, first) {
		t.Fatal("a usage wrap-up did not tell the conversation")
	}
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, ""); err != nil {
		t.Fatal(err)
	}
	second := h.startBusy(t)
	h.r.checkWrapup(context.Background())
	if told(h, first) || told(h, second) {
		t.Error("told after the operator chose to wrap up")
	}

	h = newResumeHarness(t)
	h.r.wrapupRateLimit("", fiveHour(0.9, h.clock.Now().Add(time.Hour)))
	h.signal(t, tools.WrapupSignal{Level: tools.WrapupSoft, Reason: "enough", Window: tools.WindowManual, Source: "web-ui"})
	third := h.startBusy(t)
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(time.Hour)))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	if told(h, third) {
		t.Error("told with an operator's wrap-up in force")
	}
}
