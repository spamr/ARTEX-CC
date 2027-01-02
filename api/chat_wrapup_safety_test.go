package api

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func (h *wrapupHarness) resumeScheduled(id string) bool {
	h.r.wrapup.mu.Lock()
	defer h.r.wrapup.mu.Unlock()
	_, ok := h.r.wrapup.resumeAt[id]
	return ok
}

// settle gives a grace stop started in the background time to act.
func settle() { time.Sleep(150 * time.Millisecond) }

func TestRunnerLeavesIdleConversationsAloneAtHard(t *testing.T) {
	h := newWrapupHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = true })
	idle, _ := h.chat.Create(CreateConversationRequest{})
	if err := h.r.Start(context.Background(), idle.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(2*time.Hour)))
	h.clock.Advance(10 * time.Minute)
	h.r.checkWrapup(context.Background())
	settle()
	c, _ := h.chat.Get(idle.ID)
	if !h.r.Running(idle.ID) || c.Status != ChatStatusIdle || h.resumeScheduled(idle.ID) || h.linesContaining("wrapping up") != 0 {
		t.Fatalf("idle conversation touched at hard: running=%v status=%s resume=%v", h.r.Running(idle.ID), c.Status, h.resumeScheduled(idle.ID))
	}
}

func TestRunnerOperatorStopCancelsResume(t *testing.T) {
	h := newWrapupHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = true })
	id := h.startBusy(t)
	reset := h.clock.Now().Add(time.Hour)
	h.chat.Update(id, func(c *Conversation) {
		c.Status = ChatStatusLimited
		c.Health = &ChatHealth{RateLimit: &ChatRateLimit{Status: "rejected", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 1, ResetsAt: reset.Unix(), Status: "rejected"}}}}
	})
	h.r.wrapupResult(id, &ChatEvent{Kind: ChatKindResult, APIError: "usage_limit_reached"})
	if !h.resumeScheduled(id) {
		t.Fatal("no resume scheduled for a usage-limit stop")
	}
	if err := h.r.Stop(id); err != nil {
		t.Fatal(err)
	}
	if c, _ := h.chat.Get(id); c.Status != ChatStatusIdle || h.resumeScheduled(id) {
		t.Fatalf("after an operator stop: status %s, resume scheduled %v", c.Status, h.resumeScheduled(id))
	}
	h.clock.Advance(2 * time.Hour)
	h.r.checkWrapup(context.Background())
	settle()
	if h.r.Running(id) {
		t.Fatal("an operator-stopped conversation was resumed")
	}
}

func TestRunnerPauseReadFromTheStoredRow(t *testing.T) {
	h := newWrapupHarness(t)
	soon := h.clock.Now().Add(8 * time.Minute)
	h.store.wrapupMu.Lock()
	h.store.wrapup = []tools.WrapupRow{{Window: tools.WindowFiveHour, Level: tools.WrapupHard, Reason: "paused", Source: wrapupSource, ResetsAt: &soon, ExpiresAt: &soon}}
	h.store.wrapupMu.Unlock()
	id := h.startBusy(t)
	h.r.checkWrapup(context.Background())
	h.clock.Advance(4 * time.Minute)
	h.r.checkWrapup(context.Background())
	settle()
	if !h.r.Running(id) || h.linesContaining("wrapping up") != 0 {
		t.Fatal("a pause row from another process wound a conversation down")
	}
}

func TestRunnerPausesAsTheResetNears(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(12*time.Minute)))
	h.clock.Advance(4 * time.Minute)
	h.r.checkWrapup(context.Background())
	settle()
	if !h.r.Running(id) {
		t.Fatal("stopped with the reset 8 minutes away")
	}
}

func TestRunnerGraceCountsOutputAndCallEnds(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(2*time.Hour)))

	h.clock.Advance(2 * time.Minute)
	h.r.touch(id)
	h.clock.Advance(2 * time.Minute)
	h.r.checkWrapup(context.Background())
	settle()
	if !h.r.Running(id) {
		t.Fatal("stopped two minutes after its last output")
	}

	done := h.r.ToolCall("chat/" + id)
	h.clock.Advance(5 * time.Minute)
	done()
	h.clock.Advance(2 * time.Minute)
	h.r.checkWrapup(context.Background())
	settle()
	if !h.r.Running(id) {
		t.Fatal("stopped two minutes after an ARTEX call ended")
	}
	h.clock.Advance(time.Minute + time.Second)
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return !h.r.Running(id) })
}

func TestRunnerGraceStopRechecksBeforeStopping(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	resets := h.clock.Now().Add(2 * time.Hour)
	hardSince := h.clock.Now()
	h.clock.Advance(4 * time.Minute)
	h.r.touch(id)
	row := tools.WrapupRow{Window: tools.WindowFiveHour, Level: tools.WrapupHard, Reason: "near", ResetsAt: &resets}
	h.r.graceStop(id, row, 3*time.Minute, hardSince)
	if !h.r.Running(id) || h.resumeScheduled(id) {
		t.Fatal("graceStop stopped a conversation that became active after it was picked")
	}
}

func TestRunnerGraceCountsFromProcessStart(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(2*time.Hour)))
	h.r.checkWrapup(context.Background())
	h.clock.Advance(10 * time.Minute)
	id := h.startBusy(t)
	h.r.checkWrapup(context.Background())
	settle()
	if !h.r.Running(id) {
		t.Fatal("a conversation started after hard began was stopped at once")
	}
	h.clock.Advance(3*time.Minute + time.Second)
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return !h.r.Running(id) })
}

func TestRunnerBudgetStopIsNotLimited(t *testing.T) {
	h := newWrapupHarness(t)
	h.set(func(s *WrapupSettings) { s.BudgetUSD = 1; s.Resume = true })
	seedSpend(t, h.chat, 2)
	id := h.startBusy(t)
	h.r.checkWrapup(context.Background())
	h.clock.Advance(3*time.Minute + time.Second)
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return !h.r.Running(id) })
	settle()
	if c, _ := h.chat.Get(id); c.Status == ChatStatusLimited || h.resumeScheduled(id) {
		t.Fatalf("a budget stop marked the conversation %s, resume scheduled %v", c.Status, h.resumeScheduled(id))
	}
}

// slowExit makes claude take a while to exit on an interrupt, so that an
// operator's stop can come while another one waits.
func (h *wrapupHarness) slowExit(t *testing.T) {
	t.Helper()
	h.r.claudeBin = writeFakeClaude(t, "trap 'sleep 0.4; exit 0' INT\nwhile read -r line; do printf '%s\\n' \"$line\" >> '"+h.received+"'; done\n")
}

func (h *wrapupHarness) processStopping(id string) bool {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	rc := h.r.processes[id]
	return rc != nil && rc.stopping.Load()
}

func TestOperatorStopWinsOverAGraceStop(t *testing.T) {
	h := newWrapupHarness(t)
	h.slowExit(t)
	h.set(func(s *WrapupSettings) { s.Resume = true })
	id := h.startBusy(t)
	waitFor(t, func() bool { return h.linesContaining("go") == 1 })
	h.r.wrapupRateLimit("", fiveHour(0.96, h.clock.Now().Add(2*time.Hour)))
	h.clock.Advance(10 * time.Minute)
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return h.processStopping(id) })
	if err := h.r.Stop(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		h.r.wrapup.mu.Lock()
		defer h.r.wrapup.mu.Unlock()
		return !h.r.wrapup.stopping[id]
	})
	if c, _ := h.chat.Get(id); c.Status != ChatStatusIdle || h.resumeScheduled(id) {
		t.Errorf("status = %s, resume scheduled %v", c.Status, h.resumeScheduled(id))
	}
	h.clock.Advance(3 * time.Hour)
	h.r.resumeLimited(&tools.Wrapup{})
	settle()
	if h.r.Running(id) {
		t.Error("a conversation the operator stopped was resumed")
	}
}

func TestGraceStopLeavesAProcessTheOperatorStops(t *testing.T) {
	h := newWrapupHarness(t)
	h.slowExit(t)
	id := h.startBusy(t)
	waitFor(t, func() bool { return h.linesContaining("go") == 1 })
	resets, since := h.clock.Now().Add(2*time.Hour), h.clock.Now()
	h.clock.Advance(10 * time.Minute)
	row := tools.WrapupRow{Window: tools.WindowFiveHour, Level: tools.WrapupHard, Reason: "near", ResetsAt: &resets}
	stopped := make(chan struct{})
	go func() { h.r.Stop(id); close(stopped) }() //nolint:errcheck
	waitFor(t, func() bool { return h.processStopping(id) })
	h.r.graceStop(id, row, 3*time.Minute, since)
	h.r.hold(id, row, nil)
	<-stopped
	if c, _ := h.chat.Get(id); c.Status != ChatStatusIdle || h.resumeScheduled(id) {
		t.Errorf("status = %s, resume scheduled %v", c.Status, h.resumeScheduled(id))
	}
}

func TestOperatorStopWinsOverAHold(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	_, stopped := h.r.sendGate(id)
	if err := h.r.Stop(id); err != nil {
		t.Fatal(err)
	}
	if held, err := h.r.markHeld(stopped, id, tools.WrapupRow{Window: tools.WindowSevenDay, Level: tools.WrapupHard, Reason: "near"}, nil, nil); held || err != nil {
		t.Error("held a conversation the operator had stopped")
	}
	if c, _ := h.chat.Get(id); c.Status != ChatStatusIdle || holdEvent(t, h.chat, id) != nil {
		t.Errorf("status = %s, hold event %+v", c.Status, holdEvent(t, h.chat, id))
	}
}

// waitingWrapup is a store whose first wrap-up read waits.
type waitingWrapup struct {
	*mockStore
	once           sync.Once
	reading, going chan struct{}
}

func (s *waitingWrapup) GetWrapup(ctx context.Context, id int64) (*tools.WrapupRows, error) {
	s.once.Do(func() {
		close(s.reading)
		<-s.going
	})
	return s.mockStore.GetWrapup(ctx, id)
}

func TestStopDuringTheWrapupReadCallsOffTheMessage(t *testing.T) {
	h := newRestartHarness(t)
	ms := &mockStore{}
	h.r.SetWrapup(ms, 1, nil)
	h.r.wrapupRateLimit("", weekly(0.95, time.Now().Add(72*time.Hour)))
	ws := &waitingWrapup{mockStore: ms, reading: make(chan struct{}), going: make(chan struct{})}
	h.r.wrapup.store = ws
	id := h.create("claude-opus-5-5")
	sent := make(chan int, 1)
	go func() { sent <- h.send(id, "scan") }()
	<-ws.reading
	if resp, _ := doJSON(t, "POST", h.srv.URL+"/api/conversations/"+id+"/stop", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	close(ws.going)
	if code := <-sent; code != http.StatusConflict {
		t.Errorf("send = %d", code)
	}
	c, _ := h.store.Get(id)
	if c.Status != ChatStatusIdle || c.HeldMessage != "" || h.received() != "" {
		t.Errorf("status = %s, held message %q, claude got %q", c.Status, c.HeldMessage, h.received())
	}
	evs, _ := h.store.Events(id, 0)
	if last := evs[len(evs)-1]; last.Kind != ChatKindError || last.Text != "The conversation was stopped before Claude got the message above." {
		t.Errorf("last event = %+v", last)
	}
	if code := h.send(id, "scan again"); code != http.StatusAccepted {
		t.Errorf("next send = %d", code)
	}
	if c, _ := h.store.Get(id); c.Status != ChatStatusHeld || c.HeldMessage != "scan again" {
		t.Errorf("after the next send: status %s, held message %q", c.Status, c.HeldMessage)
	}
}

func TestAStoppedResumeLeavesNoRetryCount(t *testing.T) {
	h := newWrapupHarness(t)
	conv, _ := h.chat.Create(CreateConversationRequest{})
	limited := func() {
		h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
	}
	limited()
	_, stopped := h.r.sendGate(conv.ID)
	if err := h.r.Stop(conv.ID); err != nil {
		t.Fatal(err)
	}
	limited()
	h.r.resumeOneLimited(stopped, conv.ID)
	h.r.wrapup.mu.Lock()
	n := h.r.wrapup.retries[conv.ID]
	h.r.wrapup.mu.Unlock()
	if n != 0 || h.r.Running(conv.ID) {
		t.Errorf("retries = %d, running %v", n, h.r.Running(conv.ID))
	}
}
