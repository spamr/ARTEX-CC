package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type wrapupHarness struct {
	r        *Runner
	chat     *ChatStore
	store    *mockStore
	clock    *fakeClock
	received string
	mu       sync.Mutex
	settings WrapupSettings
	levels   []string
}

// newWrapupHarness runs a fake claude that appends every stdin line to a
// file, on a fake clock that starts at the real time, since the mock store
// plans on the real clock.
func newWrapupHarness(t *testing.T) *wrapupHarness {
	t.Helper()
	h := &wrapupHarness{
		chat:     newTestChatStore(t),
		store:    &mockStore{},
		clock:    &fakeClock{t: time.Now()},
		received: filepath.Join(t.TempDir(), "received"),
		settings: WrapupDefaults,
	}
	bin := writeFakeClaude(t, "while read -r line; do printf '%s\\n' \"$line\" >> '"+h.received+"'; done\n")
	h.r = NewRunner(bin, "/tmp/mcp.json", t.TempDir(), 4)
	h.r.now = h.clock.Now
	bindTestRunner(t, h.r, h.chat, NewHub())
	h.r.SetSettings(func() LLMSettings {
		s := defaultLLMSettings()
		h.mu.Lock()
		s.WrapupSettings = h.settings
		h.mu.Unlock()
		return s
	})
	h.r.SetWrapup(h.store, 1, func(level string) {
		h.mu.Lock()
		h.levels = append(h.levels, level)
		h.mu.Unlock()
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		h.r.StopAll(ctx)
		// A grace stop still writes to the conversation after its process ends.
		waitFor(t, func() bool {
			h.r.wrapup.mu.Lock()
			defer h.r.wrapup.mu.Unlock()
			return len(h.r.wrapup.stopping) == 0
		})
	})
	return h
}

// restart gives the runner a fresh wrap-up state, as a new serve has, once the
// processes of the old one are gone.
func (h *wrapupHarness) restart() {
	h.r.mu.Lock()
	rcs := slices.Collect(maps.Values(h.r.processes))
	h.r.mu.Unlock()
	for _, rc := range rcs {
		rc.stopping.Store(true)
		rc.cancel()
		<-rc.done
	}
	h.r.SetWrapup(h.store, 1, func(string) {})
}

func (h *wrapupHarness) set(fn func(*WrapupSettings)) {
	h.mu.Lock()
	fn(&h.settings)
	h.mu.Unlock()
}

// startBusy starts a conversation and sends it a message, so it is in a turn.
func (h *wrapupHarness) startBusy(t *testing.T) string {
	t.Helper()
	conv, err := h.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := h.r.Send(conv.ID, "go"); err != nil {
		t.Fatal(err)
	}
	return conv.ID
}

func (h *wrapupHarness) linesContaining(sub string) int {
	data, _ := os.ReadFile(h.received)
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func fiveHour(util float64, resets time.Time) *ChatRateLimit {
	return &ChatRateLimit{
		Status: "allowed", RateLimitType: "five_hour",
		Windows: map[string]ChatRateWindow{"five_hour": {Utilization: util, ResetsAt: resets.Unix(), Status: "allowed"}},
	}
}

func TestRateLimitLevels(t *testing.T) {
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	far, near := now.Add(2*time.Hour).Unix(), now.Add(5*time.Minute).Unix()
	th := defaultThresholds()
	for _, c := range []struct {
		name   string
		rl     ChatRateLimit
		window string
		level  string
		pause  bool
	}{
		{"five-hour below soft", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.84, ResetsAt: far}}}, "five_hour", "none", false},
		{"five-hour soft", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.85, ResetsAt: far}}}, "five_hour", "soft", false},
		{"five-hour hard", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.95, ResetsAt: far}}}, "five_hour", "hard", false},
		{"rejected", ChatRateLimit{Status: "rejected", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.5, ResetsAt: far, Status: "rejected"}}}, "five_hour", "hard", false},
		{"weekly below soft", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"seven_day": {Utilization: 0.9, ResetsAt: far}}}, "seven_day", "none", false},
		{"weekly at soft and hard", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"seven_day": {Utilization: 0.95, ResetsAt: far}}}, "seven_day", "hard", false},
		{"near reset pauses", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.86, ResetsAt: near}}}, "five_hour", "hard", true},
		{"near reset below soft", ChatRateLimit{Status: "allowed", Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 0.5, ResetsAt: near}}}, "five_hour", "none", false},
		{"top-level only", ChatRateLimit{Status: "rejected", RateLimitType: "five_hour", ResetsAt: far}, "five_hour", "hard", false},
	} {
		got := rateLimitLevels(&c.rl, th, now)
		if len(got) != 1 || got[0].window != c.window || got[0].level != c.level || got[0].pause != c.pause {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func defaultThresholds() tools.WrapupThresholds { return WrapupDefaults.thresholds() }

func TestRateLimitLevelsFromStreamEvent(t *testing.T) {
	line := `{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","resetsAt":1900000000,"rateLimitType":"seven_day","utilization":0.6,` +
		`"unifiedWindows":{"five_hour":{"utilization":0.88,"resetsAt":1890000000,"status":"allowed_warning"},"seven_day":{"utilization":0.6,"resetsAt":1900000000,"status":"allowed"}}}}`
	p, err := parseClaudeLine([]byte(line))
	if err != nil || p.rateLimit == nil {
		t.Fatal(err)
	}
	got := rateLimitLevels(p.rateLimit, defaultThresholds(), time.Unix(1889990000, 0))
	if len(got) != 2 || got[0].window != "five_hour" || got[0].level != "soft" || got[1].window != "seven_day" || got[1].level != "none" {
		t.Fatalf("levels = %+v", got)
	}
}

func TestRunnerSignalsEachWindow(t *testing.T) {
	h := newWrapupHarness(t)
	resets := h.clock.Now().Add(2 * time.Hour)
	rl := fiveHour(0.9, resets)
	rl.Windows["seven_day"] = ChatRateWindow{Utilization: 0.4, ResetsAt: resets.Add(72 * time.Hour).Unix()}
	h.r.wrapupRateLimit("", rl)
	h.r.wrapupRateLimit("", rl)

	sigs := h.store.wrapupSignals()
	if len(sigs) != 3 {
		t.Fatalf("signals = %+v, want five_hour soft twice and one seven_day clear", sigs)
	}
	for _, s := range sigs {
		if s.Source != wrapupSource {
			t.Errorf("source = %q", s.Source)
		}
	}
	if sigs[0].Window != "five_hour" || sigs[0].Level != "soft" || *sigs[0].Utilization != 0.9 || !sigs[0].ResetsAt.Equal(time.Unix(resets.Unix(), 0)) {
		t.Errorf("five_hour signal = %+v", sigs[0])
	}
	if sigs[1].Window != "seven_day" || sigs[1].Level != "none" {
		t.Errorf("seven_day signal = %+v", sigs[1])
	}
	if sigs[2].Reason != sigs[0].Reason {
		t.Errorf("reason changed between repeats: %q, %q", sigs[0].Reason, sigs[2].Reason)
	}

	h.r.wrapupRateLimit("", fiveHour(0.5, resets))
	sigs = h.store.wrapupSignals()
	if last := sigs[len(sigs)-1]; last.Window != "five_hour" || last.Level != "none" {
		t.Errorf("below soft = %+v, want a five_hour clear", last)
	}
	if got := strings.Join(h.levels, ","); got != "soft,none" {
		t.Errorf("changed levels = %q", got)
	}
}

func TestRunnerSendsWrapupMessageOncePerEpisode(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	idle, _ := h.chat.Create(CreateConversationRequest{})
	if err := h.r.Start(context.Background(), idle.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	resets := h.clock.Now().Add(2 * time.Hour)

	h.r.wrapupRateLimit("", fiveHour(0.86, resets))
	h.r.wrapupRateLimit("", fiveHour(0.88, resets))
	h.r.wrapupRateLimit("", fiveHour(0.9, resets))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	time.Sleep(100 * time.Millisecond)
	if n := h.linesContaining("wrapping up"); n != 1 {
		t.Fatalf("wrap-up messages = %d, want one per conversation in a turn", n)
	}
	evs, _ := h.chat.Events(id, 0)
	if len(evs) == 0 || evs[len(evs)-1].Kind != ChatKindUser || !strings.Contains(evs[len(evs)-1].Text, "record_target_restore") {
		t.Errorf("transcript lacks the checklist message: %+v", evs)
	}
	if evs, _ := h.chat.Events(idle.ID, 0); len(evs) != 0 {
		t.Errorf("an idle conversation got %+v", evs)
	}

	h.r.wrapupRateLimit("", fiveHour(0.5, resets))
	h.r.wrapupRateLimit("", fiveHour(0.87, resets))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 2 })
}

func TestRunnerGraceStopAtHard(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	resets := h.clock.Now().Add(2 * time.Hour)
	h.r.wrapupRateLimit("", fiveHour(0.96, resets))

	h.clock.Advance(time.Minute)
	h.r.ToolCall("chat/" + id)()
	h.clock.Advance(150 * time.Second)
	h.r.checkWrapup(context.Background())
	time.Sleep(100 * time.Millisecond)
	if !h.r.Running(id) {
		t.Fatal("stopped before the grace period after its last ARTEX call")
	}

	done := h.r.ToolCall("chat/" + id)
	h.clock.Advance(10 * time.Minute)
	h.r.checkWrapup(context.Background())
	time.Sleep(100 * time.Millisecond)
	if !h.r.Running(id) {
		t.Fatal("stopped during an ARTEX call")
	}
	done()

	h.clock.Advance(3*time.Minute + time.Second)
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return !h.r.Running(id) })
	// The status is stored before the resume is scheduled, so wait for the resume.
	var at time.Time
	waitFor(t, func() bool {
		h.r.wrapup.mu.Lock()
		defer h.r.wrapup.mu.Unlock()
		at = h.r.wrapup.resumeAt[id]
		return !at.IsZero()
	})
	if s := h.status(t, id); s != ChatStatusLimited {
		t.Fatalf("status = %q, want %q", s, ChatStatusLimited)
	}
	if !at.Equal(time.Unix(resets.Unix(), 0)) {
		t.Errorf("resume at %v, want the five-hour reset", at)
	}
}

func TestRunnerOnlyPausesNearReset(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", fiveHour(0.97, h.clock.Now().Add(5*time.Minute)))
	sigs := h.store.wrapupSignals()
	if len(sigs) != 1 || sigs[0].Level != "hard" || !strings.Contains(sigs[0].Reason, "resets in under ten minutes") {
		t.Fatalf("signals = %+v, want hard to pause claims", sigs)
	}
	h.clock.Advance(4 * time.Minute)
	h.r.checkWrapup(context.Background())
	time.Sleep(100 * time.Millisecond)
	if !h.r.Running(id) || h.linesContaining("wrapping up") != 0 {
		t.Fatal("a pause near the reset wound the conversation down")
	}
}

func TestRunnerShutdownWrapsUpWithinTheDeadline(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.now = time.Now
	id := h.startBusy(t)

	budget := shutdownReserve + 2*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	h.r.StopAll(ctx)
	if took := time.Since(start); took > budget-shutdownReserve+stopGracePeriod {
		t.Fatalf("shutdown took %s", took)
	}
	if h.r.Running(id) {
		t.Fatal("still running after StopAll")
	}
	if h.linesContaining("shutting down") != 1 {
		t.Error("no wrap-up message before the stop")
	}
	sigs := h.store.wrapupSignals()
	if len(sigs) != 2 || sigs[0].Window != tools.WindowManual || sigs[0].Level != "hard" || sigs[0].ResetsAt == nil {
		t.Fatalf("signals = %+v, want a timed manual hard, then its end", sigs)
	}
	if dl, _ := ctx.Deadline(); sigs[0].ResetsAt.After(dl.Add(time.Second)) {
		t.Errorf("shutdown hard lasts until %v, past the deadline %v", sigs[0].ResetsAt, dl)
	}
	if state, _ := tools.CurrentWrapup(context.Background(), h.store, 1); state.Level != tools.WrapupNone {
		t.Errorf("after StopAll the engagement is still at %+v", state)
	}
}

func TestRunnerShutdownKeepsOthersWrapup(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.now = time.Now
	h.startBusy(t)
	resets := time.Now().Add(2 * time.Hour)
	h.store.wrapupMu.Lock()
	h.store.wrapup = []tools.WrapupRow{{Window: tools.WindowFiveHour, Level: tools.WrapupSoft, Reason: "near", Source: "statusline", ResetsAt: &resets, ExpiresAt: &resets}}
	h.store.wrapupMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), shutdownReserve+time.Second)
	defer cancel()
	h.r.StopAll(ctx)
	state, _ := tools.CurrentWrapup(context.Background(), h.store, 1)
	if state.Level != tools.WrapupSoft || len(state.Windows) != 1 || state.Windows[0].Window != tools.WindowFiveHour {
		t.Errorf("ending the shutdown wrap-up touched another window: %+v", state)
	}
}

func TestRunnerRefusesStartsDuringShutdown(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.now = time.Now
	h.set(func(s *WrapupSettings) { s.GraceSeconds = 3 })
	h.startBusy(t)
	ctx, cancel := context.WithTimeout(context.Background(), shutdownReserve+3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { h.r.StopAll(ctx); close(done) }()
	time.Sleep(300 * time.Millisecond)
	late, _ := h.chat.Create(CreateConversationRequest{})
	if err := h.r.Start(context.Background(), late.ID, "", "", ""); !errors.Is(err, ErrShuttingDown) {
		t.Errorf("start during shutdown = %v, want ErrShuttingDown", err)
	}
	<-done
	if ids := h.r.runningIDs(); len(ids) != 0 {
		t.Errorf("still running after StopAll: %v", ids)
	}
}

func TestRunnerShutdownSkipsIdleConversations(t *testing.T) {
	h := newWrapupHarness(t)
	conv, _ := h.chat.Create(CreateConversationRequest{})
	if err := h.r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	start := time.Now()
	h.r.StopAll(ctx)
	if took := time.Since(start); took > stopGracePeriod {
		t.Errorf("idle shutdown took %s", took)
	}
	if sigs := h.store.wrapupSignals(); len(sigs) != 0 {
		t.Errorf("idle shutdown signaled %+v", sigs)
	}
}

func TestRunnerAutoResume(t *testing.T) {
	h := newWrapupHarness(t)
	conv, _ := h.chat.Create(CreateConversationRequest{})
	h.chat.Update(conv.ID, func(c *Conversation) { c.Status = ChatStatusLimited })
	reset := h.clock.Now().Add(time.Hour)
	h.r.wrapup.resumeAt[conv.ID] = reset

	h.clock.Advance(2 * time.Hour)
	h.r.checkWrapup(context.Background())
	if h.r.Running(conv.ID) {
		t.Fatal("resumed with ARTEX_WRAPUP_RESUME off")
	}

	h.set(func(s *WrapupSettings) { s.Resume = true })
	h.store.wrapupMu.Lock()
	h.store.wrapup = []tools.WrapupRow{{Window: tools.WindowManual, Level: tools.WrapupHard, Reason: "operator"}}
	h.store.wrapupMu.Unlock()
	h.r.checkWrapup(context.Background())
	if h.r.Running(conv.ID) {
		t.Fatal("resumed while the engagement is at hard")
	}

	h.store.wrapupMu.Lock()
	h.store.wrapup = nil
	h.store.wrapupMu.Unlock()
	h.r.checkWrapup(context.Background())
	waitFor(t, func() bool { return h.linesContaining("usage limit has reset") == 1 })
	if c, _ := h.chat.Get(conv.ID); c.Status != ChatStatusRunning {
		t.Errorf("status = %s", c.Status)
	}
	h.r.checkWrapup(context.Background())
	time.Sleep(100 * time.Millisecond)
	if n := h.linesContaining("usage limit has reset"); n != 1 {
		t.Errorf("resumed %d times", n)
	}
}

func TestRunnerSchedulesResumeForAUsageLimitStop(t *testing.T) {
	h := newWrapupHarness(t)
	conv, _ := h.chat.Create(CreateConversationRequest{})
	h.chat.Update(conv.ID, func(c *Conversation) {
		c.Health = &ChatHealth{RateLimit: &ChatRateLimit{Status: "rejected", ResetsAt: 1900000000,
			Windows: map[string]ChatRateWindow{"five_hour": {Utilization: 1, ResetsAt: 1890000000, Status: "rejected"}}}}
	})
	h.r.wrapupResult(conv.ID, &ChatEvent{Kind: ChatKindResult, APIError: "usage_limit_reached"})
	if at := h.r.wrapup.resumeAt[conv.ID]; at.Unix() != 1890000000 {
		t.Errorf("resume at %v, want the rejected window's reset", at)
	}
}

func seedSpend(t *testing.T, chat *ChatStore, costs ...float64) {
	t.Helper()
	conv, err := chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range costs {
		if _, err := chat.AppendEvent(conv.ID, ChatEvent{Kind: ChatKindResult, Usage: &ChatUsage{CostUSD: c}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunnerBudget(t *testing.T) {
	h := newWrapupHarness(t)
	h.set(func(s *WrapupSettings) { s.BudgetUSD = 10 })
	seedSpend(t, h.chat, 2, 5)
	seedSpend(t, h.chat, 3.6)
	h.r.wrapupResult("none", &ChatEvent{Kind: ChatKindResult})
	sigs := h.store.wrapupSignals()
	if len(sigs) != 1 || sigs[0].Window != tools.WindowBudget || sigs[0].Level != "soft" || *sigs[0].Utilization < 0.85 {
		t.Fatalf("at 86%% of budget: %+v", sigs)
	}

	h.r.checkWrapup(context.Background())
	if n := len(h.store.wrapupSignals()); n != 1 {
		t.Errorf("an unchanged budget re-signaled at once: %d", n)
	}
	h.clock.Advance(budgetRefresh)
	h.r.checkWrapup(context.Background())
	if n := len(h.store.wrapupSignals()); n != 2 {
		t.Errorf("budget not refreshed against the staleness expiry: %d signals", n)
	}

	turn := 1.5
	h.r.wrapupResult("none", &ChatEvent{Kind: ChatKindResult, Usage: &ChatUsage{CostUSD: turn, TurnCostUSD: &turn}})
	sigs = h.store.wrapupSignals()
	if last := sigs[len(sigs)-1]; last.Level != "hard" || *last.Utilization != 1 || last.ResetsAt != nil {
		t.Errorf("over budget from the cached spend plus a turn = %+v", last)
	}

	h.set(func(s *WrapupSettings) { s.BudgetUSD = 0 })
	h.r.checkWrapup(context.Background())
	sigs = h.store.wrapupSignals()
	if last := sigs[len(sigs)-1]; last.Window != tools.WindowBudget || last.Level != "none" {
		t.Errorf("turning the budget off = %+v", last)
	}
}

func TestRunnerBudgetOffClearsAStoredRow(t *testing.T) {
	h := newWrapupHarness(t)
	h.store.wrapupMu.Lock()
	h.store.wrapup = []tools.WrapupRow{{Window: tools.WindowBudget, Level: tools.WrapupHard, Reason: "earlier process", Source: wrapupSource}}
	h.store.wrapupMu.Unlock()
	h.r.wrapupBudget(h.r.wrapupSettings())
	state, _ := tools.CurrentWrapup(context.Background(), h.store, 1)
	if state.Level != tools.WrapupNone {
		t.Fatalf("a budget row from before a restart survived the budget being off: %+v", state)
	}
	h.r.wrapupBudget(h.r.wrapupSettings())
	if n := len(h.store.wrapupSignals()); n != 1 {
		t.Errorf("signals = %d, want a single clear", n)
	}
}

func TestRunnerWrapupOffDoesNothing(t *testing.T) {
	h := newWrapupHarness(t)
	h.startBusy(t)
	tools.WrapupAutomatic = false
	t.Cleanup(func() { tools.WrapupAutomatic = true })
	h.r.wrapupRateLimit("", fiveHour(0.99, h.clock.Now().Add(time.Hour)))
	if sigs := h.store.wrapupSignals(); len(sigs) != 0 {
		t.Fatalf("signals = %+v", sigs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	start := time.Now()
	h.r.StopAll(ctx)
	if h.linesContaining("wrapping up") != 0 || time.Since(start) > stopGracePeriod {
		t.Fatal("acted on wrap-up with ARTEX_WRAPUP=off")
	}
}

func (h *wrapupHarness) status(t *testing.T, id string) string {
	t.Helper()
	c, err := h.chat.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return c.Status
}

func holdEvent(t *testing.T, chat *ChatStore, id string) *ChatEvent {
	t.Helper()
	evs, _ := chat.Events(id, 0)
	for i := range evs {
		if evs[i].Kind == ChatKindWrapupHold {
			return &evs[i]
		}
	}
	return nil
}

func TestRunnerHoldsASessionStartingOverThreshold(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)

	h.r.wrapupRateLimit(id, weekly(0.95, h.clock.Now().Add(72*time.Hour)))
	// The status is stored before the hold event is emitted, so wait for the event.
	waitFor(t, func() bool { return holdEvent(t, h.chat, id) != nil })
	if h.status(t, id) != ChatStatusHeld {
		t.Fatalf("status = %q, want %q", h.status(t, id), ChatStatusHeld)
	}
	if h.r.Running(id) {
		t.Error("a held conversation is still running")
	}
	ev := holdEvent(t, h.chat, id)
	if ev == nil || ev.Wrapup == nil || ev.Wrapup.Window != tools.WindowSevenDay || ev.Wrapup.Level != tools.WrapupHard {
		t.Fatalf("hold event = %+v", ev)
	}
	h.r.checkWrapup(context.Background())
	if n := h.linesContaining("wrapping up"); n != 0 {
		t.Errorf("a held conversation got %d wrap-up messages", n)
	}

	state, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, "")
	if err != nil {
		t.Fatal(err)
	}
	if state.Active() {
		t.Errorf("proceed left wrap-up %s", state.Level)
	}
	waitFor(t, func() bool { return h.linesContaining("chose to proceed") == 1 })
	if s := h.status(t, id); s != ChatStatusRunning {
		t.Errorf("status after proceed = %s", s)
	}

	h.r.wrapupRateLimit(id, weekly(0.96, h.clock.Now().Add(72*time.Hour)))
	time.Sleep(100 * time.Millisecond)
	if s := h.status(t, id); s != ChatStatusRunning {
		t.Errorf("a suppressed window held the resumed session again: %s", s)
	}
}

func TestProceedResumesOnThePickedModelOrSaysItFailed(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", weekly(0.95, h.clock.Now().Add(72*time.Hour)))
	hold := func(text string) {
		t.Helper()
		if _, err := h.chat.Update(id, func(c *Conversation) {
			c.Status, c.HeldMessage, c.Model = ChatStatusHeld, text, "claude-opus-4-8"
		}); err != nil {
			t.Fatal(err)
		}
	}
	hold("scan the held host")
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("scan the held host") == 1 })
	if c, _ := h.chat.Get(id); c.Health.RequestedModel != "claude-opus-4-8" {
		t.Errorf("proceed resumed on %s", c.Health.RequestedModel)
	}

	h.r.stopProcess(id)
	hold("scan another host")
	if _, err := h.chat.Update(id, func(c *Conversation) { c.AccountID = "gone" }); err != nil {
		t.Fatal(err)
	}
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, id); err != nil {
		t.Fatal(err)
	}
	evs, _ := h.chat.Events(id, 0)
	if last := evs[len(evs)-1]; last.Kind != ChatKindError || !strings.Contains(last.Text, "did not get your last message; send it again") {
		t.Errorf("last event after a failed resume = %+v", last)
	}
}

func TestRunnerWrapUpDecisionSendsTheChecklistOnce(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	resets := h.clock.Now().Add(72 * time.Hour)
	h.r.wrapupRateLimit(id, weekly(0.95, resets))
	waitFor(t, func() bool { return h.status(t, id) == ChatStatusHeld })

	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	if !h.r.WrapupDecided() {
		t.Error("the wrap-up decision was not kept")
	}
	h.r.checkWrapup(context.Background())

	other := h.startBusy(t)
	h.r.wrapupRateLimit(other, weekly(0.95, resets))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 2 })
	if s := h.status(t, other); s == ChatStatusHeld {
		t.Error("a session after the wrap-up decision was held")
	}
	time.Sleep(100 * time.Millisecond)
	if n := h.linesContaining("wrapping up"); n != 2 {
		t.Errorf("wrap-up messages = %d, want one per conversation", n)
	}
}

func TestRunnerWrapUpDecisionReachesAConversationBeingHeld(t *testing.T) {
	h := newWrapupHarness(t)
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.r.wrapup.afterHeld = func(string) {
		once.Do(func() {
			close(reached)
			<-release
		})
	}
	id := h.startBusy(t)
	h.r.wrapupRateLimit(id, weekly(0.95, h.clock.Now().Add(72*time.Hour)))
	<-reached

	// The status is held but the pause notice is not written yet.
	decided := make(chan error, 1)
	go func() {
		_, err := h.r.DecideWrapup(context.Background(), WrapupDecisionWrapup, "")
		decided <- err
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := <-decided; err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	if s := h.status(t, id); s == ChatStatusHeld {
		t.Error("the conversation stayed held after the decision")
	}
}

func TestRunnerDoesNotHoldMidSessionOrForAManualWrapup(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.wrapupRateLimit("", weekly(0.95, h.clock.Now().Add(72*time.Hour)))
	waitFor(t, func() bool { return h.linesContaining("wrapping up") == 1 })
	if s := h.status(t, id); s == ChatStatusHeld {
		t.Error("a mid-session crossing held the conversation")
	}

	h2 := newWrapupHarness(t)
	if _, err := tools.SignalWrapup(context.Background(), h2.store, 1, tools.WrapupSignal{
		Level: tools.WrapupSoft, Window: tools.WindowManual, Source: tools.OriginWebUI, Reason: "stop",
	}); err != nil {
		t.Fatal(err)
	}
	id2 := h2.startBusy(t)
	h2.r.wrapupRateLimit(id2, weekly(0.95, h2.clock.Now().Add(72*time.Hour)))
	time.Sleep(100 * time.Millisecond)
	if s := h2.status(t, id2); s == ChatStatusHeld {
		t.Error("held under a wrap-up asked for by hand")
	}
	if _, err := h2.r.DecideWrapup(context.Background(), WrapupDecisionProceed, ""); !errors.Is(err, errWrapupByHand) {
		t.Errorf("proceed over a manual wrap-up: %v", err)
	}
}

func weekly(util float64, resets time.Time) *ChatRateLimit {
	return &ChatRateLimit{
		Status: "allowed", RateLimitType: "seven_day",
		Windows: map[string]ChatRateWindow{"seven_day": {Utilization: util, ResetsAt: resets.Unix(), Status: "allowed"}},
	}
}

func TestRunnerHoldsAMessageSentOverThreshold(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.wrapupRateLimit("", weekly(0.95, h.clock.Now().Add(72*time.Hour)))
	conv, err := h.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}

	if held, err := h.r.HoldBeforeSend(context.Background(), context.Background(), conv.ID, "scan 10.0.20.0/24"); !held || err != nil {
		t.Fatal("a message sent over an undecided threshold was not held")
	}
	h.r.HoldBeforeSend(context.Background(), context.Background(), conv.ID, "and report")
	c, _ := h.chat.Get(conv.ID)
	if c.Status != ChatStatusHeld || c.HeldMessage != "scan 10.0.20.0/24\n\nand report" || holdEvent(t, h.chat, conv.ID) == nil {
		t.Fatalf("held conversation = %+v", c)
	}
	if n := h.linesContaining("scan 10.0.20.0"); n != 0 {
		t.Fatalf("the held message reached claude %d times", n)
	}

	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.linesContaining("scan 10.0.20.0") == 1 })
	if n := h.linesContaining("chose to proceed"); n != 0 {
		t.Errorf("the proceed note was sent instead of the held message")
	}
	evs, _ := h.chat.Events(conv.ID, 0)
	for _, ev := range evs {
		if ev.Kind == ChatKindUser {
			t.Errorf("resume added the held message to the transcript again: %q", ev.Text)
		}
	}
	if c, _ := h.chat.Get(conv.ID); c.HeldMessage != "" {
		t.Errorf("held message kept after proceeding: %q", c.HeldMessage)
	}
	if held, _ := h.r.HoldBeforeSend(context.Background(), context.Background(), conv.ID, "next"); held {
		t.Error("held again after the operator proceeded")
	}
}

func TestUsageGate(t *testing.T) {
	h := newWrapupHarness(t)
	id := h.startBusy(t)
	h.r.mu.Lock()
	rc := h.r.processes[id]
	h.r.mu.Unlock()
	ctx := context.Background()

	if msg := h.r.usageGate(ctx, id); msg != gateBeforeUsage {
		t.Errorf("before any tool result = %q", msg)
	}
	rc.toolResulted.Store(true)
	start := time.Now()
	if msg := h.r.usageGate(ctx, id); msg != "" || time.Since(start) < usageGrace {
		t.Errorf("without a reading after the grace = %q after %s", msg, time.Since(start))
	}
	start = time.Now()
	if msg := h.r.usageGate(ctx, id); msg != "" || time.Since(start) >= usageGrace {
		t.Errorf("a session without readings is waited on again: %q after %s", msg, time.Since(start))
	}

	h.r.handleLine(id, rc, fmt.Appendf(nil, `{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","rateLimitType":"five_hour","utilization":0.96,"resetsAt":%d}}`,
		h.clock.Now().Add(2*time.Hour).Unix()))
	if msg := h.r.usageGate(ctx, id); msg != gateHeld {
		t.Errorf("after a first reading over the threshold that came after the grace = %q", msg)
	}
	waitFor(t, func() bool { return h.status(t, id) == ChatStatusHeld })
	if msg := h.r.usageGate(ctx, "unknown"); msg != "" {
		t.Errorf("unknown conversation = %q", msg)
	}
}

func TestRunnerKillAllSkipsTheGrace(t *testing.T) {
	h := newWrapupHarness(t)
	h.r.now = time.Now
	ignoring := writeFakeClaude(t, "trap '' INT TERM\nwhile read -r line; do printf '%s\\n' \"$line\" >> '"+h.received+"'; done\n")
	h.r.claudeBin = ignoring
	id := h.startBusy(t)

	start := time.Now()
	h.r.KillAll()
	if took := time.Since(start); took >= stopGracePeriod {
		t.Fatalf("KillAll took %s", took)
	}
	if h.r.Running(id) {
		t.Fatal("still running after KillAll")
	}
	if h.linesContaining("shutting down") != 0 {
		t.Error("KillAll gave a wrap-up")
	}
	conv, err := h.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.r.Start(context.Background(), conv.ID, "", "", ""); err == nil {
		t.Error("a start after KillAll was accepted")
	}
}
