package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	wrapupSource      = "web runner"
	wrapupTickEvery   = 10 * time.Second
	wrapupSignalTO    = 5 * time.Second
	wrapupResumeDelay = time.Minute
	shutdownPoll      = 250 * time.Millisecond
)

// budgetRefresh re-sends an unchanged budget level well inside
// tools.WrapupStaleAfter, since a budget row has no resets_at.
const budgetRefresh = tools.WrapupStaleAfter / 6

var runnerWindows = []string{tools.WindowFiveHour, tools.WindowSevenDay, tools.WindowBudget}

type windowState struct {
	level string
	pause bool
	at    time.Time
}

type convCalls struct {
	last     time.Time
	inflight int
}

// runnerWrapup is the runner's side of wrap-up: the level it last signaled
// per window, the conversations it messaged this episode, and when each
// conversation last called an ARTEX tool.
type runnerWrapup struct {
	store         tools.Store
	explorationID int64
	changed       func(level string)

	mu        sync.Mutex
	windows   map[string]windowState
	spend     float64
	spendRead bool
	spendAt   time.Time
	messaged  map[string]bool
	hardSince time.Time
	stopping  map[string]bool
	resumeAt  map[string]time.Time
	retries   map[string]int
	// rejected counts the usage limit's rejections of a conversation since it
	// last got any work done or the operator acted.
	rejected map[string]int
	// told has the conversations that got the wrap-up message because of
	// usage windows alone, with when the window resets. The turn they end next
	// is resumed after the reset, like one the limit stopped. A stop, message
	// or wrap-up from the operator ends that.
	told map[string]time.Time
	// early has the latest reset ahead of which a conversation was resumed
	// because a reading ended the wrap-up. Readings differ between accounts
	// and around a threshold, so that happens once per reset.
	early map[string]time.Time
	// resetSaid has the held conversations whose transcript says the limit
	// has reset, with when it did.
	resetSaid map[string]time.Time
	// shutdownRow is set while the manual hard StopAll signaled is in force.
	shutdownRow bool
	// decided is set when the operator chose to wrap up after a hold, so
	// later sessions this episode wrap up without asking again.
	decided bool
	// holding marks conversations between holdAtStart and the end of hold.
	holding map[string]bool

	callsMu sync.Mutex
	calls   map[string]*convCalls

	// holdMu is held while a conversation is set held and its pause notice
	// written, so a decision sees both or neither and does not skip it.
	holdMu sync.Mutex
	// afterHeld, for tests, runs between the two.
	afterHeld func(id string)
}

// SetWrapup lets the runner set the engagement's wrap-up state from its
// conversations' rate limits and spend, and act on it. changed gets the effective level after
// the runner changes a window's level.
func (r *Runner) SetWrapup(store tools.Store, explorationID int64, changed func(level string)) {
	r.wrapup = &runnerWrapup{
		store:         store,
		explorationID: explorationID,
		changed:       changed,
		windows:       map[string]windowState{},
		messaged:      map[string]bool{},
		stopping:      map[string]bool{},
		resumeAt:      map[string]time.Time{},
		retries:       map[string]int{},
		rejected:      map[string]int{},
		told:          map[string]time.Time{},
		early:         map[string]time.Time{},
		resetSaid:     map[string]time.Time{},
		holding:       map[string]bool{},
		calls:         map[string]*convCalls{},
	}
}

func (r *Runner) wrapupSettings() WrapupSettings {
	if r.settings == nil {
		return WrapupDefaults
	}
	return r.settings().WrapupSettings
}

// ToolCall records an ARTEX tool call by one of the runner's conversations,
// for the grace stop at hard. It is the MCP server's tool call hook.
func (r *Runner) ToolCall(identity string) func() {
	id, ok := strings.CutPrefix(identity, "chat/")
	if !ok {
		return func() {}
	}
	return r.busy(id)
}

// busy counts the conversation as active until the returned func is
// called: during an ARTEX tool call, and while a tool call waits for an
// operator's approval, which produces no output.
func (r *Runner) busy(id string) func() {
	w := r.wrapup
	if w == nil {
		return func() {}
	}
	w.callsMu.Lock()
	c := w.activity(id)
	c.inflight++
	c.last = r.now()
	w.callsMu.Unlock()
	return func() {
		w.callsMu.Lock()
		c.inflight--
		c.last = r.now()
		w.callsMu.Unlock()
	}
}

// activity returns id's entry, creating it. w.callsMu must be held.
func (w *runnerWrapup) activity(id string) *convCalls {
	c := w.calls[id]
	if c == nil {
		c = &convCalls{}
		w.calls[id] = c
	}
	return c
}

// touch records output from a conversation's process as activity, so a
// conversation working without ARTEX calls is not taken for quiet.
func (r *Runner) touch(id string) {
	w := r.wrapup
	if w == nil {
		return
	}
	w.callsMu.Lock()
	w.activity(id).last = r.now()
	w.callsMu.Unlock()
}

func (r *Runner) forgetActivity(id string) {
	w := r.wrapup
	if w == nil {
		return
	}
	w.callsMu.Lock()
	if c := w.calls[id]; c != nil && c.inflight == 0 {
		delete(w.calls, id)
	}
	w.callsMu.Unlock()
}

// quietSince is when the conversation last made an ARTEX call or wrote
// output, no earlier than from, and false while it is busy.
func (r *Runner) quietSince(id string, from time.Time) (time.Time, bool) {
	w := r.wrapup
	r.mu.Lock()
	if rc := r.processes[id]; rc != nil && rc.started.After(from) {
		from = rc.started
	}
	r.mu.Unlock()
	w.callsMu.Lock()
	defer w.callsMu.Unlock()
	if c := w.calls[id]; c != nil {
		if c.inflight > 0 {
			return time.Time{}, false
		}
		if c.last.After(from) {
			from = c.last
		}
	}
	return from, true
}

type windowLevel struct {
	window      string
	level       string
	pause       bool
	utilization float64
	resetsAt    *time.Time
}

// rateLimitLevels maps a rate_limit_event to a level for each usage window
// it reports. A rejected window is hard. A window at soft or hard whose
// reset is under tools.WrapupNearReset away is hard with pause set: new claims
// stop until the reset, but conversations are not wound down.
func rateLimitLevels(rl *ChatRateLimit, th tools.WrapupThresholds, now time.Time) []windowLevel {
	var out []windowLevel
	for _, name := range []string{tools.WindowFiveHour, tools.WindowSevenDay} {
		cw, ok := rl.Windows[name]
		if !ok {
			if rl.RateLimitType != name {
				continue
			}
			cw = ChatRateWindow{Status: rl.Status, ResetsAt: rl.ResetsAt}
			switch {
			case rl.Utilization != nil:
				cw.Utilization = *rl.Utilization
			case rl.Status == "rejected":
				cw.Utilization = 1
			default:
				continue
			}
		}
		wl := windowLevel{window: name, utilization: min(max(cw.Utilization, 0), 1)}
		wl.level = th.WrapupLevelForUtilization(name, wl.utilization)
		if cw.Status == "rejected" {
			wl.level = tools.WrapupHard
		}
		if cw.ResetsAt > 0 {
			at := time.Unix(cw.ResetsAt, 0)
			wl.resetsAt = &at
			if wl.level != tools.WrapupNone && at.Sub(now) < tools.WrapupNearReset {
				wl.level, wl.pause = tools.WrapupHard, true
			}
		}
		out = append(out, wl)
	}
	return out
}

func wrapupReason(wl windowLevel) string {
	name := map[string]string{
		tools.WindowFiveHour: "the five-hour usage limit",
		tools.WindowSevenDay: "the weekly usage limit",
		tools.WindowBudget:   "the web runner spend budget",
	}[wl.window]
	switch {
	case wl.pause:
		return name + " resets in under ten minutes; new claims pause until then"
	case wl.level == tools.WrapupHard:
		return name + " is used up or nearly so"
	}
	return name + " is nearly used"
}

// signalWindow sends wl unless it repeats a clear. w.mu must be held.
func (r *Runner) signalWindow(ctx context.Context, wl windowLevel) (*tools.Wrapup, error) {
	w := r.wrapup
	prev, known := w.windows[wl.window]
	if known && prev.level == tools.WrapupNone && wl.level == tools.WrapupNone {
		return nil, nil
	}
	sig := tools.WrapupSignal{Level: wl.level, Window: wl.window, Source: wrapupSource, ResetsAt: wl.resetsAt}
	if wl.level != tools.WrapupNone {
		u := wl.utilization
		sig.Reason, sig.Utilization = wrapupReason(wl), &u
	}
	state, err := tools.SignalWrapup(ctx, w.store, w.explorationID, sig)
	if err != nil {
		return nil, err
	}
	w.windows[wl.window] = windowState{level: wl.level, pause: wl.pause, at: r.now()}
	if (known || wl.level != tools.WrapupNone) && (prev.level != wl.level || prev.pause != wl.pause) && w.changed != nil {
		w.changed(state.Level)
	}
	return state, nil
}

func logWrapupError(err error) {
	if errors.Is(err, tools.ErrWrapupDisabled) {
		slog.Debug("runner wrap-up signal ignored", "err", err)
		return
	}
	slog.Warn("runner wrap-up signal failed", "err", err)
}

// wrapupRateLimit signals each window rl reports and acts on the result.
// holdID is the conversation whose first reading this is, or empty; see
// holdAtStart.
func (r *Runner) wrapupRateLimit(holdID string, rl *ChatRateLimit) {
	w := r.wrapup
	if w == nil || rl == nil {
		return
	}
	s := r.wrapupSettings()
	ctx, cancel := context.WithTimeout(context.Background(), wrapupSignalTO)
	defer cancel()
	levels := rateLimitLevels(rl, s.thresholds(), r.now())
	var state *tools.Wrapup
	w.mu.Lock()
	for _, wl := range levels {
		st, err := r.signalWindow(ctx, wl)
		if err != nil {
			w.mu.Unlock()
			logWrapupError(err)
			return
		}
		if st != nil {
			state = st
		}
	}
	held := false
	if holdID != "" && state != nil {
		held = r.holdAtStart(holdID, state)
	}
	w.mu.Unlock()
	if held {
		go r.hold(holdID, actionLevel(state, r.now()), lastUsageReset(state))
	}
	if state != nil {
		r.actOnWrapup(state, s)
	}
}

// holdAtStart reports whether a conversation whose session starts over a
// wrap-up threshold should wait for the operator instead of wrapping up:
// one of the runner's windows is active, the operator has not chosen yet
// this episode, and nobody asked for the wrap-up by hand. It marks the
// conversation messaged and stopping, so actOnWrapup leaves it to hold.
// w.mu must be held.
func (r *Runner) holdAtStart(id string, state *tools.Wrapup) bool {
	w := r.wrapup
	if !r.undecidedWrapup(state) {
		return false
	}
	w.messaged[id] = true
	w.stopping[id] = true
	w.holding[id] = true
	return true
}

// undecidedWrapup reports whether one of the runner's windows has the
// engagement wrapping up, nobody asked for it by hand, and the operator has
// not chosen this episode. w.mu must be held.
func (r *Runner) undecidedWrapup(state *tools.Wrapup) bool {
	if r.wrapup.decided || actionLevel(state, r.now()).Level == tools.WrapupNone {
		return false
	}
	return !slices.ContainsFunc(state.Windows, func(row tools.WrapupRow) bool { return row.Window == tools.WindowManual })
}

// HoldBeforeSend holds a message sent while the stored wrap-up state is
// already one the operator must choose about, before it reaches claude, so
// the session does not start working first. The message is kept and sent if
// the operator proceeds. It reports whether it held the message, which it does
// not once stopped has ended. After an error the message must not be sent.
func (r *Runner) HoldBeforeSend(ctx, stopped context.Context, id, text string) (bool, error) {
	w := r.wrapup
	if w == nil || !tools.WrapupAutomatic {
		return false, nil
	}
	state, err := tools.CurrentWrapup(ctx, w.store, w.explorationID)
	if err != nil {
		slog.Warn("reading wrap-up before a send", "err", err)
		return false, nil
	}
	w.mu.Lock()
	held := r.undecidedWrapup(state)
	w.mu.Unlock()
	if !held {
		return false, nil
	}
	slog.Info("holding a message sent over a wrap-up threshold", "conversation", id)
	return r.markHeld(stopped, id, actionLevel(state, r.now()), lastUsageReset(state), func(c *Conversation) {
		if c.HeldMessage != "" {
			c.HeldMessage += "\n\n"
		}
		c.HeldMessage += text
	})
}

// hold stops a conversation held by holdAtStart, marks it held, and puts
// the choice in its transcript.
func (r *Runner) hold(id string, row tools.WrapupRow, last *time.Time) {
	w := r.wrapup
	defer func() {
		w.mu.Lock()
		delete(w.stopping, id)
		delete(w.holding, id)
		w.mu.Unlock()
	}()
	// The gate comes first: an operator's stop from here on ends stopped, and
	// one before it has marked the process.
	_, stopped := r.sendGate(id)
	if r.stopping(id) {
		return
	}
	slog.Info("holding a conversation that started over a wrap-up threshold", "conversation", id, "window", row.Window, "wrapup_level", row.Level)
	r.stopProcess(id)
	_, _ = r.markHeld(stopped, id, row, last, nil)
}

// markHeld sets the conversation held, applying also to it, and puts the
// choice in its transcript, unless the operator has stopped it. last is when
// the last usage window in force resets.
func (r *Runner) markHeld(stopped context.Context, id string, row tools.WrapupRow, last *time.Time, also func(*Conversation)) (bool, error) {
	w := r.wrapup
	w.holdMu.Lock()
	defer w.holdMu.Unlock()
	held := false
	hold := &ChatWrapupHold{
		Level: row.Level, Window: row.Window, Reason: row.Reason,
		Utilization: row.Utilization, ResetsAt: row.ResetsAt, LastReset: last,
	}
	if _, err := r.store.Update(id, func(c *Conversation) {
		if held = stopped.Err() == nil; !held {
			return
		}
		c.Status, c.Hold = ChatStatusHeld, hold
		if also != nil {
			also(c)
		}
	}); err != nil {
		slog.Warn("marking a conversation held", "conversation", id, "err", err)
		return false, err
	}
	if !held {
		return false, nil
	}
	w.mu.Lock()
	delete(w.resetSaid, id)
	delete(w.retries, id)
	w.mu.Unlock()
	if w.afterHeld != nil {
		w.afterHeld(id)
	}
	r.publishStatus(id, ChatStatusHeld)
	r.emit(id, ChatEvent{
		Kind:   ChatKindWrapupHold,
		Text:   fmt.Sprintf("Paused: %s, so ARTEX would wrap up this engagement and refuse new work. Choose whether to proceed.", row.Reason),
		Wrapup: hold,
	})
	return true, nil
}

// Wrap-up decisions an operator makes about held conversations.
const (
	WrapupDecisionProceed = "proceed"
	WrapupDecisionWrapup  = "wrapup"
)

var errWrapupByHand = errors.New("a wrap-up was requested by hand; clear it on the Tasks page to proceed")

const proceedMessage = "The operator chose to proceed despite the usage limit. Carry on with what you were asked to do."

// WrapupDecided reports whether the operator chose to wrap up this episode.
func (r *Runner) WrapupDecided() bool {
	w := r.wrapup
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.decided
}

// DecideWrapup applies the operator's choice for a session that starts
// over a wrap-up threshold, then resumes held conversations with it: the
// one it was made in, clicked, and those HeldByDecision releases. Proceed
// clears the wrap-up, which also keeps the usage windows from setting it
// again until they reset; it is refused while a wrap-up asked for by hand
// counts. Wrap up keeps it and sends the checklist.
func (r *Runner) DecideWrapup(ctx context.Context, decision, clicked string) (*tools.Wrapup, error) {
	w := r.wrapup
	if w == nil {
		return nil, errors.New("wrap-up is not set up for the runner")
	}
	state, err := tools.CurrentWrapup(ctx, w.store, w.explorationID)
	if err != nil {
		return nil, err
	}
	var text string
	switch decision {
	case WrapupDecisionProceed:
		if slices.ContainsFunc(state.Windows, func(row tools.WrapupRow) bool { return row.Window == tools.WindowManual }) {
			return nil, errWrapupByHand
		}
		if state.Active() {
			if state, err = tools.SignalWrapup(ctx, w.store, w.explorationID, tools.WrapupSignal{
				Level: tools.WrapupNone, Window: tools.WindowManual, Source: tools.OriginWebUI,
			}); err != nil {
				return nil, err
			}
			if w.changed != nil {
				w.changed(state.Level)
			}
		}
		text = proceedMessage
	case WrapupDecisionWrapup:
		reason := state.Reason
		if reason == "" {
			reason = "the operator chose to wrap up"
		}
		text = wrapupMessage(reason)
	default:
		return nil, fmt.Errorf("%w: decision must be %s or %s", tools.ErrInvalidWrapup, WrapupDecisionProceed, WrapupDecisionWrapup)
	}
	w.mu.Lock()
	w.decided = decision == WrapupDecisionWrapup && state.Active()
	w.mu.Unlock()
	if decision == WrapupDecisionWrapup {
		r.dropWindDowns("you chose to wrap up")
	}

	released, err := r.heldReleased(clicked)
	if err != nil {
		return nil, err
	}
	// First, so that the others cannot take the last place under the limit.
	r.resumeHeld(clicked, text, decision == WrapupDecisionProceed, true)
	for _, id := range released {
		r.resumeHeld(id, text, decision == WrapupDecisionProceed, false)
	}
	return state, nil
}

// heldReleased lists the held conversations other than clicked that a
// decision releases. Resuming them must wait until holdMu is released, as a
// send can hold a conversation again.
func (r *Runner) heldReleased(clicked string) ([]string, error) {
	w := r.wrapup
	w.holdMu.Lock()
	defer w.holdMu.Unlock()
	convs, err := r.store.List()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range convs {
		if c.Status == ChatStatusHeld && c.ID != clicked && r.recentHold(c.ID) {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

// recentHold reports whether ARTEX may still let a held conversation go on by
// itself. An older one goes on only with a click of its own.
func (r *Runner) recentHold(id string) bool {
	reset, _, ok := r.usageHold(id)
	return ok && r.now().Sub(reset) < autoResumeMax
}

// HeldByDecision splits the held conversations into those a decision made
// anywhere releases and those that wait for their own.
func (r *Runner) HeldByDecision() (released, waiting []string) {
	if w := r.wrapup; w != nil {
		w.holdMu.Lock()
		defer w.holdMu.Unlock()
	}
	convs, err := r.store.List()
	if err != nil {
		slog.Warn("listing held conversations", "err", err)
		return nil, nil
	}
	for _, c := range convs {
		switch {
		case c.Status != ChatStatusHeld:
		case r.recentHold(c.ID):
			released = append(released, c.ID)
		default:
			waiting = append(waiting, c.ID)
		}
	}
	return released, waiting
}

// resumeHeld sends a held conversation text, or, with keepMessage, the
// message it held when it has one. One that was not clicked stays held when
// the limit on running conversations leaves no place for it.
func (r *Runner) resumeHeld(id, text string, keepMessage, clicked bool) {
	ctx, unlock := r.lockSend(id)
	defer unlock()
	c, err := r.store.Get(id)
	if err != nil || c.Status != ChatStatusHeld {
		return
	}
	if !clicked && errors.Is(r.Start(ctx, id, c.Model, c.Agent, c.SystemPrompt), ErrRunnerAtCapacity) {
		return
	}
	w := r.wrapup
	w.mu.Lock()
	w.messaged[id] = true
	w.mu.Unlock()
	if err := r.clearHeldMessage(id); err != nil {
		slog.Warn("clearing a held message", "conversation", id, "err", err)
		r.emit(id, ChatEvent{Kind: ChatKindError, IsError: true, Text: fmt.Sprintf("Could not resume the conversation: %v.", err)})
		return
	}
	r.sendHeld(ctx, c, text, keepMessage)
}

// clearHeldMessage comes before the message is sent. When it fails, the
// conversation must stay held: one that went on all the same would be sent the
// message again at every check.
func (r *Runner) clearHeldMessage(id string) error {
	_, err := r.store.Update(id, func(c *Conversation) { c.HeldMessage = "" })
	return err
}

// sendHeld is resumeHeld once the caller has the send lock, has read c and has
// cleared its held message.
func (r *Runner) sendHeld(ctx context.Context, c *Conversation, text string, keepMessage bool) {
	id := c.ID
	send, emit := text, true
	if c.HeldMessage != "" && keepMessage {
		send, emit = c.HeldMessage, false
	}
	if c.HeldMessage != "" && !keepMessage {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: heldDroppedNotice(c.HeldMessage)})
	}
	if err := r.resumeWith(ctx, c, send, emit); err != nil {
		slog.Warn("resuming a held conversation", "conversation", id, "err", err)
		_ = r.forceIdle(id)
		if errors.Is(err, errSendStopped) {
			if !emit {
				r.undelivered(id, err)
			}
			return
		}
		msg := fmt.Sprintf("Could not resume the conversation: %v.", err)
		if !emit && !errors.Is(err, errSendTimeout) {
			msg += " Claude did not get your last message; send it again."
		}
		r.emit(id, ChatEvent{Kind: ChatKindError, IsError: true, Text: msg})
	}
}

// heldDroppedNotice says that a message the transcript shows was on hold and
// will not be sent any more.
func heldDroppedNotice(message string) string {
	return "This message was on hold and Claude never got it. Send it again if it still matters:\n\n" + message
}

// chatSpend is the runner's spend over every conversation in the store.
func chatSpend(store *ChatStore) (float64, error) {
	convs, err := store.List()
	if err != nil {
		return 0, err
	}
	var total float64
	for _, c := range convs {
		events, err := store.Events(c.ID, 0)
		if err != nil {
			continue
		}
		var last float64
		for _, ev := range events {
			if ev.Kind == ChatKindResult && ev.Usage != nil {
				total += turnCost(last, ev.Usage)
				last = ev.Usage.CostUSD
			}
		}
	}
	return total, nil
}

// signalBudget compares the spend with the budget and signals window budget
// when its level changes or is due a refresh. The spend is read in full at
// first and then every budgetRefresh, so deleted conversations drop out;
// results in between add their turn cost. The first call after a start
// always signals, so a budget turned off clears a row an earlier process
// stored. w.mu must be held.
func (r *Runner) signalBudget(ctx context.Context, s WrapupSettings) (*tools.Wrapup, error) {
	w := r.wrapup
	now := r.now()
	prev, known := w.windows[tools.WindowBudget]
	wl := windowLevel{window: tools.WindowBudget, level: tools.WrapupNone}
	if s.BudgetUSD > 0 {
		if !w.spendRead || now.Sub(w.spendAt) >= budgetRefresh {
			spend, err := chatSpend(r.store)
			if err != nil {
				return nil, err
			}
			w.spend, w.spendRead, w.spendAt = spend, true, now
		}
		share := w.spend / s.BudgetUSD
		wl.utilization = math.Min(share, 1)
		wl.level = s.thresholds().WrapupLevelForUtilization(tools.WindowBudget, share)
	}
	if known && prev.level == wl.level && (wl.level == tools.WrapupNone || now.Sub(prev.at) < budgetRefresh) {
		return nil, nil
	}
	return r.signalWindow(ctx, wl)
}

func (r *Runner) wrapupBudget(s WrapupSettings) {
	w := r.wrapup
	ctx, cancel := context.WithTimeout(context.Background(), wrapupSignalTO)
	defer cancel()
	w.mu.Lock()
	state, err := r.signalBudget(ctx, s)
	w.mu.Unlock()
	if err != nil {
		logWrapupError(err)
		return
	}
	if state != nil {
		r.actOnWrapup(state, s)
	}
}

// wrapupResult adds a turn's cost to the spend and, for a turn that hit the
// usage limit, schedules the conversation's resume at the reset.
func (r *Runner) wrapupResult(id string, res *ChatEvent) {
	w := r.wrapup
	if w == nil {
		return
	}
	s := r.wrapupSettings()
	if res.APIError == "usage_limit_reached" {
		r.scheduleAfterLimit(id, s.Resume)
	} else if !res.IsError {
		r.madeProgress(id)
	}
	if res.Usage != nil && res.Usage.TurnCostUSD != nil {
		w.mu.Lock()
		if w.spendRead {
			w.spend += *res.Usage.TurnCostUSD
		}
		w.mu.Unlock()
	}
	r.wrapupBudget(s)
	r.windDownEnded(id, res, s.Resume)
}

// maxRejections is how often in a row the usage limit may reject a
// conversation before ARTEX stops resuming it.
const maxRejections = 6

// scheduleAfterLimit schedules the resume of a conversation the usage limit
// rejected. When the reported reset has passed already, the reading is old or
// a clock is off, so it waits rather than try again at once.
func (r *Runner) scheduleAfterLimit(id string, resume bool) {
	c, err := r.store.Get(id)
	if err != nil || c.Health == nil {
		return
	}
	at := limitResetsAt(c.Health.RateLimit)
	if at == 0 {
		return
	}
	reset, now := time.Unix(at, 0), r.now()
	if !reset.After(now) {
		reset = now.Add(tools.WrapupNearReset)
	}
	w := r.wrapup
	w.mu.Lock()
	w.rejected[id]++
	n := w.rejected[id]
	delete(w.told, id)
	if n < maxRejections {
		w.resumeAt[id] = reset
	} else {
		delete(w.resumeAt, id)
	}
	w.mu.Unlock()
	if n == maxRejections && resume {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: fmt.Sprintf("The usage limit rejected this conversation %d times in a row, so ARTEX does not resume it by itself any more. Send a message to go on.", n)})
	}
}

// madeProgress starts the count of rejections afresh.
func (r *Runner) madeProgress(id string) {
	w := r.wrapup
	if w == nil {
		return
	}
	w.mu.Lock()
	delete(w.rejected, id)
	w.mu.Unlock()
}

// windDownEnded marks a conversation limited when it ended its turn after the
// wrap-up message for a usage window, so that it is resumed after the reset.
// A refused turn is never resumed, and one that failed did not wind down.
func (r *Runner) windDownEnded(id string, res *ChatEvent, resume bool) {
	w := r.wrapup
	w.mu.Lock()
	reset, told := w.told[id]
	_, scheduled := w.resumeAt[id]
	w.mu.Unlock()
	switch {
	case !told || r.shuttingDown.Load():
		return
	case res.StopReason == refusalStop:
		r.dropWindDown(id, "the model refused its last turn")
		return
	case res.IsError && scheduled:
		r.dropWindDown(id, "its last turn failed")
		return
	case res.IsError || !resume:
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), wrapupSignalTO)
	defer cancel()
	state, err := tools.CurrentWrapup(ctx, w.store, w.explorationID)
	if err != nil {
		slog.Warn("reading wrap-up after a turn", "conversation", id, "err", err)
		return
	}
	at, ok := usageReset(state, reset, r.now())
	if !ok {
		return
	}
	w.mu.Lock()
	// The operator may have stopped it or sent a message since the turn ended.
	if _, told = w.told[id]; !told {
		w.mu.Unlock()
		return
	}
	limited := false
	if _, err := r.store.Update(id, func(c *Conversation) {
		if limited = c.Status == ChatStatusIdle; limited {
			c.Status = ChatStatusLimited
		}
	}); err != nil || !limited {
		w.mu.Unlock()
		return
	}
	known := w.resumeAt[id].Equal(at)
	w.resumeAt[id] = at
	w.mu.Unlock()
	r.publishStatus(id, ChatStatusLimited)
	if !known {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: windDownPrefix + " ARTEX resumes this conversation once the limit has reset, after " + resumeTime(at) + ". Stop it or send a message to prevent that."})
	}
}

// onlyUsage reports whether nothing but usage windows has the engagement
// wrapping up.
func onlyUsage(state *tools.Wrapup) bool {
	return !slices.ContainsFunc(state.Windows, func(row tools.WrapupRow) bool { return !tools.UsageWindow(row.Window) })
}

// usageReset is when a conversation told to wrap up for a window that resets
// at told may go on: once every usage window in force has reset, or told when
// they all just have. It is false when anything else asks for a wrap-up, a
// window's reset is unknown, the wrap-up ended other than by the reset, or
// the reset is long past, so that the turn went on after the wrap-up.
func usageReset(state *tools.Wrapup, told, now time.Time) (time.Time, bool) {
	if !state.Active() {
		last := state.Last
		since := now.Sub(told)
		return told, last != nil && tools.UsageWindow(last.Window) && last.EndedBy == "expired" && since >= 0 && since < tools.WrapupNearReset
	}
	if at := lastUsageReset(state); at != nil {
		return *at, true
	}
	return time.Time{}, false
}

// lastUsageReset is when the last window of an active state resets, or nil
// when anything but usage windows counts or a reset is unknown.
func lastUsageReset(state *tools.Wrapup) *time.Time {
	if !onlyUsage(state) {
		return nil
	}
	var at *time.Time
	for _, row := range state.Windows {
		if row.ResetsAt == nil {
			return nil
		}
		if at == nil || row.ResetsAt.After(*at) {
			at = row.ResetsAt
		}
	}
	return at
}

const (
	windDownPrefix = "Claude wrapped up for the usage limit."
	noResumePrefix = "ARTEX will not resume this conversation by itself"
)

func resumeTime(at time.Time) string { return tools.ResetTime(at, "Jan 2 at 15:04 UTC") }

// dropWindDowns gives up resuming the conversations that wound down for a
// usage window, once something else ends the work.
func (r *Runner) dropWindDowns(why string) {
	w := r.wrapup
	w.mu.Lock()
	ids := slices.Collect(maps.Keys(w.told))
	w.mu.Unlock()
	for _, id := range ids {
		r.dropWindDown(id, why)
	}
}

func (r *Runner) dropWindDown(id, why string) {
	w := r.wrapup
	w.mu.Lock()
	_, scheduled := w.resumeAt[id]
	delete(w.told, id)
	delete(w.resumeAt, id)
	delete(w.retries, id)
	w.mu.Unlock()
	if scheduled {
		r.withdrawResume(id, why)
	}
}

// withdrawResume takes back the resume the transcript announced.
func (r *Runner) withdrawResume(id, why string) {
	idle := false
	if _, err := r.store.Update(id, func(c *Conversation) {
		if idle = c.Status == ChatStatusLimited; idle {
			c.Status = ChatStatusIdle
		}
	}); err != nil {
		return
	}
	if idle {
		r.publishStatus(id, ChatStatusIdle)
	}
	r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: noResumePrefix + " after all: " + why + "."})
}

// resumeAnnounced reports whether the transcript of a conversation still
// announces a resume.
func (r *Runner) resumeAnnounced(id string) bool {
	evs, err := r.store.Events(id, 0)
	if err != nil {
		slog.Warn("reading a limited conversation", "conversation", id, "err", err)
		return false
	}
	for _, ev := range slices.Backward(evs) {
		switch {
		case ev.Kind == ChatKindUser, ev.Kind == ChatKindNotice && strings.HasPrefix(ev.Text, noResumePrefix):
			return false
		case ev.Kind == ChatKindNotice && strings.HasPrefix(ev.Text, windDownPrefix):
			return true
		}
	}
	return false
}

// followResets keeps the scheduled resumes to the usage windows as they move,
// come and go. It leaves alone a conversation whose own reset came before the
// wrap-up in force, so a later one does not make an old resume recent.
func (r *Runner) followResets(state *tools.Wrapup) {
	w := r.wrapup
	now := r.now()
	at := lastUsageReset(state)
	if !state.Active() {
		if last := state.Last; last == nil || !tools.UsageWindow(last.Window) || last.EndedBy != wrapupSource {
			return
		}
		// A reading below the threshold ended the wrap-up before the reset.
		at = &now
	}
	if at == nil {
		return
	}
	moved := map[string]time.Time{}
	w.mu.Lock()
	for id, was := range w.resumeAt {
		_, told := w.told[id]
		if !state.Active() {
			if told && now.Before(was) && was.Sub(w.early[id]) >= time.Minute {
				w.resumeAt[id], w.early[id], moved[id] = now, was, now
			}
			continue
		}
		if !slices.ContainsFunc(state.Windows, func(row tools.WrapupRow) bool { return row.SetAt != nil && !row.SetAt.After(was) }) {
			continue
		}
		if told {
			w.resumeAt[id] = *at
			if at.Sub(was).Abs() >= time.Minute {
				moved[id] = *at
			}
		} else if now.After(was) {
			w.resumeAt[id] = now
		}
	}
	w.mu.Unlock()
	for id, at := range moved {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: "The usage limit moved. ARTEX now resumes this conversation after " + resumeTime(at) + "."})
	}
}

// limitResetsAt is when the window that rejected the conversation resets.
func limitResetsAt(rl *ChatRateLimit) int64 {
	if rl == nil {
		return 0
	}
	var at int64
	for _, cw := range rl.Windows {
		if cw.Status == "rejected" && cw.ResetsAt > at {
			at = cw.ResetsAt
		}
	}
	if at == 0 {
		at = rl.ResetsAt
	}
	return at
}

// actionLevel is the highest level among the runner's own windows that
// count. Other windows, such as an operator's request, are left to the
// agents. A window that resets within tools.WrapupNearReset only pauses new
// claims, so it is skipped; reading that from the row keeps the rule across
// restarts and other serve processes, and applies it as a reset nears.
func actionLevel(state *tools.Wrapup, now time.Time) tools.WrapupRow {
	best := tools.WrapupRow{Level: tools.WrapupNone}
	for _, row := range state.Windows {
		if !slices.Contains(runnerWindows, row.Window) || !row.ActiveAt(now) {
			continue
		}
		if row.ResetsAt != nil && row.ResetsAt.Sub(now) < tools.WrapupNearReset {
			continue
		}
		if best.Level == tools.WrapupNone || row.Outranks(best) {
			best = row
		}
	}
	return best
}

func (r *Runner) runningIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for id, rc := range r.processes {
		if !rc.exited.Load() {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// inTurn reports whether the conversation is running and mid-turn. Only
// those are messaged or stopped: an idle one is doing no work to wrap up.
func (r *Runner) inTurn(id string) bool {
	if !r.Running(id) {
		return false
	}
	c, err := r.store.Get(id)
	return err == nil && c.Status == ChatStatusRunning
}

// actOnWrapup sends each conversation in a turn the wrap-up message once
// per episode and, at hard, stops each one in a turn that has been quiet
// for the grace period.
func (r *Runner) actOnWrapup(state *tools.Wrapup, s WrapupSettings) {
	w := r.wrapup
	now := r.now()
	grace := time.Duration(s.GraceSeconds) * time.Second
	w.mu.Lock()
	row := actionLevel(state, now)
	if row.Level == tools.WrapupNone {
		clear(w.messaged)
		w.decided = false
		w.hardSince = time.Time{}
		w.mu.Unlock()
		return
	}
	if row.Level != tools.WrapupHard {
		w.hardSince = time.Time{}
	} else if w.hardSince.IsZero() {
		w.hardSince = now
	}
	hardSince := w.hardSince
	var message, stop []string
	for _, id := range r.runningIDs() {
		if !r.inTurn(id) {
			continue
		}
		if !w.messaged[id] {
			w.messaged[id] = true
			message = append(message, id)
			if !w.decided && row.ResetsAt != nil && onlyUsage(state) {
				w.told[id] = *row.ResetsAt
			}
		}
		if row.Level != tools.WrapupHard || w.stopping[id] {
			continue
		}
		if r.quietFor(id, hardSince, now, grace) {
			w.stopping[id] = true
			stop = append(stop, id)
		}
	}
	w.mu.Unlock()
	for _, id := range message {
		r.sendWrapupMessage(id, row.Reason)
	}
	for _, id := range stop {
		go r.graceStop(id, row, grace, hardSince)
	}
}

func (r *Runner) quietFor(id string, from, now time.Time, grace time.Duration) bool {
	since, quiet := r.quietSince(id, from)
	return quiet && now.Sub(since) >= grace
}

func wrapupMessage(reason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ARTEX is wrapping up this engagement: %s. Finish the step you are on, then work through this checklist:", reason)
	for i, step := range tools.WrapupChecklist {
		fmt.Fprintf(&b, "\n%d. %s", i+1, step)
	}
	return b.String()
}

func (r *Runner) sendWrapupMessage(id, reason string) {
	text := wrapupMessage(reason)
	r.emit(id, ChatEvent{Kind: ChatKindUser, Text: text})
	if err := r.sendBounded(id, text); err != nil {
		slog.Warn("sending the wrap-up message", "conversation", id, "err", err)
	}
}

const sendTimeout = 2 * time.Second

var errSendTimeout = errors.New("claude did not read its input in time")

// sendBounded is Send with a deadline, since a process that stops reading
// stdin would otherwise block the write once the pipe fills.
func (r *Runner) sendBounded(id, text string) error {
	errc := make(chan error, 1)
	go func() { errc <- r.Send(id, text) }()
	select {
	case err := <-errc:
		return err
	case <-time.After(sendTimeout):
		return errSendTimeout
	}
}

// graceStop stops a conversation that went quiet at hard, after checking
// again that it is still in a turn and quiet. One stopped for a usage
// window is marked limited, to resume at the reset.
func (r *Runner) graceStop(id string, row tools.WrapupRow, grace time.Duration, hardSince time.Time) {
	w := r.wrapup
	defer func() {
		w.mu.Lock()
		delete(w.stopping, id)
		w.mu.Unlock()
	}()
	_, stopped := r.sendGate(id)
	if r.stopping(id) || !r.inTurn(id) || !r.quietFor(id, hardSince, r.now(), grace) {
		return
	}
	slog.Info("stopping a conversation quiet at hard wrap-up", "conversation", id, "window", row.Window, "grace", grace)
	r.stopProcess(id)
	r.emit(id, ChatEvent{Kind: ChatKindError, Text: fmt.Sprintf("Stopped by wrap-up: no activity for %s while %s.", grace, row.Reason)})
	if row.ResetsAt == nil || row.Window == tools.WindowBudget {
		return
	}
	limited := false
	if _, err := r.store.Update(id, func(c *Conversation) {
		if limited = stopped.Err() == nil; limited {
			c.Status = ChatStatusLimited
		}
	}); err != nil || !limited {
		return
	}
	r.publishStatus(id, ChatStatusLimited)
	w.mu.Lock()
	w.resumeAt[id] = *row.ResetsAt
	delete(w.told, id)
	w.mu.Unlock()
}

// RunWrapup re-checks wrap-up every wrapupTickEvery until ctx ends: it
// refreshes the budget, applies the grace stop, and resumes limited
// conversations when ARTEX_WRAPUP_RESUME is on.
func (r *Runner) RunWrapup(ctx context.Context) {
	if r.wrapup == nil {
		return
	}
	t := time.NewTicker(wrapupTickEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.checkWrapup(ctx)
		}
	}
}

func (r *Runner) checkWrapup(ctx context.Context) {
	w := r.wrapup
	s := r.wrapupSettings()
	r.wrapupBudget(s)
	readCtx, cancel := context.WithTimeout(ctx, wrapupSignalTO)
	defer cancel()
	state, err := tools.CurrentWrapup(readCtx, w.store, w.explorationID)
	if err != nil {
		slog.Warn("reading wrap-up state", "err", err)
		return
	}
	r.actOnWrapup(state, s)
	if state.Active() && !onlyUsage(state) {
		r.dropWindDowns("the engagement is wrapping up for another reason")
	}
	if r.shuttingDown.Load() {
		return
	}
	r.followResets(state)
	if s.Resume {
		r.resumeLimited(state)
	} else {
		r.dropWindDowns("automatic resume is turned off")
	}
	r.releaseHeld(state, s.Resume)
}

// autoResumeMax is how long after the reset a conversation may still go on by
// itself. By then the operator, the engagement or the setting may have changed,
// so an older one waits for the operator.
const autoResumeMax = 24 * time.Hour

const (
	heldResetNotice = "The usage limit that paused this conversation has reset. Choose Proceed anyway to go on."
	heldOldNotice   = "The usage limit that paused this conversation reset more than a day ago, so ARTEX does not go on by itself any more. Choose Proceed anyway to go on."
)

// releaseHeld lets the conversations held for a usage window go on once it
// has reset and nothing asks for a wrap-up. Without resume, or more than
// autoResumeMax later, it only says so, and the choice stays open. The hold is
// stored with the conversation, so this works after a restart too.
func (r *Runner) releaseHeld(state *tools.Wrapup, resume bool) {
	if state.Active() {
		return
	}
	convs, err := r.store.List()
	if err != nil {
		slog.Warn("listing held conversations", "err", err)
		return
	}
	w := r.wrapup
	for _, c := range convs {
		if c.Status != ChatStatusHeld {
			continue
		}
		w.mu.Lock()
		reset, said := w.resetSaid[c.ID]
		retries := w.retries[c.ID]
		w.mu.Unlock()
		// Another serve on this directory can have held it again since.
		if !said || c.Hold != nil && !holdReset(c.Hold).Equal(reset) {
			var ok bool
			if reset, said, ok = r.usageHold(c.ID); !ok {
				continue
			}
		}
		if r.now().Before(reset.Add(wrapupResumeDelay + resumeBackoff(retries))) {
			continue
		}
		old := r.now().Sub(reset) >= autoResumeMax
		if resume && !old {
			r.resumeAfterHold(c.ID)
			continue
		}
		if !said {
			text := heldResetNotice
			if old {
				text = heldOldNotice
			}
			r.emit(c.ID, ChatEvent{Kind: ChatKindNotice, Text: text})
		}
		w.mu.Lock()
		w.resetSaid[c.ID] = reset
		w.mu.Unlock()
	}
}

// usageHold returns when the usage windows a conversation is held for have
// reset, and whether its transcript says so. It is false for a hold over the
// budget, or one whose reset is unknown.
func (r *Runner) usageHold(id string) (reset time.Time, said, ok bool) {
	c, err := r.store.Get(id)
	var evs []ChatEvent
	if err == nil {
		evs, err = r.store.Events(id, 0)
	}
	if err != nil {
		slog.Warn("reading a held conversation", "conversation", id, "err", err)
		return time.Time{}, false, false
	}
	hold := c.Hold
	for _, ev := range slices.Backward(evs) {
		if ev.Kind == ChatKindNotice && (ev.Text == heldResetNotice || ev.Text == heldOldNotice) {
			said = true
		}
		if hold == nil && ev.Kind == ChatKindNotice && ev.Text == damagedNotice {
			break // It may have been a later hold, which is not known to reset.
		}
		if ev.Kind == ChatKindWrapupHold && ev.Wrapup != nil {
			hold = cmp.Or(hold, ev.Wrapup)
			// With the notice of this hold lost, ev is an earlier one's, and so
			// can be what was said.
			said = said && holdReset(ev.Wrapup).Equal(holdReset(hold))
			break
		}
	}
	reset = holdReset(hold)
	return reset, said, !reset.IsZero()
}

// holdReset is when the usage windows of a hold have reset, or zero for a hold
// over the budget or one whose reset is unknown.
func holdReset(hold *ChatWrapupHold) time.Time {
	if hold == nil || !tools.UsageWindow(hold.Window) || hold.ResetsAt == nil {
		return time.Time{}
	}
	return *cmp.Or(hold.LastReset, hold.ResetsAt)
}

// resumeAfterHold sends a held conversation the message it holds, or the
// resume message. When claude cannot be started, the conversation stays held
// and is tried again later.
func (r *Runner) resumeAfterHold(id string) {
	g, stopped := r.sendGate(id)
	if !g.TryLock() {
		return
	}
	defer g.Unlock()
	c, err := r.store.Get(id)
	if err != nil || c.Status != ChatStatusHeld {
		return
	}
	err = r.Start(stopped, id, c.Model, c.Agent, c.SystemPrompt)
	if errors.Is(err, errSendStopped) {
		return
	}
	if err == nil {
		err = r.clearHeldMessage(id)
	}
	if err != nil {
		w := r.wrapup
		w.mu.Lock()
		w.retries[id]++
		n := w.retries[id]
		w.mu.Unlock()
		slog.Warn("resuming a held conversation after the reset", "conversation", id, "err", err, "retry_in", resumeBackoff(n))
		return
	}
	r.unschedule(id)
	if c.HeldMessage != "" {
		r.emit(id, ChatEvent{Kind: ChatKindNotice, Text: "The usage limit has reset, so ARTEX sends the message on hold."})
	}
	r.sendHeld(stopped, c, resumeMessage, true)
	slog.Info("resumed a held conversation after the reset", "conversation", id)
}

const resumeMessage = "The usage limit has reset. Call graph_overview, then pick up the engagement where you left off."

// resumeBackoff is how much later than planned the nth retry of a failed
// resume comes.
func resumeBackoff(n int) time.Duration {
	if n == 0 {
		return 0
	}
	return min(time.Minute<<min(n, 6)-time.Minute, 30*time.Minute)
}

// CancelResume drops a conversation's scheduled resume, for an operator's
// stop, delete or message.
func (r *Runner) CancelResume(id string) {
	r.madeProgress(id)
	r.unschedule(id)
}

func (r *Runner) unschedule(id string) {
	w := r.wrapup
	if w == nil {
		return
	}
	w.mu.Lock()
	delete(w.resumeAt, id)
	delete(w.retries, id)
	delete(w.told, id)
	w.mu.Unlock()
}

// resumeLimited resumes each limited conversation whose reset has passed,
// unless the engagement is wrapping up. A failed resume is retried with
// backoff.
func (r *Runner) resumeLimited(state *tools.Wrapup) {
	w := r.wrapup
	now := r.now()
	if state.Active() {
		return
	}
	var due []string
	w.mu.Lock()
	for id, at := range w.resumeAt {
		if !now.Before(at.Add(wrapupResumeDelay + resumeBackoff(w.retries[id]))) {
			due = append(due, id)
		}
	}
	w.mu.Unlock()
	slices.Sort(due)
	for _, id := range due {
		w.mu.Lock()
		old := now.Sub(w.resumeAt[id]) >= autoResumeMax
		_, told := w.told[id]
		w.mu.Unlock()
		if old && told {
			r.dropWindDown(id, "the limit reset more than a day ago")
			continue
		}
		if old {
			r.unschedule(id)
			continue
		}
		// An operator's send in progress cancels the resume, or fails and
		// leaves it for the next check.
		g, stopped := r.sendGate(id)
		if !g.TryLock() {
			continue
		}
		r.resumeOneLimited(stopped, id)
		g.Unlock()
	}
}

func (r *Runner) resumeOneLimited(ctx context.Context, id string) {
	c, err := r.store.Get(id)
	if err == nil && c.Status == ChatStatusRunning {
		// Still winding down. The end of this turn schedules it again.
		w := r.wrapup
		w.mu.Lock()
		delete(w.resumeAt, id)
		delete(w.retries, id)
		w.mu.Unlock()
		return
	}
	if err != nil || c.Status != ChatStatusLimited {
		r.unschedule(id)
		return
	}
	if err := r.resumeWith(ctx, c, resumeMessage, true); err != nil {
		if errors.Is(err, errSendStopped) {
			return
		}
		w := r.wrapup
		w.mu.Lock()
		w.retries[id]++
		n := w.retries[id]
		w.mu.Unlock()
		slog.Warn("resuming a limited conversation", "conversation", id, "err", err, "retry_in", resumeBackoff(n))
		return
	}
	r.unschedule(id)
	slog.Info("resumed a limited conversation", "conversation", id)
}

// resumeWith starts the conversation if needed and sends text, adding it to
// the transcript unless it is already there. The caller holds the
// conversation's send lock.
func (r *Runner) resumeWith(ctx context.Context, c *Conversation, text string, emit bool) error {
	if err := r.Start(ctx, c.ID, c.Model, c.Agent, c.SystemPrompt); err != nil {
		return err
	}
	if emit {
		r.emit(c.ID, ChatEvent{Kind: ChatKindUser, Text: text})
	}
	err := r.sendBounded(c.ID, text)
	if err != nil && ctx.Err() != nil {
		err = errSendStopped
	}
	if err != nil && emit && !errors.Is(err, errSendTimeout) {
		r.undelivered(c.ID, err)
	}
	return err
}

const shutdownReason = "the web UI is shutting down"

// shutdownReserve is the part of the shutdown deadline kept back from the
// wrap-up wait: a stop's worst case (the interrupt grace, then the kill's
// wait for output to close) and the HTTP server's own shutdown.
const shutdownReserve = 2*stopGracePeriod + 3*time.Second

// shutdownWrapup gives conversations in a turn a bounded chance to wrap up
// before StopAll interrupts them: it sets hard until ctx's deadline, sends
// the wrap-up message, and waits until each has been quiet for the grace
// period, has ended its turn, or the wait, shared by all of them, runs out.
func (r *Runner) shutdownWrapup(ctx context.Context, ids []string) {
	w := r.wrapup
	if w == nil || !tools.WrapupAutomatic {
		return
	}
	s := r.wrapupSettings()
	now := r.now()
	grace := time.Duration(s.GraceSeconds) * time.Second
	wait := grace
	expires := time.Now().Add(grace + shutdownReserve)
	if dl, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(dl)-shutdownReserve)
		expires = dl
	}
	var busy []string
	for _, id := range ids {
		if r.inTurn(id) {
			busy = append(busy, id)
		}
	}
	if len(busy) == 0 || wait <= 0 {
		return
	}
	until := now.Add(wait)
	if cur, err := tools.CurrentWrapup(ctx, w.store, w.explorationID); err == nil && !slices.ContainsFunc(cur.Windows, func(row tools.WrapupRow) bool {
		return row.Window == tools.WindowManual
	}) {
		state, err := tools.SignalWrapup(ctx, w.store, w.explorationID, tools.WrapupSignal{
			Level: tools.WrapupHard, Window: tools.WindowManual, Source: wrapupSource,
			Reason: shutdownReason, ResetsAt: &expires,
		})
		if err != nil {
			slog.Warn("setting wrap-up for shutdown", "err", err)
		} else {
			w.mu.Lock()
			w.shutdownRow = true
			w.mu.Unlock()
			if w.changed != nil {
				w.changed(state.Level)
			}
		}
	}
	w.mu.Lock()
	var message []string
	for _, id := range busy {
		if !w.messaged[id] {
			w.messaged[id] = true
			message = append(message, id)
		}
	}
	w.mu.Unlock()
	for _, id := range message {
		r.sendWrapupMessage(id, shutdownReason)
	}
	slog.Info("waiting for conversations to wrap up before shutdown", "conversations", len(busy), "wait", wait)
	for r.now().Before(until) {
		waiting := false
		for _, id := range busy {
			if r.inTurn(id) && !r.quietFor(id, now, r.now(), grace) {
				waiting = true
			}
		}
		if !waiting {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(shutdownPoll):
		}
	}
}

// endShutdownRow ends the manual hard shutdownWrapup set, if it is still
// the runner's, by moving its expiry to now, which leaves every other window
// as it is. An operator's clear would end them all.
func (r *Runner) endShutdownRow(ctx context.Context) {
	w := r.wrapup
	if w == nil {
		return
	}
	w.mu.Lock()
	set := w.shutdownRow
	w.shutdownRow = false
	w.mu.Unlock()
	if !set {
		return
	}
	cur, err := tools.CurrentWrapup(ctx, w.store, w.explorationID)
	if err != nil {
		slog.Warn("reading wrap-up after shutdown", "err", err)
		return
	}
	i := slices.IndexFunc(cur.Windows, func(row tools.WrapupRow) bool { return row.Window == tools.WindowManual })
	if i < 0 {
		return
	}
	if row := cur.Windows[i]; row.ByAgent || row.Source != wrapupSource || row.Reason != shutdownReason {
		return
	}
	end := time.Now()
	state, err := tools.SignalWrapup(ctx, w.store, w.explorationID, tools.WrapupSignal{
		Level: tools.WrapupHard, Window: tools.WindowManual, Source: wrapupSource,
		Reason: shutdownReason, ResetsAt: &end,
	})
	if err != nil {
		slog.Warn("ending the shutdown wrap-up", "err", err)
		return
	}
	if w.changed != nil {
		w.changed(state.Level)
	}
}
