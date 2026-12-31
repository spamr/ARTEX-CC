package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// fakeCheck runs a check of caller's that takes d, unless it is stopped.
func fakeCheck(parent context.Context, g *gateSlots, caller string, d time.Duration) error {
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	leave, err := g.enter(ctx, stop, caller)
	if err != nil {
		return err
	}
	defer leave()
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func TestGateSlotsKeepShortChecksFast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGateSlots(2, 1)
		var wg sync.WaitGroup
		slow := make([]error, 2)
		for i := range slow {
			wg.Go(func() { slow[i] = fakeCheck(t.Context(), g, fmt.Sprintf("slow %d", i), 14*time.Second) })
		}
		synctest.Wait()
		start := time.Now()
		var short sync.WaitGroup
		for i := range 100 {
			short.Go(func() {
				if err := fakeCheck(t.Context(), g, fmt.Sprintf("chat %d", i%10), 5*time.Millisecond); err != nil {
					t.Errorf("a short check: %v", err)
				}
			})
		}
		short.Wait()
		if took := time.Since(start); took > longCheck+time.Second {
			t.Errorf("100 short checks behind two slow ones took %v", took)
		}
		wg.Wait()
		if (slow[0] == nil) == (slow[1] == nil) || !errors.Is(errors.Join(slow...), errGateBusy) {
			t.Errorf("two slow checks with one long slot: %v, want one stopped as busy", slow)
		}
		if took := time.Since(start); took != 14*time.Second {
			t.Errorf("the slow check ended after %v", took)
		}
	})
}

func TestGateSlotsAreSharedByCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGateSlots(2, 1)
		var wg sync.WaitGroup
		busy := make(chan error, 8)
		for range 8 {
			wg.Go(func() { busy <- fakeCheck(t.Context(), g, "greedy", 14*time.Second) })
		}
		synctest.Wait()
		start := time.Now()
		if err := fakeCheck(t.Context(), g, "other", 5*time.Millisecond); err != nil || time.Since(start) != 5*time.Millisecond {
			t.Errorf("another caller waited %v: %v", time.Since(start), err)
		}
		wg.Wait()
		close(busy)
		refused := 0
		for err := range busy {
			if errors.Is(err, errGateBusy) {
				refused++
			}
		}
		if took := time.Since(start); refused != 7 || took != 14*time.Second {
			t.Errorf("%d of a caller's 8 slow checks refused after %v, want 7", refused, took)
		}
	})
}

func TestGateSlotsGoToTheLongestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGateSlots(2, 1)
		ctx, stop := context.WithCancel(t.Context())
		for i := range 2 {
			go func() {
				for ctx.Err() == nil {
					_ = fakeCheck(ctx, g, fmt.Sprintf("greedy %d", i), 14*time.Second)
				}
			}()
		}
		synctest.Wait()
		for range 20 {
			start := time.Now()
			if err := fakeCheck(t.Context(), g, "other", 0); err != nil || time.Since(start) > longCheck {
				t.Errorf("beside two callers without a pause: %v after %v", err, time.Since(start))
			}
		}
		stop()
		synctest.Wait()
		if len(g.running) > 0 || len(g.waiting) > 0 {
			t.Errorf("still running %v, waiting %d", g.running, len(g.waiting))
		}
	})
}

func TestGateSlotsEndWithTheClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGateSlots(1, 1)
		running, leaves := context.WithCancel(t.Context())
		waiting, goes := context.WithCancel(t.Context())
		errs := make(chan error, 2)
		go func() { errs <- fakeCheck(running, g, "a", 14*time.Second) }()
		synctest.Wait()
		go func() { errs <- fakeCheck(waiting, g, "b", 14*time.Second) }()
		synctest.Wait()
		start := time.Now()
		goes()
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Errorf("waiting: %v", err)
		}
		leaves()
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Errorf("running: %v", err)
		}
		if err := fakeCheck(t.Context(), g, "c", 0); err != nil || time.Since(start) != 0 {
			t.Errorf("the slot was free after %v: %v", time.Since(start), err)
		}
	})
}

type slotsStore struct {
	mockStore
	lookup func()
}

func (s *slotsStore) CheckScope(ctx context.Context, task int64, targets []string) ([]tools.ScopeCheck, error) {
	s.lookup()
	return s.mockStore.CheckScope(ctx, task, targets)
}

func TestCheckCommandWhenBusy(t *testing.T) {
	saved := gateChecks
	t.Cleanup(func() { gateChecks = saved })
	synctest.Test(t, func(t *testing.T) {
		gateChecks = newGateSlots(1, 1)
		store := &slotsStore{mockStore: mockStore{inScope: []string{"in.htb"}}, lookup: func() {}}
		check := func(ctx context.Context) (string, error) {
			msg, _, err := checkCommand(ctx, store, 1, "curl http://in.htb/", Workspace{Caller: "me"})
			return msg, err
		}
		refused := func(what string) {
			t.Helper()
			msg, err := check(t.Context())
			if err != nil || !strings.Contains(msg, "busy with other") || !strings.Contains(msg, "again") || strings.Contains(msg, "Blocked by the ARTEX scope gate") {
				t.Errorf("%s: %q, %v", what, msg, err)
			}
		}
		if msg, err := check(t.Context()); msg != "" || err != nil {
			t.Fatalf("a free slot: %q, %v", msg, err)
		}
		done := make(chan error, 1)
		go func() { done <- fakeCheck(t.Context(), gateChecks, "other", 14*time.Second) }()
		synctest.Wait()
		refused("no slot")
		// This one is refused for its text, which must not be read without a slot.
		if msg, _, err := checkCommand(t.Context(), store, 1, "curl http://$H/", Workspace{}); err != nil || !strings.Contains(msg, "busy with other") {
			t.Errorf("a command to refuse, without a slot: %q, %v", msg, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if msg, err := check(ctx); msg != "" || !errors.Is(err, context.Canceled) {
			t.Errorf("a client that went away: %q, %v", msg, err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}

		// The lookup needs no slot, and the check needs one again after it.
		store.lookup = func() {
			go func() { done <- fakeCheck(t.Context(), gateChecks, "other", 14*time.Second) }()
			synctest.Wait()
		}
		refused("no slot after the lookup")
		if err := <-done; err != nil {
			t.Error(err)
		}
		if len(gateChecks.running) > 0 {
			t.Errorf("slots still held: %v", gateChecks.running)
		}
	})
}

func TestShellWorkspaceNamesTheConversation(t *testing.T) {
	h := newHookHarness(t)
	for _, tool := range []string{"Bash", captureTool} {
		conv, err := h.a.chat.Create(CreateConversationRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if ws, ok, _ := h.a.shellWorkspace(h.r, toolCall{ToolName: tool, Conversation: conv.ID}); !ok || ws.Caller != "chat/"+conv.ID {
			t.Errorf("%s: caller %q, %v", tool, ws.Caller, ok)
		}
	}
}

func TestCaptureGateIsSharedByCaller(t *testing.T) {
	saved := gateChecks
	t.Cleanup(func() { gateChecks = saved })
	synctest.Test(t, func(t *testing.T) {
		gateChecks = newGateSlots(3, 3)
		done := make(chan error, 2)
		for _, caller := range []string{"alice", "session 1"} {
			go func() { done <- fakeCheck(t.Context(), gateChecks, caller, 14*time.Second) }()
		}
		synctest.Wait()
		gate := CaptureGate(tools.ExecConfig{})
		for _, c := range []struct {
			identity, session string
			busy              bool
		}{
			{"bob", "session 1", false},
			{"", "session 2", false},
			{"alice", "session 2", true},
			{"", "session 1", true},
		} {
			ctx := tools.WithSessionID(t.Context(), c.session)
			if c.identity != "" {
				ctx = tools.WithIdentity(ctx, c.identity)
			}
			msg, err := gate(ctx, &mockStore{}, 1, "id")
			if err != nil || strings.Contains(msg, "busy with other") != c.busy {
				t.Errorf("%q in %q: %q, %v, want busy %v", c.identity, c.session, msg, err, c.busy)
			}
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	})
}
