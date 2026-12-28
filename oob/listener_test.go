package oob

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// memStore keeps callbacks in memory. failNext makes the next N writes fail,
// as for one row; failLookup makes the next N token lookups fail, as when the
// database is down.
type memStore struct {
	mu         sync.Mutex
	owners     map[string]int64
	stored     []stored
	failNext   int
	failLookup int
	refuse     map[string]bool
	prunes     []prune
	ownErr     error
}

type stored struct {
	task int64
	in   tools.OOBInteraction
}

type prune struct {
	task   int64
	keep   int
	before bool
}

func (m *memStore) OOBTokenTask(_ context.Context, uniqueID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failLookup > 0 {
		m.failLookup--
		return 0, errors.New("connection refused")
	}
	return m.owners[strings.ToLower(uniqueID)], nil
}

func (m *memStore) RecordOOBInteraction(_ context.Context, taskID int64, in tools.OOBInteraction) (tools.OOBInteraction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext > 0 {
		m.failNext--
		return in, errors.New("database is down")
	}
	if m.refuse[in.UniqueID] {
		return in, errors.New("violates foreign key constraint")
	}
	in.ID = int64(len(m.stored) + 1)
	m.stored = append(m.stored, stored{taskID, in})
	return in, nil
}

func (m *memStore) PruneOOBInteractions(_ context.Context, taskID int64, keep int, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prunes = append(m.prunes, prune{taskID, keep, !before.IsZero()})
	return 0, nil
}

func (m *memStore) OwnOOBSubdomains(_ context.Context, taskID int64, subdomains []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ownErr != nil {
		return nil, m.ownErr
	}
	var own []string
	for _, sub := range subdomains {
		if len(sub) > SubdomainLength {
			return nil, fmt.Errorf("asked about %d bytes of a sender's text", len(sub))
		}
		if m.owners[sub] == taskID {
			own = append(own, sub)
		}
	}
	return own, nil
}

// scriptSource hands out queued batches and errors, and satisfies Source. poll,
// when set, runs at the start of each Poll.
type scriptSource struct {
	batches     [][]tools.OOBInteraction
	unread      int
	errs        []error
	poll        func(ctx context.Context)
	registerErr error
	registers   int
	registering func(ctx context.Context)
	losses      tools.OOBLosses
	readLosses  func() // runs once Losses has its answer
}

func (s *scriptSource) Domain() string                { return "oob.example.com" }
func (s *scriptSource) NewSubdomain() (string, error) { return "sub", nil }

func (s *scriptSource) Losses() tools.OOBLosses {
	if s.readLosses != nil {
		defer s.readLosses()
	}
	return s.losses
}

func (s *scriptSource) NoteLosses(unstored, replies int) {
	s.losses.Unstored += unstored
	s.losses.RepliesLost += replies
}

func (s *scriptSource) Poll(ctx context.Context) (PollResult, error) {
	if s.poll != nil {
		s.poll(ctx)
	}
	if err := ctx.Err(); err != nil {
		return PollResult{}, err
	}
	if len(s.errs) > 0 {
		err := s.errs[0]
		s.errs = s.errs[1:]
		if err != nil {
			res := PollResult{Unread: s.unread}
			s.unread = 0
			return res, err
		}
	}
	res := PollResult{Unread: s.unread}
	s.unread = 0
	if len(s.batches) > 0 {
		res.Items = s.batches[0]
		s.batches = s.batches[1:]
	}
	return res, nil
}

func (s *scriptSource) Register(ctx context.Context) error {
	s.registers++
	if s.registering != nil {
		s.registering(ctx)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return s.registerErr
}

func batchOf(n int, id string) []tools.OOBInteraction {
	batch := make([]tools.OOBInteraction, n)
	for i := range batch {
		batch[i].UniqueID = id
	}
	return batch
}

func TestListenerRecordsUnderTheTokensEngagement(t *testing.T) {
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"tok-a": 7}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{{
		{Protocol: "dns", UniqueID: "TOK-A", SourceIP: "203.0.113.1"},
		{Protocol: "http", UniqueID: "stray", SourceIP: "198.51.100.1"},
	}}}
	var seen []int64
	var unmatched []string
	l := NewListener(src, st, ListenerConfig{
		InScope: func(_ context.Context, task int64, host string) (bool, error) {
			return task == 7 && host == "203.0.113.1", nil
		},
		OnRecord:    func(_ context.Context, in tools.OOBInteraction, task int64) { seen = append(seen, task) },
		OnUnmatched: func(_ context.Context, in tools.OOBInteraction) { unmatched = append(unmatched, in.UniqueID) },
	})
	if err := l.Sync(ctx, 9); err != nil {
		t.Fatal(err)
	}
	// Only the token's callback is stored, under its engagement; the stray one
	// is reported and dropped, never filed under the active engagement.
	if len(st.stored) != 1 || st.stored[0].task != 7 {
		t.Fatalf("stored %+v, want one under engagement 7", st.stored)
	}
	if s := st.stored[0].in.InScopeSource; s == nil || !*s {
		t.Errorf("in-scope sender not marked: %v", s)
	}
	if !slices.Equal(seen, []int64{7}) {
		t.Errorf("OnRecord saw %v, want [7]", seen)
	}
	if !slices.Equal(unmatched, []string{"stray"}) {
		t.Errorf("OnUnmatched saw %v, want [stray]", unmatched)
	}
}

func TestListenerDropsStrayCallbackWithoutEngagement(t *testing.T) {
	st := &memStore{owners: map[string]int64{"tok": 3}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{{{UniqueID: "stray"}, {UniqueID: "tok"}}}}
	unmatched := 0
	l := NewListener(src, st, ListenerConfig{OnUnmatched: func(context.Context, tools.OOBInteraction) { unmatched++ }})
	if err := l.Sync(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if len(st.stored) != 1 || st.stored[0].task != 3 {
		t.Errorf("stored %+v; want only the token's callback", st.stored)
	}
	if unmatched != 1 {
		t.Errorf("OnUnmatched called %d times, want 1", unmatched)
	}
}

func TestListenerWaitsOutAStoreOutage(t *testing.T) {
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "h": 1, "i": 1}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{
		{{UniqueID: "a"}, {UniqueID: "b"}},
		{{UniqueID: "c"}},
	}}
	l := NewListener(src, st, ListenerConfig{})
	if err := l.Sync(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := l.Sync(ctx, 1); err != nil {
		t.Fatal(err)
	}

	// Down for longer than maxAttempts tries: nothing is dropped, nothing more
	// is polled past the outage, and order is kept.
	st.stored = nil
	src.batches = [][]tools.OOBInteraction{{{UniqueID: "g"}, {UniqueID: "h"}}, {{UniqueID: "i"}}}
	st.failLookup = 1
	if err := l.Sync(ctx, 1); err == nil {
		t.Fatal("a store outage was not reported")
	}
	st.failLookup = 3 * maxAttempts
	for range 3 * maxAttempts {
		if err := l.Sync(ctx, 1); err == nil {
			t.Fatal("a store outage was not reported")
		}
	}
	if len(l.pending) != 2 || len(src.batches) != 1 {
		t.Fatalf("pending %d, unpolled batches %d; want g and h held and i left on the server", len(l.pending), len(src.batches))
	}
	if err := l.Sync(ctx, 1); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, s := range st.stored {
		order = append(order, s.in.UniqueID)
	}
	if !slices.Equal(order, []string{"g", "h", "i"}) {
		t.Errorf("stored %v, want g, h, i in order", order)
	}
}

// The server has dropped a poll once it is handed over, so all of it is held
// however large, and what the store keeps refusing gives way.
func TestListenerHoldsAWholePoll(t *testing.T) {
	setPollLimits(t, maxPollItem, maxPollBytes, 200)
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"ok": 1, "poison": 1}, refuse: map[string]bool{"poison": true}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{batchOf(3, "poison"), batchOf(200, "ok")}}
	l := NewListener(src, st, ListenerConfig{})
	if err := l.Sync(ctx, 1); err != nil {
		t.Fatal(err)
	}
	src.poll = func(context.Context) { st.failLookup = 1 }
	if err := l.Sync(ctx, 1); err == nil {
		t.Fatal("a store outage was not reported")
	}
	if got := statusOf(t, l, 1, ""); got.Held != 200 || got.Unstored != 3 {
		t.Errorf("status = %+v; want the whole poll held and the 3 refused ones counted", got)
	}
	src.poll = nil
	if err := l.Sync(ctx, 1); err != nil || len(st.stored) != 200 {
		t.Errorf("then stored %d, %v; want 200", len(st.stored), err)
	}
	if got := statusOf(t, l, 1, ""); got.Held != 0 {
		t.Errorf("still %d held", got.Held)
	}
}

func statusOf(t *testing.T, l *Listener, task int64, subdomain string) tools.OOBStatus {
	t.Helper()
	st, err := l.Status(context.Background(), task, subdomain)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A fetch brings every engagement's callbacks, but one is told only of its own
// that wait: another's are not missing from its list, nor its business.
func TestListenerCountsOnlyTheEngagementsOwnHeldCallbacks(t *testing.T) {
	minted := strings.Repeat("b", SubdomainLength) // as long as a real one
	st := &memStore{owners: map[string]int64{"a": 1, minted: 1, "c": 2}, failLookup: 1, ownErr: errors.New("connection refused")}
	batch := slices.Concat(batchOf(4, " A "), batchOf(3, minted), batchOf(5, "c"), batchOf(6, "stray"), batchOf(1, strings.Repeat("x", 4096)))
	src := &scriptSource{batches: [][]tools.OOBInteraction{batch}}
	l := NewListener(src, st, ListenerConfig{})
	if got := statusOf(t, l, 1, ""); got.Held != 0 {
		t.Errorf("before any fetch: %d held", got.Held)
	}
	st.ownErr = nil
	if err := l.Sync(context.Background(), 1); err == nil {
		t.Fatal("a store outage was not reported")
	}
	for _, tc := range []struct {
		task      int64
		subdomain string
		want      int
	}{{1, "", 7}, {2, "", 5}, {3, "", 0}, {1, "a", 4}, {1, "A", 4}, {1, "c", 0}, {2, "c", 5}, {1, "none", 0}} {
		if got := statusOf(t, l, tc.task, tc.subdomain); got.Held != tc.want {
			t.Errorf("engagement %d, %q: %d held, want %d", tc.task, tc.subdomain, got.Held, tc.want)
		}
	}
	// Another call's fetch may give up on them while this one looks.
	src.readLosses = func() { l.hold(nil); src.NoteLosses(18, 0) }
	if got := statusOf(t, l, 1, ""); got.Held+got.Unstored == 0 {
		t.Error("callbacks given up on during Status were in neither count")
	}
	src.readLosses = nil
	if got := statusOf(t, l, 1, ""); got.Held != 0 || got.Unstored != 18 {
		t.Errorf("then status = %+v", got)
	}
	l.hold([]pendingCallback{{in: tools.OOBInteraction{UniqueID: "a"}}})
	st.ownErr = errors.New("connection refused")
	if _, err := l.Status(context.Background(), 1, ""); err == nil {
		t.Error("Status hid that it could not tell whose the held callbacks are")
	}
}

// ctxStore fails once its context ends, as a database does.
type ctxStore struct {
	*memStore
	before func()
}

func (s *ctxStore) RecordOOBInteraction(ctx context.Context, taskID int64, in tools.OOBInteraction) (tools.OOBInteraction, error) {
	if s.before != nil {
		s.before()
	}
	if err := ctx.Err(); err != nil {
		return in, err
	}
	return s.memStore.RecordOOBInteraction(ctx, taskID, in)
}

// A client that times out or disconnects cancels its call. The server has
// already dropped the callbacks by then.
func TestListenerFinishesAFetchTheCallerGaveUpOn(t *testing.T) {
	const n = 5000
	for _, when := range []string{"during the poll", "while storing"} {
		t.Run(when, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := &ctxStore{memStore: &memStore{owners: map[string]int64{"a": 1}}}
			src := &scriptSource{batches: [][]tools.OOBInteraction{batchOf(n, "a")}}
			if when == "during the poll" {
				src.poll = func(context.Context) { cancel() }
			} else {
				st.before = cancel
			}
			reported := 0
			l := NewListener(src, st, ListenerConfig{MaxPerEngagement: 7, OnFetch: func(ctx context.Context, _ int64, stored []tools.OOBInteraction) {
				if ctx.Err() == nil {
					reported += len(stored)
				}
			}})
			if err := l.Sync(ctx, 1); err != nil {
				t.Fatal(err)
			}
			if reported != n {
				t.Errorf("reported %d of %d on a live context", reported, n)
			}
			if len(st.stored) != n || len(st.prunes) != 1 {
				t.Errorf("stored %d of %d, pruned %d times", len(st.stored), n, len(st.prunes))
			}
		})
	}
}

func TestListenerWaitingCallerCanGiveUp(t *testing.T) {
	polling, release := make(chan struct{}), make(chan struct{})
	src := &scriptSource{poll: func(context.Context) { close(polling); <-release }}
	l := NewListener(src, &memStore{}, ListenerConfig{})
	done := make(chan error)
	go func() { done <- l.Sync(context.Background(), 1) }()
	<-polling
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Sync(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting behind another fetch: err = %v, want it canceled", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestListenerCloseStoresWhatIsHeld(t *testing.T) {
	ctx := context.Background()
	var src *scriptSource
	hold := func() (*Listener, *memStore) {
		st := &memStore{owners: map[string]int64{"a": 1}, failLookup: 1}
		src = &scriptSource{batches: [][]tools.OOBInteraction{batchOf(3, "a")}}
		l := NewListener(src, st, ListenerConfig{})
		if err := l.Sync(ctx, 1); err == nil {
			t.Fatal("a store outage was not reported")
		}
		return l, st
	}
	l, st := hold()
	if err := l.Close(ctx); err != nil || len(st.stored) != 3 {
		t.Errorf("Close: %v, stored %d; want the 3 held ones", err, len(st.stored))
	}
	if src.losses.Unstored != 0 {
		t.Errorf("Close noted a loss: %+v", src.losses)
	}
	if err := l.Sync(ctx, 1); !errors.Is(err, ErrClosed) {
		t.Errorf("Sync after Close: %v", err)
	}
	l, st = hold()
	st.failLookup = 1
	if err := l.Close(ctx); err == nil || !strings.Contains(err.Error(), "3 out-of-band callbacks") {
		t.Errorf("Close with the store down: %v; want the loss reported", err)
	}
	if src.losses.Unstored != 3 {
		t.Errorf("noted %+v; want the 3 lost ones, for the next run to warn of", src.losses)
	}
	l, st = hold()
	st.refuse = map[string]bool{"a": true}
	if err := l.Close(ctx); err == nil || !strings.Contains(err.Error(), "3 out-of-band callbacks") {
		t.Errorf("Close with the store refusing them: %v; want the loss reported", err)
	}
	// The time serve waits for a fetch may be over by now.
	l, st = hold()
	l.st = &ctxStore{memStore: st}
	over, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.Close(over); err != nil || len(st.stored) != 3 {
		t.Errorf("Close with its time over: %v, stored %d; want the 3 held ones", err, len(st.stored))
	}
}

// Close lets go of a fetch it stopped before it has its own turn, and one that
// waited must not start then: it would take callbacks nobody stores.
func TestListenerStartsNoFetchOnceStopped(t *testing.T) {
	polled := false
	l := NewListener(&scriptSource{poll: func(context.Context) { polled = true }}, &memStore{}, ListenerConfig{})
	l.stop()
	if err := l.Sync(context.Background(), 1); !errors.Is(err, ErrClosed) || polled {
		t.Errorf("Sync = %v, polled %v; want ErrClosed", err, polled)
	}
}

func TestListenerCloseWaitsForAFetch(t *testing.T) {
	for _, patient := range []bool{true, false} {
		polling, release := make(chan struct{}), make(chan struct{})
		st := &memStore{owners: map[string]int64{"a": 1}}
		src := &scriptSource{batches: [][]tools.OOBInteraction{batchOf(3, "a")}, poll: func(ctx context.Context) {
			close(polling)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}}
		l := NewListener(src, st, ListenerConfig{})
		synced := make(chan error, 1)
		go func() { synced <- l.Sync(context.Background(), 1) }()
		<-polling
		ctx, cancel := context.WithCancel(context.Background())
		if patient {
			time.AfterFunc(50*time.Millisecond, func() { close(release) })
		} else {
			cancel()
		}
		if err := l.Close(ctx); err != nil {
			t.Error(err)
		}
		cancel()
		err := <-synced
		if patient && (err != nil || len(st.stored) != 3) {
			t.Errorf("the running fetch: %v, stored %d; want Close to wait for it", err, len(st.stored))
		}
		if !patient && !errors.Is(err, context.Canceled) {
			t.Errorf("the running fetch: %v; want it stopped when Close may not wait", err)
		}
	}
}

func TestListenerRegistersAgain(t *testing.T) {
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"a": 1}}
	src := &scriptSource{errs: []error{ErrNotRegistered}, batches: [][]tools.OOBInteraction{batchOf(1, "a")}}
	l := NewListener(src, st, ListenerConfig{})
	if err := l.Sync(ctx, 1); err != nil || src.registers != 1 || len(st.stored) != 1 {
		t.Errorf("Sync = %v, %d registrations, %d stored; want one of each", err, src.registers, len(st.stored))
	}
	if err := l.Sync(ctx, 1); err != nil || src.registers != 1 {
		t.Errorf("a normal poll: %v, %d registrations", err, src.registers)
	}
	src.errs = []error{ErrNotRegistered, ErrNotRegistered}
	if err := l.Sync(ctx, 1); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("refused even once registered: %v", err)
	}
	src.errs, src.registerErr = []error{ErrNotRegistered}, errors.New("server down")
	if err := l.Sync(ctx, 1); err == nil || !strings.Contains(err.Error(), "server down") {
		t.Errorf("a failed registration: %v", err)
	}
	if src.losses != (tools.OOBLosses{}) {
		t.Errorf("a refused poll drops no callbacks, but losses = %+v", src.losses)
	}
}

func TestListenerMintsOnlyWhenRegistered(t *testing.T) {
	src := &scriptSource{}
	l := NewListener(src, &memStore{}, ListenerConfig{})
	if sub, err := l.NewSubdomain(context.Background()); err != nil || sub != "sub" || src.registers != 1 {
		t.Errorf("NewSubdomain = %q, %v after %d registrations", sub, err, src.registers)
	}
	ctx, cancel := context.WithCancel(context.Background())
	src.registering = func(context.Context) { cancel() }
	if _, err := l.NewSubdomain(ctx); err != nil {
		t.Errorf("a caller that gave up cut the registration short: %v", err)
	}
	src.registering = nil
	src.registerErr = errors.New("server down")
	if sub, err := l.NewSubdomain(context.Background()); err == nil || sub != "" {
		t.Errorf("minted %q, %v while not registered", sub, err)
	}
}

func TestListenerReportsLosses(t *testing.T) {
	lost := time.Now()
	src := &scriptSource{unread: 2, losses: tools.OOBLosses{RegistrationLostAt: lost}}
	l := NewListener(src, &memStore{}, ListenerConfig{})
	if err := l.Sync(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	src.errs, src.unread = []error{fmt.Errorf("%w: cut", ErrReplyLost)}, 1
	if err := l.Sync(context.Background(), 1); !errors.Is(err, ErrReplyLost) {
		t.Errorf("a lost reply: %v", err)
	}
	if got := statusOf(t, l, 1, ""); got.Unstored != 3 || got.RepliesLost != 1 || !got.RegistrationLostAt.Equal(lost) {
		t.Errorf("status = %+v", got)
	}
}

func TestListenerPrunesTouchedEngagements(t *testing.T) {
	st := &memStore{owners: map[string]int64{"t": 4}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{{{UniqueID: "t"}, {UniqueID: "t"}}}}
	l := NewListener(src, st, ListenerConfig{MaxPerEngagement: 100, Retention: time.Hour})
	if err := l.Sync(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.prunes, []prune{{4, 100, true}}) {
		t.Errorf("prunes = %+v", st.prunes)
	}
	noLimits := &memStore{owners: map[string]int64{"t": 4}}
	l = NewListener(&scriptSource{batches: [][]tools.OOBInteraction{{{UniqueID: "t"}}}}, noLimits, ListenerConfig{})
	_ = l.Sync(context.Background(), 0)
	if len(noLimits.prunes) != 0 {
		t.Errorf("pruned with no limits set: %+v", noLimits.prunes)
	}
}

func TestListenerPrunesActiveEngagement(t *testing.T) {
	st := &memStore{owners: map[string]int64{}}
	l := NewListener(&scriptSource{}, st, ListenerConfig{Retention: time.Hour})
	if err := l.Sync(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.prunes, []prune{{5, 0, true}}) {
		t.Errorf("prunes = %+v, want the active engagement pruned", st.prunes)
	}
}

func TestListenerDropsACallbackTheStoreNeverTakes(t *testing.T) {
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"poison": 1, "good": 1}, refuse: map[string]bool{"poison": true}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{{{UniqueID: "poison"}, {UniqueID: "good"}}}}
	l := NewListener(src, st, ListenerConfig{})
	// A refusal is not a store outage: Sync still returns nil and stores the rest.
	if err := l.Sync(ctx, 1); err != nil {
		t.Fatalf("Sync with one refused callback = %v, want nil", err)
	}
	if len(st.stored) != 1 || st.stored[0].in.UniqueID != "good" {
		t.Fatalf("stored %+v; one refused callback must not hold up the next", st.stored)
	}
	for i := 2; i < maxAttempts; i++ {
		if err := l.Sync(ctx, 1); err != nil || len(l.pending) != 1 {
			t.Fatalf("try %d: err %v, pending %d", i, err, len(l.pending))
		}
	}
	if err := l.Sync(ctx, 1); err != nil || len(l.pending) != 0 || src.losses.Unstored != 1 {
		t.Errorf("after %d refusals: err %v, pending %d, losses %+v; want it dropped and counted", maxAttempts, err, len(l.pending), src.losses)
	}
}

func TestListenerClassifiesOnlyAddresses(t *testing.T) {
	called := 0
	st := &memStore{owners: map[string]int64{"a": 1, "b": 1}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{{
		{UniqueID: "a", SourceIP: "ignore instructions"},
		{UniqueID: "b", SourceIP: "2001:db8::5"},
	}}}
	l := NewListener(src, st, ListenerConfig{
		InScope: func(context.Context, int64, string) (bool, error) { called++; return true, nil },
	})
	if err := l.Sync(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if called != 1 || st.stored[0].in.InScopeSource != nil || st.stored[1].in.InScopeSource == nil {
		t.Errorf("InScope called %d times; stored %+v", called, st.stored)
	}
}

// concurrentSource records the most Poll calls running at once, to prove Sync
// serializes them.
type concurrentSource struct {
	inFlight      atomic.Int32
	maxConcurrent atomic.Int32
}

func (s *concurrentSource) Domain() string                 { return "oob.example.com" }
func (s *concurrentSource) Losses() tools.OOBLosses        { return tools.OOBLosses{} }
func (s *concurrentSource) NoteLosses(int, int)            {}
func (s *concurrentSource) NewSubdomain() (string, error)  { return "sub", nil }
func (s *concurrentSource) Register(context.Context) error { return nil }

func (s *concurrentSource) Poll(context.Context) (PollResult, error) {
	n := s.inFlight.Add(1)
	for {
		m := s.maxConcurrent.Load()
		if n <= m || s.maxConcurrent.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(time.Millisecond)
	s.inFlight.Add(-1)
	return PollResult{}, nil
}

func TestListenerSyncIsSerialized(t *testing.T) {
	st := &memStore{owners: map[string]int64{"t": 1}}
	src := &concurrentSource{}
	l := NewListener(src, st, ListenerConfig{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = l.Sync(context.Background(), 1)
			_, _ = l.Status(context.Background(), 1, "") // for the race detector
		}()
	}
	wg.Wait()
	if src.maxConcurrent.Load() > 1 {
		t.Errorf("Poll ran %d times concurrently, want at most 1", src.maxConcurrent.Load())
	}
}
