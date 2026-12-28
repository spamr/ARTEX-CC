package oob

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// Store is where the listener keeps callbacks; *store.Store satisfies it.
type Store interface {
	OOBTokenTask(ctx context.Context, uniqueID string) (int64, error)
	RecordOOBInteraction(ctx context.Context, taskID int64, in tools.OOBInteraction) (tools.OOBInteraction, error)
	PruneOOBInteractions(ctx context.Context, taskID int64, keep int, before time.Time) (int64, error)
	// OwnOOBSubdomains returns those of subdomains that taskID minted, in lower case.
	OwnOOBSubdomains(ctx context.Context, taskID int64, subdomains []string) ([]string, error)
}

// Source is what the listener reads callbacks from; *Client satisfies it.
type Source interface {
	Domain() string
	NewSubdomain() (string, error)
	Register(ctx context.Context) error
	Losses() tools.OOBLosses
	NoteLosses(unstored, replies int)
	Poll(ctx context.Context) (PollResult, error)
}

// Default stored-callback limits, applied by the caller (cmd) when the
// environment leaves them unset; 0 means no limit.
const (
	DefaultRetention        = 30 * 24 * time.Hour
	DefaultMaxPerEngagement = 10000
)

const (
	// maxAttempts is how often the store may refuse one callback before it is
	// dropped, so one it will never take cannot hold up the rest.
	maxAttempts = 10

	// Limits of a fetch's own, since it outlives the call that asked for it.
	// Poll ends a stalled reply sooner; this only stops one that never ends.
	pollTimeout  = 15 * time.Minute
	storeTimeout = 5 * time.Minute
	pruneTimeout = 30 * time.Second
	flushTimeout = 30 * time.Second

	// fetchedTimeout is short because the next fetch waits for OnFetch.
	fetchedTimeout = 5 * time.Second
)

// ErrClosed is what Sync returns once Close was called.
var ErrClosed = errors.New("the out-of-band listener is shut down")

// ListenerConfig tunes a Listener. A callback whose subdomain no live token
// claims is reported through OnUnmatched and not stored. InScope, when set,
// classifies the sender's address against its engagement's scope, for triage
// only. OnRecord sees every callback once stored. OnFetch sees, once per
// engagement, all that a fetch, or Close, stored for it, without headers and bodies;
// its context ends after fetchedTimeout.
type ListenerConfig struct {
	Retention        time.Duration
	MaxPerEngagement int
	InScope          func(ctx context.Context, taskID int64, host string) (bool, error)
	OnRecord         func(ctx context.Context, in tools.OOBInteraction, taskID int64)
	OnFetch          func(ctx context.Context, taskID int64, stored []tools.OOBInteraction)
	OnUnmatched      func(ctx context.Context, in tools.OOBInteraction)
}

// Listener fetches callbacks from an interactsh server on demand and stores
// them. It satisfies tools.OOBSource, so oob_interactions drives it. It is safe
// for concurrent use: one fetch runs at a time.
type Listener struct {
	src Source
	st  Store
	cfg ListenerConfig

	// base ends when Close stops waiting for a running fetch.
	base context.Context
	stop context.CancelFunc

	// turn is held by the running fetch and guards pending and closed. It is a
	// channel so that a caller waiting for it can give up.
	turn    chan struct{}
	pending []pendingCallback
	closed  bool

	// held counts pending by the subdomain it was sent to, in lower case, for
	// Status, which must not wait for a running fetch.
	mu   sync.Mutex
	held map[string]int
}

type pendingCallback struct {
	in       tools.OOBInteraction
	attempts int
}

// NewListener returns a listener reading from src into st.
func NewListener(src Source, st Store, cfg ListenerConfig) *Listener {
	base, stop := context.WithCancel(context.Background())
	return &Listener{src: src, st: st, cfg: cfg, base: base, stop: stop, turn: make(chan struct{}, 1)}
}

// Domain is the domain callbacks are sent to.
func (l *Listener) Domain() string { return l.src.Domain() }

// NewSubdomain returns a fresh correlation label. It first makes sure the
// server knows this client, since it discards callbacks to any other.
func (l *Listener) NewSubdomain(ctx context.Context) (string, error) {
	// Giving up halfway would leave it unknown whether the server had lost the
	// registration.
	ctx, cancel := l.detach(ctx, requestTimeout)
	defer cancel()
	if err := l.src.Register(ctx); err != nil {
		return "", fmt.Errorf("this client is not registered with the interactsh server, which would discard callbacks to a new domain: %w", err)
	}
	return l.src.NewSubdomain()
}

// Status reports what a list of taskID's callbacks, or of those to subdomain
// when that is set, does not show. Held counts only that engagement's own: the
// fetch may have brought another's too. On an error Held is not known.
func (l *Listener) Status(ctx context.Context, taskID int64, subdomain string) (tools.OOBStatus, error) {
	// Held first: a callback a running fetch gives up on in between is then
	// reported twice rather than not at all.
	l.mu.Lock()
	held := l.held
	l.mu.Unlock()
	st := tools.OOBStatus{OOBLosses: l.src.Losses()}
	if subdomain != "" {
		subdomain = strings.ToLower(subdomain)
		held = map[string]int{subdomain: held[subdomain]}
	}
	names := make([]string, 0, len(held))
	for name, n := range held {
		// No name minted is longer, so a sender's text is not sent to the database.
		if n > 0 && len(name) <= SubdomainLength {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return st, nil
	}
	own, err := l.st.OwnOOBSubdomains(ctx, taskID, names)
	for _, name := range own {
		st.Held += held[name]
	}
	return st, err
}

func (l *Listener) unstored(n int) {
	if n > 0 {
		l.src.NoteLosses(n, 0)
	}
}

// detach returns a context for work that must not stop halfway because the
// caller went away: it ends after limit, or when Close stops waiting.
func (l *Listener) detach(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	unlink := context.AfterFunc(l.base, cancel)
	return ctx, func() { unlink(); cancel() }
}

// Sync fetches the callbacks the server has queued and stores each under the
// engagement whose token minted its subdomain, then prunes the engagements it
// touched and activeTask to the configured limits. A callback no live token
// claims is reported and not stored under any other engagement. A poll or
// store failure is returned; callbacks the store refused are held for the next
// Sync.
//
// The server drops callbacks as it hands them over, so ctx only limits the wait
// for another Sync to finish: once this one starts, it runs to the end.
func (l *Listener) Sync(ctx context.Context, activeTask int64) error {
	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("another fetch is still running: %w", ctx.Err())
	}
	defer func() { <-l.turn }()
	if l.closed || l.base.Err() != nil {
		return ErrClosed
	}

	touched := map[int64][]tools.OOBInteraction{}
	if activeTask > 0 {
		touched[activeTask] = nil
	}
	defer func() {
		pruneCtx, cancel := l.detach(ctx, pruneTimeout)
		defer cancel()
		for task := range touched {
			l.prune(pruneCtx, task)
		}
		l.fetched(ctx, touched)
	}()

	// Store what a previous Sync had to hold, before taking more.
	held, err := l.store(ctx, l.pending, touched)
	l.hold(held)
	if err != nil {
		return err
	}
	res, err := l.poll(ctx)
	l.unstored(res.Unread)
	if errors.Is(err, ErrReplyLost) {
		l.src.NoteLosses(0, 1)
	}
	if err != nil {
		return err
	}
	fresh := make([]pendingCallback, len(res.Items))
	for i, in := range res.Items {
		fresh[i].in = in
	}
	held, err = l.store(ctx, fresh, touched)
	l.hold(append(l.pending, held...))
	return err
}

// hold keeps callbacks for the next Sync. A whole poll always fits; what gives
// way to one is the oldest, which the store has refused before.
func (l *Listener) hold(callbacks []pendingCallback) {
	if over := len(callbacks) - maxPollItems; over > 0 {
		slog.Error("dropping interactsh callbacks the store would not take", "dropped", over)
		l.unstored(over)
		callbacks = callbacks[over:]
	}
	l.pending = callbacks
	held := map[string]int{}
	for _, pc := range callbacks {
		held[strings.ToLower(strings.TrimSpace(pc.in.UniqueID))]++
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held = held
}

// poll fetches once, registering again first when the server does not know this
// client.
func (l *Listener) poll(ctx context.Context) (PollResult, error) {
	ctx, cancel := l.detach(ctx, pollTimeout)
	defer cancel()
	res, err := l.src.Poll(ctx)
	if !errors.Is(err, ErrNotRegistered) {
		return res, err
	}
	if rerr := l.src.Register(ctx); rerr != nil {
		return res, fmt.Errorf("%w; registering again failed: %w", err, rerr)
	}
	return l.src.Poll(ctx)
}

// Close waits for a running fetch until ctx ends, then stops it, and stores what
// is still held. It returns an error naming how many callbacks it could not
// store: the server no longer has them. Later calls of Sync return ErrClosed.
func (l *Listener) Close(ctx context.Context) error {
	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		slog.Warn("stopping an interactsh fetch that is still running; callbacks it has not finished receiving are lost")
		l.stop()
		l.turn <- struct{}{}
	}
	defer func() { <-l.turn }()
	defer l.stop()
	l.closed = true
	if len(l.pending) == 0 {
		return nil
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	stored := map[int64][]tools.OOBInteraction{}
	held, err := l.storeAll(flushCtx, l.pending, stored)
	l.fetched(ctx, stored)
	l.pending = held
	if len(held) == 0 {
		return nil
	}
	l.unstored(len(held))
	if err == nil {
		err = errors.New("the store refused them")
	}
	return fmt.Errorf("%d out-of-band callbacks fetched from the interactsh server could not be stored and are lost: %w", len(held), err)
}

// store is storeAll with a limit of its own.
func (l *Listener) store(ctx context.Context, batch []pendingCallback, touched map[int64][]tools.OOBInteraction) ([]pendingCallback, error) {
	ctx, cancel := l.detach(ctx, storeTimeout)
	defer cancel()
	return l.storeAll(ctx, batch, touched)
}

// storeAll stores batch in order and returns what is held for another try. When
// the store itself fails, the rest are held untried and the error is returned;
// that costs them no attempt. A callback the store refuses on its own is logged
// and held without holding up the others, and dropped once refused maxAttempts
// times.
func (l *Listener) storeAll(ctx context.Context, batch []pendingCallback, touched map[int64][]tools.OOBInteraction) ([]pendingCallback, error) {
	var held []pendingCallback
	for i, pc := range batch {
		err := l.record(ctx, pc.in, touched)
		if err == nil {
			continue
		}
		var sd *storeDown
		if errors.As(err, &sd) || ctx.Err() != nil {
			return append(held, batch[i:]...), fmt.Errorf("storing an interactsh callback: %w", err)
		}
		pc.attempts++
		if pc.attempts >= maxAttempts {
			slog.Error("dropping an interactsh callback the store refused", "attempts", pc.attempts, "protocol", pc.in.Protocol, "err", err)
			l.unstored(1)
			continue
		}
		slog.Warn("the store refused an interactsh callback; it is held for another try", "attempts", pc.attempts, "protocol", pc.in.Protocol, "err", err)
		held = append(held, pc)
	}
	return held, nil
}

// record stores one callback under the engagement its token belongs to. A
// callback no live token claims — one never minted, or whose engagement was
// deleted (its token cascaded away) — is reported through OnUnmatched and not
// stored under any other engagement.
func (l *Listener) record(ctx context.Context, in tools.OOBInteraction, touched map[int64][]tools.OOBInteraction) error {
	task, err := l.st.OOBTokenTask(ctx, in.UniqueID)
	if err != nil {
		return &storeDown{err}
	}
	if task == 0 {
		if l.cfg.OnUnmatched != nil {
			l.cfg.OnUnmatched(ctx, in)
		}
		return nil
	}
	// A sidecar that takes the sender from a header reports whatever the
	// sender wrote; only an address is classified.
	if l.cfg.InScope != nil && net.ParseIP(in.SourceIP) != nil {
		if ok, err := l.cfg.InScope(ctx, task, in.SourceIP); err == nil {
			in.InScopeSource = &ok
		} else {
			slog.Debug("could not classify an interactsh callback's sender against the scope", "err", err)
		}
	}
	stored, err := l.st.RecordOOBInteraction(ctx, task, in)
	if err != nil {
		return err
	}
	if l.cfg.OnRecord != nil {
		l.cfg.OnRecord(ctx, stored, task)
	}
	stored.Headers, stored.Body = nil, nil // a fetch can bring thousands
	touched[task] = append(touched[task], stored)
	return nil
}

func (l *Listener) fetched(ctx context.Context, stored map[int64][]tools.OOBInteraction) {
	if l.cfg.OnFetch == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchedTimeout)
	defer cancel()
	for task, callbacks := range stored {
		if len(callbacks) > 0 {
			l.cfg.OnFetch(ctx, task, callbacks)
		}
	}
}

func (l *Listener) prune(ctx context.Context, task int64) {
	if task == 0 || (l.cfg.Retention <= 0 && l.cfg.MaxPerEngagement <= 0) {
		return
	}
	var before time.Time
	if l.cfg.Retention > 0 {
		before = time.Now().Add(-l.cfg.Retention)
	}
	if n, err := l.st.PruneOOBInteractions(ctx, task, l.cfg.MaxPerEngagement, before); err != nil {
		slog.Warn("pruning stored interactsh callbacks failed", "task_id", task, "err", err)
	} else if n > 0 {
		slog.Debug("pruned stored interactsh callbacks", "task_id", task, "deleted", n)
	}
}

// storeDown marks a failure of the token lookup that comes before every write:
// the store itself is failing, not one callback.
type storeDown struct{ err error }

func (e *storeDown) Error() string { return e.err.Error() }
func (e *storeDown) Unwrap() error { return e.err }
