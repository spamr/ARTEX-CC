package api

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"time"
)

// gateSlots bounds how many gate checks run at once. A check may take 15
// seconds of a CPU and up to a gigabyte, while an ordinary one takes
// milliseconds, so only some slots may be held past longCheck: a check that
// runs longer and finds those taken is stopped, which keeps the other slots
// free for short ones. A caller holds one slot at a time, and a free slot goes
// to the check that has waited longest, so that callers who send one check
// after another do not keep the others out.
type gateSlots struct {
	slots, long int

	mu sync.Mutex
	// running holds the callers with a check running, true for one past
	// longCheck.
	running map[string]bool
	// waiting holds the callers of the checks that wait, in the order they came.
	waiting []*string
	// freed is closed, and replaced, when a slot is given back or a check stops
	// waiting.
	freed chan struct{}
}

const (
	longCheck = 250 * time.Millisecond
	gateWait  = 5 * time.Second
)

// errGateBusy ends a check that found no slot within gateWait, or no slot
// for a long one.
var errGateBusy = errors.New("too many checks are running")

func newGateSlots(slots, long int) *gateSlots {
	return &gateSlots{slots: slots, long: long, running: map[string]bool{}, freed: make(chan struct{})}
}

// gateChecks are the slots of this process, half its CPUs: the rest serve
// everything else. Two is the least that leaves one for short checks, and
// four, two of them long, bounds the memory on a large machine.
var gateChecks = func() *gateSlots {
	slots := min(max(runtime.GOMAXPROCS(0)/2, 2), 4)
	return newGateSlots(slots, slots/2)
}()

// enter waits for a slot for caller's check, whose context is ctx and which
// stop ends, and returns what gives it back.
func (g *gateSlots) enter(ctx context.Context, stop context.CancelCauseFunc, caller string) (leave func(), err error) {
	wait := time.NewTimer(gateWait)
	defer wait.Stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waiting = append(g.waiting, &caller)
	defer func() {
		g.waiting = slices.DeleteFunc(g.waiting, func(w *string) bool { return w == &caller })
		g.wake()
	}()
	for !g.next(&caller) {
		freed := g.freed
		g.mu.Unlock()
		select {
		case <-freed:
		case <-wait.C:
			err = errGateBusy
		case <-ctx.Done():
			err = ctx.Err()
		}
		g.mu.Lock()
		if err != nil {
			return nil, err
		}
	}
	g.running[caller] = false
	left := false
	timer := time.AfterFunc(longCheck, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if left {
			return
		}
		long := 0
		for _, l := range g.running {
			if l {
				long++
			}
		}
		if long == g.long {
			stop(errGateBusy)
			return
		}
		g.running[caller] = true
	})
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if left {
			return
		}
		left = true
		timer.Stop()
		delete(g.running, caller)
		g.wake()
	}, nil
}

// next reports whether the check waiting as w may take a slot: there is one,
// its caller holds none, and no check that came before could take it.
func (g *gateSlots) next(w *string) bool {
	if len(g.running) >= g.slots {
		return false
	}
	for _, o := range g.waiting {
		if _, running := g.running[*o]; !running {
			return o == w
		}
	}
	return false
}

// wake has the checks that wait look for a slot again.
func (g *gateSlots) wake() {
	close(g.freed)
	g.freed = make(chan struct{})
}
