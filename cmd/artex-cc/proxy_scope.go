package main

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// proxyScopeRefresh is how often the recording proxy rereads the scope with
// no change notification, for changes none reaches it for, such as another
// process's web UI edits or those made while its listener reconnects.
const proxyScopeRefresh = 30 * time.Second

// proxyScope keeps the recording proxy's snapshot of the active
// engagement's scope current, so the proxy checks each request without a
// query of its own.
type proxyScope struct {
	set  func(traffic.ScopeFunc)
	load func(ctx context.Context, taskID int64) (*store.Scope, error)
	task func() int64
	kick chan struct{}
}

func newProxyScope(set func(traffic.ScopeFunc), load func(context.Context, int64) (*store.Scope, error), task func() int64) *proxyScope {
	return &proxyScope{set: set, load: load, task: task, kick: make(chan struct{}, 1)}
}

func (p *proxyScope) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	task := p.task
	id := task()
	sc, err := p.load(ctx, id)
	if err != nil {
		return err
	}
	open := sc.Open()
	p.set(func(host string) traffic.ScopeCheck {
		if active := task(); active != id {
			if top := sc.Ceiling(); top != nil && !top.Check(host).InScope {
				return traffic.ScopeCheck{Near: top.Near(host), Engagement: active}
			}
			return traffic.ScopeCheck{Stale: true}
		}
		c := sc.Check(host)
		check := traffic.ScopeCheck{InScope: c.InScope, Rule: c.Rule, Engagement: id, Open: open}
		if !c.InScope {
			check.Near = sc.Near(host)
		}
		return check
	})
	return nil
}

// changed asks run for a refresh without waiting for it.
func (p *proxyScope) changed() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// run refreshes the snapshot after each change and every interval until ctx
// ends. A failed read keeps the last snapshot.
func (p *proxyScope) run(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-p.kick:
		}
		if err := p.refresh(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("reading the scope for the recording proxy failed; keeping the last one", "err", err)
		}
	}
}

// scopeChange reports whether a successful call of tool may have changed
// the scope of the active engagement.
func scopeChange(tool string) bool {
	return strings.Contains(tool, "scope") || tool == "switch_engagement" || tool == "import_engagement" || tool == "delete_engagement"
}
