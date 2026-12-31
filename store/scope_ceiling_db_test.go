package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func ceilingStore(s *Store, taskID int64) *Store {
	c := *s
	c.SetScopeCeiling(taskID)
	return &c
}

func assertCeilingRefuses(t *testing.T, s *Store, taskID int64, target string, ceiling int64) {
	t.Helper()
	reason := assertInScope(t, s, taskID, target, false)
	if !strings.Contains(reason, fmt.Sprintf("outside the scope of engagement %d,", ceiling)) || !strings.Contains(reason, ".artex.json") {
		t.Errorf("%s refused with %q, want the engagement whose scope refuses it and what the operator can do", target, reason)
	}
}

func TestScopeCeilingLimitsEveryEngagement(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	served, _ := testEngagement(t, shared, "ceiling-served")
	s := ceilingStore(shared, served)

	older, _ := testEngagement(t, s, "ceiling-older")
	addScope(t, s, older, "ip", "192.0.2.9", "agent")
	assertInScope(t, s, older, "192.0.2.9", true)
	byInit, _ := testEngagement(t, s, "ceiling-init")
	assertInScope(t, s, byInit, "192.0.2.9", true)

	addScope(t, s, served, "subdomain", "*.ceiling.example", "manual")
	addScope(t, s, served, "cidr", "198.51.100.0/24", "manual")

	created, _ := testEngagement(t, s, "ceiling-created")
	addScope(t, s, created, "root_domain", "ceiling-evil.example", "agent")
	addScope(t, s, created, "ip", "198.51.100.7", "manual")
	imported, _, err := s.ImportEngagementData(ctx, &tools.EngagementExport{Version: 1, Goal: "ceiling-imported", Description: "d",
		Scope: []map[string]any{{"kind": "ip", "value": "192.0.2.9", "source": "manual"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shared.DeleteEngagement(ctx, imported) })
	if e := scopeEntry(t, s, imported, "192.0.2.9/32"); e.Source != "agent" {
		t.Errorf("imported entry has source %q, want agent", e.Source)
	}

	for _, id := range []int64{older, byInit, created, imported} {
		for _, target := range []string{"192.0.2.9", "https://ceiling-evil.example/x", "ceiling.example", "198.51.0.0/16"} {
			assertCeilingRefuses(t, s, id, target, served)
		}
	}
	assertInScope(t, s, byInit, "app.ceiling.example", true)
	assertInScope(t, s, byInit, "198.51.100.0/25", true)
	assertInScope(t, s, created, "198.51.100.7", true)
	if reason := assertInScope(t, s, created, "198.51.100.8", false); strings.Contains(reason, "serve started with") {
		t.Errorf("a host only the engagement's own scope refuses: %q", reason)
	}
	if reason := assertInScope(t, s, byInit, "a b", false); reason != unreadTarget {
		t.Errorf("unreadable target: %q", reason)
	}
	if reason := assertInScope(t, s, served, "192.0.2.9", false); strings.Contains(reason, "serve started with") {
		t.Errorf("the served engagement itself: %q", reason)
	}
	assertInScope(t, shared, byInit, "192.0.2.9", true)
}

func TestScopeCeilingFollowsServedScope(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	ctx := context.Background()
	served, _ := testEngagement(t, shared, "ceiling-live")
	other, _ := testEngagement(t, shared, "ceiling-live-other")
	s := autoApproveStore(ceilingStore(shared, served), served)

	addScope(t, s, served, "keyword", "ceiling keyword", "manual")
	assertInScope(t, s, other, "live-new.example", true)

	addScope(t, shared, served, "root_domain", "live-own.example", "manual")
	assertCeilingRefuses(t, s, other, "live-new.example", served)

	addScope(t, shared, served, "root_domain", "live-new.example", "agent")
	assertCeilingRefuses(t, s, other, "live-new.example", served)
	if err := s.ApproveScopeEntry(ctx, served, "task", scopeEntry(t, s, served, "live-new.example").ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, other, "live-new.example", true)
	addScope(t, s, served, "root_domain", "live-auto.example", "agent")
	assertInScope(t, s, other, "live-auto.example", true)

	for _, v := range []string{"live-new.example", "live-auto.example"} {
		if err := s.DeleteScopeEntry(ctx, served, "task", scopeEntry(t, s, served, v).ID); err != nil {
			t.Fatal(err)
		}
		assertCeilingRefuses(t, s, other, v, served)
	}
	if err := s.DeleteScopeEntry(ctx, served, "task", scopeEntry(t, s, served, "live-own.example").ID); err != nil {
		t.Fatal(err)
	}
	assertInScope(t, s, served, "live-new.example", true)
	assertInScope(t, s, other, "live-new.example", true)

	company := fmt.Sprintf("ceiling-co-%d", served)
	if _, err := s.GetOrCreateCompany(ctx, company, ""); err != nil {
		t.Fatal(err)
	}
	addScope(t, shared, served, "company", company, "manual")
	assertCeilingRefuses(t, s, other, "live-new.example", served)

	if err := shared.DeleteEngagement(ctx, served); err != nil {
		t.Fatal(err)
	}
	assertCeilingRefuses(t, s, other, "live-new.example", served)
}

func TestScopeCeilingNear(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	served, _ := testEngagement(t, shared, "ceiling-near")
	other, _ := testEngagement(t, shared, "ceiling-near-other")
	s := ceilingStore(shared, served)
	addScope(t, s, served, "subdomain", "app.near-served.example", "manual")
	addScope(t, s, other, "root_domain", "near-evil.example", "agent")
	sc, err := s.LoadScope(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if got := sc.Near("near-evil.example"); got != "" {
		t.Errorf("a host only another engagement's own scope names is near %q", got)
	}
	if got := sc.Near("cdn.near-served.example"); got != "app.near-served.example" {
		t.Errorf("a host beside the served scope is near %q", got)
	}
}

func TestScopeCeilingLimitsListedRules(t *testing.T) {
	t.Parallel()
	shared := testDB(t)
	served, _ := testEngagement(t, shared, "ceiling-rules")
	other, _ := testEngagement(t, shared, "ceiling-rules-other")
	s := ceilingStore(shared, served)
	list := func() []string {
		t.Helper()
		rules, err := s.ListScopeRules(context.Background(), other)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rules {
			out = append(out, r.Kind+" "+r.Value)
		}
		return out
	}
	expect := func(what string, want ...string) {
		t.Helper()
		if got := list(); !slices.Equal(got, want) {
			t.Errorf("%s: rules = %q, want %q", what, got, want)
		}
	}

	expect("no scope anywhere")
	addScope(t, s, served, "root_domain", "rules-served.example", "manual")
	addScope(t, s, served, "cidr", "198.51.100.0/24", "manual")
	expect("no scope of its own", "root_domain rules-served.example", "cidr 198.51.100.0/24")
	addScope(t, s, other, "keyword", "rules keyword", "agent")
	addScope(t, s, other, "root_domain", "rules-evil.example", "agent")
	expect("nothing in both", "keyword rules keyword", fmt.Sprintf("refused engagement %d", other))
	addScope(t, s, other, "cidr", "198.51.0.0/16", "manual")
	addScope(t, s, other, "subdomain", "app.rules-served.example", "manual")
	expect("overlap", "keyword rules keyword", "subdomain app.rules-served.example", "cidr 198.51.100.0/24")
}
