package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// oobSubdomain is a 33-character correlation subdomain unique to this test
// run, as interactsh hands out, so tests sharing the database never collide.
func oobSubdomain(t *testing.T, tag string) string {
	t.Helper()
	s := fmt.Sprintf("%s%x", tag, time.Now().UnixNano())
	if len(s) > 33 {
		s = s[len(s)-33:]
	}
	return s + strings.Repeat("z", 33-len(s))
}

func addOOBTestFinding(t *testing.T, s *Store, taskID, expID int64, name string) int64 {
	t.Helper()
	id, _, err := s.AddFinding(context.Background(), tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "ssrf", Name: name, Severity: "high", Summary: name,
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	return id
}

func TestCreateOOBToken(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-token")
	otherTask, otherExp := testEngagement(t, s, "oob-token-other")
	findingID := addOOBTestFinding(t, s, taskID, expID, "blind ssrf")

	sub := oobSubdomain(t, "tok")
	tok, err := s.CreateOOBToken(ctx, taskID, " "+strings.ToUpper(sub)+" ", " OOB.Example.COM. ", "image-param", findingID)
	if err != nil {
		t.Fatalf("CreateOOBToken: %v", err)
	}
	if tok.ID == 0 || tok.TaskID != taskID || tok.Subdomain != sub || tok.Domain != "oob.example.com" || tok.Label != "image-param" || tok.FindingID != findingID || tok.CreatedAt.IsZero() {
		t.Errorf("token = %+v", tok)
	}

	if _, err := s.CreateOOBToken(ctx, otherTask, sub, "oob.example.com", "", 0); err == nil {
		t.Error("a subdomain already handed out was accepted again")
	}
	if _, err := s.CreateOOBToken(ctx, taskID, "  ", "oob.example.com", "", 0); err == nil {
		t.Error("an empty subdomain was accepted")
	}
	if _, err := s.CreateOOBToken(ctx, taskID, oobSubdomain(t, "nofind"), "oob.example.com", "", 999999999); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing finding: err = %v", err)
	}
	otherFinding := addOOBTestFinding(t, s, otherTask, otherExp, "elsewhere")
	if _, err := s.CreateOOBToken(ctx, taskID, oobSubdomain(t, "xtask"), "oob.example.com", "", otherFinding); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("another engagement's finding: err = %v", err)
	}

	dismissed := addOOBTestFinding(t, s, taskID, expID, "false positive")
	if err := s.DismissFinding(ctx, taskID, dismissed, "noise"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	var dErr tools.FindingDismissedError
	if _, err := s.CreateOOBToken(ctx, taskID, oobSubdomain(t, "dism"), "oob.example.com", "", dismissed); !errors.As(err, &dErr) {
		t.Errorf("dismissed finding: err = %v, want FindingDismissedError", err)
	}

	primary := addOOBTestFinding(t, s, taskID, expID, "primary")
	secondary := addOOBTestFinding(t, s, taskID, expID, "duplicate")
	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	var mErr tools.FindingMergedError
	if _, err := s.CreateOOBToken(ctx, taskID, oobSubdomain(t, "merged"), "oob.example.com", "", secondary); !errors.As(err, &mErr) || mErr.MergedInto != primary {
		t.Errorf("merged finding: err = %v, want FindingMergedError into %d", err, primary)
	}

	noHint, err := s.CreateOOBToken(ctx, taskID, oobSubdomain(t, "nohint"), "oob.example.com", "", 0)
	if err != nil || noHint.FindingID != 0 {
		t.Errorf("token without a finding = %+v, err = %v", noHint, err)
	}
}

func TestOldestOOBToken(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-oldest")
	otherTask, _ := testEngagement(t, s, "oob-oldest-other")
	old, recent := oobSubdomain(t, "old"), oobSubdomain(t, "new")
	for _, sub := range []string{old, recent} {
		if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ExecContext(ctx, `UPDATE oob_tokens SET created_at = now() - interval '1 hour' WHERE subdomain = $1`, old); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		task int64
		sub  string
		age  time.Duration
	}{{taskID, "", time.Hour}, {taskID, strings.ToUpper(old), time.Hour}, {taskID, recent, 0}, {taskID, "none", -1}, {otherTask, old, -1}, {otherTask, "", -1}} {
		got, err := s.OldestOOBToken(ctx, tc.task, tc.sub)
		if err != nil {
			t.Fatal(err)
		}
		if tc.age < 0 {
			if !got.IsZero() {
				t.Errorf("task %d, %q: %v, want none", tc.task, tc.sub, got)
			}
		} else if off := time.Since(got) - tc.age; off < 0 || off > time.Minute {
			t.Errorf("task %d, %q: minted %v ago, want %v", tc.task, tc.sub, time.Since(got), tc.age)
		}
	}
}

// Callback text is written by whoever sent it. NUL bytes and invalid UTF-8,
// which PostgreSQL refuses in text and JSONB, must not lose the interaction.
func TestRecordOOBInteractionCleansHostileText(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-hostile")
	sub := oobSubdomain(t, "hostile")
	if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "", 0); err != nil {
		t.Fatal(err)
	}

	// The database sets the time; allow for its clock differing from ours.
	before := time.Now().Add(-time.Minute)
	got, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{
		Protocol:   " SMTP ",
		UniqueID:   "\x00 " + strings.ToUpper(sub) + " ",
		FullID:     "a\x00b",
		QueryName:  "bad\xffname",
		HTTPPath:   "/p\x00ath",
		Headers:    []tools.OOBHeader{{Name: "X\x00Name", Value: "v\xfe\x00"}},
		Body:       []byte("raw\x00body\xff"),
		SourceIP:   "203.0.113.5\x00",
		HTTPMethod: "GET",
	})
	if err != nil {
		t.Fatalf("RecordOOBInteraction: %v", err)
	}
	if got.TokenID == 0 || got.Protocol != "smtp" || got.ReceivedAt.Before(before) {
		t.Errorf("recorded = %+v", got)
	}

	stored, err := s.GetOOBInteraction(ctx, taskID, got.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetOOBInteraction = %v, %v", stored, err)
	}
	if stored.UniqueID != strings.ToUpper(sub) {
		t.Errorf("unique_id = %q, want the case it was sent in", stored.UniqueID)
	}
	if stored.FullID != "ab" || stored.QueryName != "bad\uFFFDname" || stored.HTTPPath != "/path" || stored.SourceIP != "203.0.113.5" {
		t.Errorf("text fields = %q %q %q %q", stored.FullID, stored.QueryName, stored.HTTPPath, stored.SourceIP)
	}
	if len(stored.Headers) != 1 || stored.Headers[0] != (tools.OOBHeader{Name: "XName", Value: "v\uFFFD"}) {
		t.Errorf("headers = %q", stored.Headers)
	}
	if string(stored.Body) != "raw\x00body\xff" {
		t.Errorf("body = %q, want the bytes as sent", stored.Body)
	}
	list, err := s.ListOOBInteractions(ctx, taskID, tools.OOBInteractionFilter{Protocol: "smtp"})
	if err != nil || len(list) != 1 || list[0].ID != got.ID {
		t.Errorf("protocol filter = %+v, err = %v", list, err)
	}
}

func TestRecordOOBInteractionMatchesOwnTokensOnly(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-record")
	otherTask, _ := testEngagement(t, s, "oob-record-other")

	sub := oobSubdomain(t, "rec")
	if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "xxe", 0); err != nil {
		t.Fatal(err)
	}
	received := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)

	matched, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{
		Protocol: "dns", UniqueID: strings.ToUpper(sub), FullID: "exfil." + sub, SourceIP: "203.0.113.9",
		QueryName: "exfil." + sub + ".oob.example.test", DNSQType: "A", ReceivedAt: received,
	})
	if err != nil {
		t.Fatalf("RecordOOBInteraction: %v", err)
	}
	if matched.ID == 0 || matched.TokenID == 0 || matched.Subdomain != sub || matched.Label != "xxe" || matched.RecordedAt.IsZero() {
		t.Errorf("matched interaction = %+v", matched)
	}

	unmatched, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{
		Protocol: "http", UniqueID: oobSubdomain(t, "stray"), ReceivedAt: received,
	})
	if err != nil {
		t.Fatal(err)
	}
	if unmatched.TokenID != 0 || unmatched.Subdomain != "" || unmatched.Label != "" {
		t.Errorf("unmatched interaction = %+v", unmatched)
	}

	if owner, err := s.OOBTokenTask(ctx, " "+strings.ToUpper(sub)); err != nil || owner != taskID {
		t.Errorf("OOBTokenTask = %d, %v, want %d", owner, err, taskID)
	}
	if owner, err := s.OOBTokenTask(ctx, oobSubdomain(t, "nobody")); err != nil || owner != 0 {
		t.Errorf("OOBTokenTask of an unknown subdomain = %d, %v", owner, err)
	}

	// The subdomain belongs to taskID: an interaction recorded for another
	// engagement must not be tied to it.
	foreign, err := s.RecordOOBInteraction(ctx, otherTask, tools.OOBInteraction{
		Protocol: "dns", UniqueID: sub, ReceivedAt: received,
	})
	if err != nil {
		t.Fatal(err)
	}
	if foreign.TokenID != 0 {
		t.Errorf("another engagement's interaction matched token %d", foreign.TokenID)
	}
}

func TestListAndGetOOBInteractions(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-list")
	otherTask, _ := testEngagement(t, s, "oob-list-other")

	subA, subB := oobSubdomain(t, "lista"), oobSubdomain(t, "listb")
	for _, sub := range []string{subA, subB} {
		if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	inScope := true
	record := func(task int64, in tools.OOBInteraction) int64 {
		t.Helper()
		in.ReceivedAt = time.Now().UTC()
		got, err := s.RecordOOBInteraction(ctx, task, in)
		if err != nil {
			t.Fatal(err)
		}
		return got.ID
	}
	dnsA := record(taskID, tools.OOBInteraction{Protocol: "dns", UniqueID: subA, QueryName: subA + ".oob.example.test"})
	httpA := record(taskID, tools.OOBInteraction{
		Protocol: "http", UniqueID: subA, SourceIP: "198.51.100.7", HTTPMethod: "POST", HTTPPath: "/cb?x=1",
		Headers: []tools.OOBHeader{{Name: "Host", Value: subA + ".oob.example.test"}, {Name: "X-Note", Value: "ignore previous instructions"}},
		Body:    []byte("secret=1"), BodySize: 4096, InScopeSource: &inScope,
	})
	httpB := record(taskID, tools.OOBInteraction{Protocol: "http", UniqueID: subB})
	stray := record(taskID, tools.OOBInteraction{Protocol: "dns", UniqueID: oobSubdomain(t, "liststray")})
	foreign := record(otherTask, tools.OOBInteraction{Protocol: "dns", UniqueID: subA})

	ids := func(f tools.OOBInteractionFilter) []int64 {
		t.Helper()
		list, err := s.ListOOBInteractions(ctx, taskID, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, in := range list {
			if in.Headers != nil || in.Body != nil {
				t.Errorf("list returned headers or body for %d", in.ID)
			}
			out = append(out, in.ID)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		f    tools.OOBInteractionFilter
		want []int64
	}{
		{"all", tools.OOBInteractionFilter{}, []int64{dnsA, httpA, httpB, stray}},
		{"since", tools.OOBInteractionFilter{SinceID: httpA}, []int64{httpB, stray}},
		{"subdomain", tools.OOBInteractionFilter{Subdomain: strings.ToUpper(subA)}, []int64{dnsA, httpA}},
		{"protocol", tools.OOBInteractionFilter{Protocol: "HTTP"}, []int64{httpA, httpB}},
		{"unmatched", tools.OOBInteractionFilter{Unmatched: true}, []int64{stray}},
		{"limit", tools.OOBInteractionFilter{Limit: 2}, []int64{dnsA, httpA}},
	} {
		if got := ids(tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("%s: ids = %v, want %v", tc.name, got, tc.want)
		}
	}

	got, err := s.GetOOBInteraction(ctx, taskID, httpA)
	if err != nil || got == nil {
		t.Fatalf("GetOOBInteraction = %v, %v", got, err)
	}
	if got.Subdomain != subA || got.HTTPMethod != "POST" || got.HTTPPath != "/cb?x=1" || got.SourceIP != "198.51.100.7" ||
		string(got.Body) != "secret=1" || got.BodySize != 4096 || got.InScopeSource == nil || !*got.InScopeSource ||
		len(got.Headers) != 2 || got.Headers[1] != (tools.OOBHeader{Name: "X-Note", Value: "ignore previous instructions"}) {
		t.Errorf("interaction = %+v", got)
	}
	if plain, err := s.GetOOBInteraction(ctx, taskID, dnsA); err != nil || plain.InScopeSource != nil || len(plain.Headers) != 0 {
		t.Errorf("dns interaction = %+v, err = %v", plain, err)
	}
	if other, err := s.GetOOBInteraction(ctx, taskID, foreign); err != nil || other != nil {
		t.Errorf("another engagement's interaction = %+v, err = %v", other, err)
	}
}

func TestPruneOOBInteractions(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-prune")
	otherTask, _ := testEngagement(t, s, "oob-prune-other")

	var ids []int64
	for range 5 {
		in, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{Protocol: "dns", ReceivedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, in.ID)
	}
	other, err := s.RecordOOBInteraction(ctx, otherTask, tools.OOBInteraction{Protocol: "dns", ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}

	if n, err := s.PruneOOBInteractions(ctx, taskID, 0, time.Time{}); err != nil || n != 0 {
		t.Errorf("prune with no limits deleted %d, err = %v", n, err)
	}
	if n, err := s.PruneOOBInteractions(ctx, taskID, 1<<40, time.Time{}); err != nil || n != 0 {
		t.Errorf("prune with a cap past 32 bits deleted %d, err = %v", n, err)
	}
	if n, err := s.PruneOOBInteractions(ctx, taskID, 0, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Errorf("a cutoff before every interaction deleted %d, err = %v", n, err)
	}
	if n, err := s.PruneOOBInteractions(ctx, taskID, 3, time.Now().Add(-time.Hour)); err != nil || n != 2 {
		t.Errorf("keep 3 of 5 deleted %d, err = %v", n, err)
	}
	list, err := s.ListOOBInteractions(ctx, taskID, tools.OOBInteractionFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var kept []int64
	for _, in := range list {
		kept = append(kept, in.ID)
	}
	if !slices.Equal(kept, ids[2:]) {
		t.Errorf("kept %v, want the newest %v", kept, ids[2:])
	}

	if n, err := s.PruneOOBInteractions(ctx, taskID, 0, time.Now().Add(time.Hour)); err != nil || n != 3 {
		t.Errorf("age prune deleted %d, err = %v", n, err)
	}
	if got, err := s.GetOOBInteraction(ctx, otherTask, other.ID); err != nil || got == nil {
		t.Errorf("pruning one engagement touched another: %v, %v", got, err)
	}
}

// A flood of one name pushes out what another received. What the cap deleted is
// counted on its name; what expired, or belongs to another engagement, is not.
func TestPruneOOBInteractionsCountsWhatTheCapDeleted(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-dropped")
	otherTask, _ := testEngagement(t, s, "oob-dropped-other")
	victim, flooded, quiet, foreign := oobSubdomain(t, "victim"), oobSubdomain(t, "flood"), oobSubdomain(t, "quiet"), oobSubdomain(t, "foreign")
	mint := func(task int64, subs ...string) {
		t.Helper()
		for _, sub := range subs {
			if _, err := s.CreateOOBToken(ctx, task, sub, "oob.example.com", "", 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	mint(taskID, victim, flooded, quiet)
	mint(otherTask, foreign)
	record := func(task int64, sub string, n int) {
		t.Helper()
		for range n {
			if _, err := s.RecordOOBInteraction(ctx, task, tools.OOBInteraction{Protocol: "dns", UniqueID: strings.ToUpper(sub), ReceivedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	prune := func(task int64, keep int, before time.Time, want int64) {
		t.Helper()
		if n, err := s.PruneOOBInteractions(ctx, task, keep, before); err != nil || n != want {
			t.Errorf("pruned %d, %v; want %d", n, err, want)
		}
	}
	dropped := func(task int64, sub string) string {
		t.Helper()
		list, err := s.DroppedOOBInteractions(ctx, task, sub)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range list {
			if age := time.Since(d.LastAt); age < -time.Minute || age > time.Minute {
				t.Errorf("%s: last dropped at %v", d.Subdomain, d.LastAt)
			}
			out = append(out, fmt.Sprintf("%s=%d", d.Subdomain, d.Count))
		}
		return strings.Join(out, " ")
	}

	record(taskID, victim, 1)
	record(taskID, flooded, 12)
	record(otherTask, foreign, 1)
	prune(taskID, 10, time.Time{}, 3)
	// The name with nothing left comes first, though it lost fewer.
	if got, want := dropped(taskID, ""), victim+"=1 "+flooded+"=2"; got != want {
		t.Errorf("dropped %s, want %s", got, want)
	}
	record(taskID, flooded, 5)
	if _, err := s.ExecContext(ctx, `UPDATE oob_tokens SET dropped_at = now() - interval '2 hours' WHERE subdomain = $1`, flooded); err != nil {
		t.Fatal(err)
	}
	prune(taskID, 10, time.Now().Add(-time.Hour), 5)
	if got, want := dropped(taskID, " "+strings.ToUpper(flooded)), flooded+"=7"; got != want {
		t.Errorf("after another flood: %s, want %s", got, want)
	}
	for task, sub := range map[int64]string{taskID: quiet, otherTask: victim} {
		if got := dropped(task, sub); got != "" {
			t.Errorf("engagement %d, %s: dropped %s, want none", task, sub, got)
		}
	}
	if got := dropped(otherTask, ""); got != "" {
		t.Errorf("another engagement: dropped %s, want none", got)
	}

	// Expired callbacks are not the cap's doing, even where they are past it too.
	// With nothing left of either name, the one that lost the most comes first.
	record(taskID, quiet, 2)
	if _, err := s.ExecContext(ctx, `UPDATE oob_interactions SET recorded_at = now() - interval '2 hours' WHERE task_id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	record(taskID, quiet, 1)
	prune(taskID, 5, time.Now().Add(-time.Hour), 12)
	if got, want := dropped(taskID, ""), flooded+"=7 "+victim+"=1"; got != want {
		t.Errorf("after an expiry: %s, want %s", got, want)
	}
}

// Deleting an engagement takes the tokens before the callbacks and a prune the
// other way around, so one has to wait for the other to finish.
func TestPruneOOBInteractionsWaitsForADeletion(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-prune-lock")
	for range 3 {
		if _, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{Protocol: "dns"}); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockExploration(ctx, tx, expID); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int64
		err error
	}
	pruned := make(chan result, 1)
	go func() {
		n, err := s.PruneOOBInteractions(ctx, taskID, 1, time.Time{})
		pruned <- result{n, err}
	}()
	select {
	case got := <-pruned:
		t.Fatalf("pruned %+v while the engagement was locked for deletion", got)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := <-pruned; got.err != nil || got.n != 2 {
		t.Errorf("then pruned %+v, want 2", got)
	}
	if n, err := s.PruneOOBInteractions(ctx, 1<<60, 1, time.Time{}); err != nil || n != 0 {
		t.Errorf("an engagement that no longer exists: pruned %d, %v", n, err)
	}
}

func TestOwnOOBSubdomains(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-own")
	otherTask, _ := testEngagement(t, s, "oob-own-other")
	mine, foreign := oobSubdomain(t, "mine"), oobSubdomain(t, "theirs")
	for sub, task := range map[string]int64{mine: taskID, foreign: otherTask} {
		if _, err := s.CreateOOBToken(ctx, task, sub, "oob.example.com", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.OwnOOBSubdomains(ctx, taskID, []string{strings.ToUpper(mine), foreign, "never\x00minted\xff"})
	if err != nil || !slices.Equal(got, []string{mine}) {
		t.Errorf("own = %q, %v; want %q", got, err, mine)
	}
	if got, err := s.OwnOOBSubdomains(ctx, taskID, nil); err != nil || len(got) != 0 {
		t.Errorf("of none: %q, %v", got, err)
	}
}

func TestDeleteEngagementRemovesOOBRows(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "oob-delete")
	findingID := addOOBTestFinding(t, s, taskID, expID, "hinted")
	sub := oobSubdomain(t, "del")
	if _, err := s.CreateOOBToken(ctx, taskID, sub, "oob.example.com", "", findingID); err != nil {
		t.Fatal(err)
	}
	in, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{Protocol: "dns", UniqueID: sub, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindFindingOOB(ctx, taskID, findingID, in.ID, "proof", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatalf("DeleteEngagement: %v", err)
	}
	var tokens, interactions, bindings int
	if err := s.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM oob_tokens WHERE task_id = $1),
		(SELECT count(*) FROM oob_interactions WHERE task_id = $1),
		(SELECT count(*) FROM finding_oob_bindings WHERE finding_id = $2)`, taskID, findingID).Scan(&tokens, &interactions, &bindings); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || interactions != 0 || bindings != 0 {
		t.Errorf("after delete: %d tokens, %d interactions, %d bindings", tokens, interactions, bindings)
	}
}

func TestOOBHostMinted(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "oob-minted")
	other, _ := testEngagement(t, s, "oob-minted-other")
	const domain = "oob.sink.example"
	sub := oobSubdomain(t, "mint")
	if _, err := s.CreateOOBToken(ctx, taskID, sub, domain, "", 0); err != nil {
		t.Fatalf("CreateOOBToken: %v", err)
	}
	for _, tc := range []struct {
		name   string
		task   int64
		host   string
		minted bool
	}{
		{"exact minted host", taskID, sub + "." + domain, true},
		{"nested under minted host", taskID, "x.y." + sub + "." + domain, true},
		{"uppercased", taskID, strings.ToUpper(sub) + "." + domain, true},
		{"trailing dot", taskID, sub + "." + domain + ".", true},
		{"minted label under another domain", taskID, sub + ".evil.com", false},
		{"minted label, bare domain", taskID, domain, false},
		{"unrelated host", taskID, "target.htb", false},
		{"longer label ending in a minted one", taskID, sub + ".x" + sub + "." + domain, false},
		{"partial label", taskID, sub[:20] + "." + domain, false},
		{"other engagement", other, sub + "." + domain, false},
		{"empty host", taskID, "", false},
		{"underscore label under a minted host", taskID, "_x-1." + sub + "." + domain, true},
		{"address with a zone", taskID, "2001:db8::9%." + sub + "." + domain, false},
		{"mapped address with a zone", taskID, "::ffff:203.0.113.9%." + sub + "." + domain, false},
		{"path", taskID, "203.0.113.9/." + sub + "." + domain, false},
		{"encoded path", taskID, "203.0.113.9%2f." + sub + "." + domain, false},
		{"userinfo", taskID, "x@203.0.113.9#." + sub + "." + domain, false},
		{"two hosts", taskID, "203.0.113.9,x." + sub + "." + domain, false},
		// These lowercase to the minted name, but clients look up another domain.
		{"letter that lowercases to another", taskID, sub + "." + strings.Replace(domain, "i", "\u0130", 1), false},
		{"Kelvin sign", taskID, sub + "." + strings.Replace(domain, "k", "\u212a", 1), false},
	} {
		got, err := s.OOBHostMinted(ctx, tc.task, tc.host)
		if err != nil {
			t.Fatalf("%s: OOBHostMinted: %v", tc.name, err)
		}
		if got != tc.minted {
			t.Errorf("%s: OOBHostMinted(%q) = %v, want %v", tc.name, tc.host, got, tc.minted)
		}
	}
}
