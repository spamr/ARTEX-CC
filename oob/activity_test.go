package oob

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestActivityEntry(t *testing.T) {
	many := make([]tools.OOBInteraction, maxActivityNames+2)
	var listed strings.Builder
	for i := range many {
		many[i] = tools.OOBInteraction{Subdomain: fmt.Sprintf("n%d", i), Protocol: "dns"}
		if i < maxActivityNames {
			fmt.Fprintf(&listed, "n%d: 1 DNS\n", i)
		}
	}
	for name, c := range map[string]struct {
		stored          []tools.OOBInteraction
		summary, detail string
	}{
		"one": {[]tools.OOBInteraction{{Subdomain: "abc", Protocol: "dns"}},
			"1 out-of-band callback to abc (1 DNS)", "abc: 1 DNS"},
		"one name, labeled": {[]tools.OOBInteraction{
			{Subdomain: "abc", Label: "url parameter", Protocol: "http"}, {Subdomain: "abc", Label: "url parameter", Protocol: "dns"},
			{Subdomain: "abc", Label: "url parameter", Protocol: "https"}, {Subdomain: "abc", Label: "url parameter", Protocol: "smtp"},
		}, "4 out-of-band callbacks to url parameter (1 DNS, 2 HTTP, 1 SMTP)", "abc: 1 DNS, 2 HTTP, 1 SMTP (url parameter)"},
		"two names": {[]tools.OOBInteraction{{Subdomain: "abc", Protocol: "dns"}, {Subdomain: "def", Label: " xxe\nin body ", Protocol: "dns"}, {Subdomain: "abc", Protocol: "dns"}},
			"3 out-of-band callbacks to 2 names (3 DNS)", "abc: 2 DNS\ndef: 1 DNS (xxe in body)"},
		"long label": {[]tools.OOBInteraction{{Subdomain: "abc", Label: strings.Repeat("x", 10000), Protocol: "dns"}},
			"1 out-of-band callback to " + strings.Repeat("x", maxActivityLabel) + " (1 DNS)", "abc: 1 DNS (" + strings.Repeat("x", maxActivityLabel) + ")"},
		"many names": {many, "22 out-of-band callbacks to 22 names (22 DNS)", listed.String() + "and 2 more names"},
		// The feed shows an entry as the engagement's own words.
		"nothing a sender wrote": {[]tools.OOBInteraction{{Subdomain: "abc", Protocol: "SENDER", UniqueID: "SENDER", FullID: "SENDER", SourceIP: "SENDER",
			QueryName: "SENDER", DNSQType: "SENDER", HTTPMethod: "SENDER", HTTPPath: "SENDER", Body: []byte("SENDER"), Headers: []tools.OOBHeader{{Name: "SENDER", Value: "SENDER"}}}},
			"1 out-of-band callback to abc (1 other)", "abc: 1 other"},
	} {
		want := tools.ActivityEntry{Kind: "callback", Tool: "oob_interactions", Summary: c.summary, Detail: c.detail}
		if got := activityEntry(c.stored); got != want {
			t.Errorf("%s:\ngot  %+v\nwant %+v", name, got, want)
		}
	}
}

type fullLog struct{ tried []int64 }

func (l *fullLog) LogTaskActivity(_ context.Context, taskID int64, _ tools.ActivityEntry) error {
	l.tried = append(l.tried, taskID)
	return errors.New("disk full")
}

func TestActivityOnFetchGivesUpOnAFailingLog(t *testing.T) {
	var logs strings.Builder
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	log := &fullLog{}
	ActivityOnFetch(log)(context.Background(), 7, batchOf(1, "a"))
	if !slices.Equal(log.tried, []int64{7}) || !strings.Contains(logs.String(), "disk full") {
		t.Errorf("tried %v, logged %q; want one try and a warning", log.tried, logs.String())
	}
}

func TestListenerReportsEachFetchOnce(t *testing.T) {
	ctx := context.Background()
	st := &memStore{owners: map[string]int64{"a": 1, "b": 2, "c": 3}, refuse: map[string]bool{"b": true}}
	src := &scriptSource{batches: [][]tools.OOBInteraction{slices.Concat(batchOf(3, "a"), batchOf(1, "b"), batchOf(1, "stray"), batchOf(1, "c")), nil, batchOf(1, "a")}}
	var got []string
	l := NewListener(src, st, ListenerConfig{OnFetch: func(ctx context.Context, task int64, stored []tools.OOBInteraction) {
		if ctx.Err() != nil {
			t.Error("called with a context that has ended")
		}
		var ids []int64
		for _, in := range stored {
			ids = append(ids, in.ID)
		}
		got = append(got, fmt.Sprint(task, ids))
	}})
	sync := func(step string, want ...string) {
		t.Helper()
		got = nil
		if err := l.Sync(ctx, 9); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s reported %q, want %q", step, got, want)
		}
	}
	sync("two engagements' stored, the third's refused", "1 [1 2 3]", "3 [4]")
	st.refuse = nil
	sync("the refused one, held until now", "2 [5]")

	// What was held is stored before the poll that fails.
	st.refuse = map[string]bool{"a": true}
	sync("nothing stored")
	st.refuse, src.errs, got = nil, []error{errors.New("server down")}, nil
	if err := l.Sync(ctx, 9); err == nil || !slices.Equal(got, []string{"1 [6]"}) {
		t.Errorf("a failed poll: %v, reported %q; want what was held", err, got)
	}

	// Close reports what it stored, though its time is over and some was refused.
	src.batches, st.refuse = [][]tools.OOBInteraction{append(batchOf(1, "a"), batchOf(1, "b")...)}, map[string]bool{"a": true, "b": true}
	sync("held again")
	delete(st.refuse, "b")
	got = nil
	over, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.Close(over); err == nil || !slices.Equal(got, []string{"2 [7]"}) {
		t.Errorf("Close = %v, reported %q; want what it stored", err, got)
	}
}

// A locked activity table must neither keep a fetch from pruning nor hold it up
// for long, and a caller that has gone must not cost the entry.
func TestListenerPrunesBeforeItReports(t *testing.T) {
	st := &memStore{owners: map[string]int64{"a": 1}}
	ctx, cancel := context.WithCancel(context.Background())
	src := &scriptSource{batches: [][]tools.OOBInteraction{{{UniqueID: "a", Body: []byte("b"), Headers: []tools.OOBHeader{{Name: "h"}}}}}, poll: func(context.Context) { cancel() }}
	called := false
	l := NewListener(src, st, ListenerConfig{MaxPerEngagement: 5, OnFetch: func(ctx context.Context, _ int64, stored []tools.OOBInteraction) {
		called = true
		if stored[0].Body != nil || stored[0].Headers != nil || st.stored[0].in.Body == nil {
			t.Errorf("reported %+v; want headers and body in the store only", stored)
		}
		if len(st.prunes) != 1 {
			t.Errorf("%d prunes before the report, want 1", len(st.prunes))
		}
		if at, ok := ctx.Deadline(); ctx.Err() != nil || !ok || time.Until(at) > fetchedTimeout {
			t.Errorf("deadline %v, %v, %v; want one within %v", at, ok, ctx.Err(), fetchedTimeout)
		}
	}})
	if err := l.Sync(ctx, 1); err != nil || !called {
		t.Errorf("Sync = %v, reported: %v", err, called)
	}
}
