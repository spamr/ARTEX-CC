package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func addFingerprinted(t *testing.T, s *Store, taskID, expID int64, intentID int64, fp string) (int64, error) {
	t.Helper()
	id, _, err := s.AddFinding(context.Background(), tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intentID, VulnClass: "idor", Severity: "high",
		Summary: "IDOR on /api/users/1", Fingerprint: fp,
		Location: tools.FindingLocation{Method: "GET", Path: "/api/users/{id}", Parameter: "id", Operation: "user"},
	})
	return id, err
}

func wantDuplicateOf(t *testing.T, err error, id int64) {
	t.Helper()
	var dup *tools.DuplicateFindingError
	if !errors.As(err, &dup) {
		t.Fatalf("err = %v, want a duplicate of finding %d", err, id)
	}
	if dup.Existing.ID != id || dup.Existing.NodeID == 0 || dup.Existing.Summary != "IDOR on /api/users/1" {
		t.Errorf("duplicate of %+v, want finding %d", dup.Existing, id)
	}
}

func findingFingerprint(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var fp sql.NullString
	if err := s.QueryRowContext(context.Background(), `SELECT fingerprint FROM findings WHERE id = $1`, id).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	return fp.String
}

func TestAddFindingRefusesLiveFingerprintDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "fingerprint")
	otherTask, otherExp := testEngagement(t, s, "fingerprint-other")

	first, err := addFingerprinted(t, s, taskID, expID, 0, "fp-a")
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	_, err = addFingerprinted(t, s, taskID, expID, 0, "fp-a")
	wantDuplicateOf(t, err, first)
	var loc tools.FindingLocation
	if err := s.QueryRowContext(ctx, `SELECT method, path, parameter, operation FROM findings WHERE id = $1`, first).
		Scan(&loc.Method, &loc.Path, &loc.Parameter, &loc.Operation); err != nil {
		t.Fatal(err)
	}
	if loc != (tools.FindingLocation{Method: "GET", Path: "/api/users/{id}", Parameter: "id", Operation: "user"}) {
		t.Errorf("stored location %+v", loc)
	}

	if _, err := addFingerprinted(t, s, otherTask, otherExp, 0, "fp-a"); err != nil {
		t.Errorf("another engagement's finding was refused: %v", err)
	}
	for range 2 {
		if _, err := addFingerprinted(t, s, taskID, expID, 0, ""); err != nil {
			t.Errorf("a finding without a fingerprint was refused: %v", err)
		}
	}

	if err := s.DismissFinding(ctx, taskID, first, "false positive"); err != nil {
		t.Fatalf("DismissFinding: %v", err)
	}
	second, err := addFingerprinted(t, s, taskID, expID, 0, "fp-a")
	if err != nil {
		t.Fatalf("a dismissed finding still held its fingerprint: %v", err)
	}

	primary, err := addFingerprinted(t, s, taskID, expID, 0, "fp-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{second}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if _, err := addFingerprinted(t, s, taskID, expID, 0, "fp-a"); err != nil {
		t.Errorf("a finding merged into one with its own fingerprint still held its fingerprint: %v", err)
	}
}

func addAt(t *testing.T, s *Store, taskID, expID int64, fp, path string) int64 {
	t.Helper()
	in := tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high",
		Summary: "IDOR on /api/users/1", Fingerprint: fp,
	}
	if path != "" {
		in.Location = tools.FindingLocation{Method: "GET", Path: path}
	}
	id, _, err := s.AddFinding(context.Background(), in)
	if err != nil {
		t.Fatalf("AddFinding %s: %v", path, err)
	}
	return id
}

func findingPath(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var p string
	if err := s.QueryRowContext(context.Background(), `SELECT path FROM findings WHERE id = $1`, id).Scan(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMergeMovesFingerprintToPrimaryDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "fingerprint-merge")

	dismissed := addAt(t, s, taskID, expID, "fp-m", "/dismissed")
	if err := s.DismissFinding(ctx, taskID, dismissed, "false positive"); err != nil {
		t.Fatal(err)
	}
	primary := addAt(t, s, taskID, expID, "", "")
	low := addAt(t, s, taskID, expID, "fp-m", "/low")
	high := addAt(t, s, taskID, expID, "fp-n", "/high")
	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{high, low}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if fp, path := findingFingerprint(t, s, primary), findingPath(t, s, primary); fp != "fp-m" || path != "/low" {
		t.Errorf("primary has fingerprint %q at %q, want the lowest secondary's fp-m at /low", fp, path)
	}

	// Non-live holders of fp-m sit on both sides of the primary, so this
	// fails if the holder lookup stops filtering on merged and dismissed.
	_, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "again", Fingerprint: "fp-m"})
	wantDuplicateOf(t, err, primary)
	addAt(t, s, taskID, expID, "fp-n", "/high")

	owner := addAt(t, s, taskID, expID, "fp-p", "/owner")
	other := addAt(t, s, taskID, expID, "fp-q", "/other")
	if _, err := s.MergeFindings(ctx, taskID, owner, []int64{other}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	if fp, path := findingFingerprint(t, s, owner), findingPath(t, s, owner); fp != "fp-p" || path != "/owner" {
		t.Errorf("a primary with its own fingerprint now has %q at %q", fp, path)
	}
	addAt(t, s, taskID, expID, "fp-q", "/other")
	_, _, err = s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "again", Fingerprint: "fp-p"})
	wantDuplicateOf(t, err, owner)
}

func TestMergeLeavesPrimaryKeylessDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "fingerprint-merge-keep")
	wantKeyless := func(what string, id int64, path string) {
		t.Helper()
		if fp, p := findingFingerprint(t, s, id), findingPath(t, s, id); fp != "" || p != path {
			t.Errorf("%s: primary has fingerprint %q at %q, want none at %q", what, fp, p, path)
		}
	}

	intent := doneIntent(t, s, expID, "found")
	superseded, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, IntentID: intent, VulnClass: "idor", Severity: "high", Summary: "old",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatal(err)
	}
	// Only a scanner lead that nothing backs can still be merged into it.
	lead := addAt(t, s, taskID, expID, "fp-s", "/s")
	if err := s.SetFindingStatus(lead, FindingStatusLead); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MergeFindings(ctx, taskID, superseded, []int64{lead}); err != nil {
		t.Fatal(err)
	}
	wantKeyless("superseded primary", superseded, "")
	addAt(t, s, taskID, expID, "fp-s", "/s")

	own := addAt(t, s, taskID, expID, "", "/own")
	if _, err := s.MergeFindings(ctx, taskID, own, []int64{addAt(t, s, taskID, expID, "fp-o", "/o")}); err != nil {
		t.Fatal(err)
	}
	wantKeyless("primary with its own endpoint", own, "/own")
	addAt(t, s, taskID, expID, "fp-o", "/o")
}

func TestAddFindingConcurrentFingerprintDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, expID := testEngagement(t, s, "fingerprint-race")

	const n = 8
	ids := make([]int64, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ids[i], errs[i] = addFingerprinted(t, s, taskID, expID, 0, "fp-race")
		}()
	}
	close(start)
	wg.Wait()

	var winner int64
	for i, err := range errs {
		if err == nil {
			if winner != 0 {
				t.Fatalf("findings %d and %d were both recorded", winner, ids[i])
			}
			winner = ids[i]
		}
	}
	if winner == 0 {
		t.Fatalf("no report was recorded: %v", errs)
	}
	for _, err := range errs {
		if err != nil {
			wantDuplicateOf(t, err, winner)
		}
	}
}

func TestReopenReleasesFindingFingerprintDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "fingerprint-reopen")
	intent := doneIntent(t, s, expID, "idor found")
	old, err := addFingerprinted(t, s, taskID, expID, intent, "fp-reopen")
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	if _, err := s.ReopenNode(ctx, expID, intent, "web-ui", "redo"); err != nil {
		t.Fatalf("ReopenNode: %v", err)
	}
	if fp := findingFingerprint(t, s, old); fp != "" {
		t.Errorf("superseded finding kept fingerprint %q", fp)
	}
	if _, err := addFingerprinted(t, s, taskID, expID, intent, "fp-reopen"); err != nil {
		t.Errorf("the redo's report was refused: %v", err)
	}
}
