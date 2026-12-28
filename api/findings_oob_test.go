package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func getJSON(t *testing.T, h http.Handler, path string, out any) int {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("GET %s: %v (%s)", path, err, rec.Body)
		}
	}
	return rec.Code
}

func TestFindingDetailShowsCallbacks_Store(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	engagement := func(name string) (int64, int64) {
		for {
			task, exp, err := s.CreateEngagement(ctx, name, name)
			if err != nil {
				t.Fatal(err)
			}
			if task != exp { // equal ids would hide a mix-up
				return task, exp
			}
			if _, err := s.CreateExploration("", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	finding := func(task, exp int64) int64 {
		id, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: task, ExplorationID: exp, VulnClass: "ssrf", Severity: "high", Summary: "blind"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	taskID, expID := engagement("api-callbacks")
	otherTask, otherExp := engagement("api-callbacks-other")
	bound, bare := finding(taskID, expID), finding(taskID, expID)
	in, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{
		Protocol: "http", SourceIP: "203.0.113.9", HTTPMethod: "POST", HTTPPath: "/x",
		Headers: []tools.OOBHeader{{Name: "User-Agent", Value: "internal-fetcher"}}, Body: []byte("a<b>\xff"), BodySize: 9000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindFindingOOB(ctx, taskID, bound, in.ID, "proof", "GET /fetch"); err != nil {
		t.Fatal(err)
	}

	h := New(s, nil, taskID, expID).Handler()
	var detail struct {
		Bindings json.RawMessage `json:"oob_bindings"`
	}
	if code := getJSON(t, h, fmt.Sprintf("/api/findings/%d", bare), &detail); code != http.StatusOK || string(detail.Bindings) != "[]" {
		t.Errorf("a finding with no callbacks: %d, oob_bindings = %s; want []", code, detail.Bindings)
	}
	if code := getJSON(t, h, fmt.Sprintf("/api/findings/%d", bound), &detail); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	var bindings []tools.OOBBinding
	if err := json.Unmarshal(detail.Bindings, &bindings); err != nil || len(bindings) != 1 {
		t.Fatalf("oob_bindings = %s, %v", detail.Bindings, err)
	}
	if b := bindings[0]; b.Role != "proof" || b.Note != "GET /fetch" || b.Interaction.ID != in.ID || b.Interaction.HTTPPath != "/x" {
		t.Errorf("binding = %+v", b)
	}
	// The names web/src/lib/types.ts reads.
	if want := fmt.Sprintf(`[{"id":%d,"finding_id":%d,"role":"proof","note":"GET /fetch","position":0,"interaction":{"id":%d,`, bindings[0].ID, bound, in.ID); !strings.HasPrefix(string(detail.Bindings), want) {
		t.Errorf("oob_bindings = %s, want %s...", detail.Bindings, want)
	}
	if strings.Contains(string(detail.Bindings), "internal-fetcher") {
		t.Errorf("the finding carries the headers of every callback: %s", detail.Bindings)
	}

	var full struct {
		Interaction tools.OOBInteraction
		Body        string
		Truncated   bool `json:"body_truncated"`
	}
	path := fmt.Sprintf("/api/callbacks/%d", in.ID)
	if code := getJSON(t, h, path, &full); code != http.StatusOK {
		t.Fatalf("GET %s = %d", path, code)
	}
	if len(full.Interaction.Headers) != 1 || full.Interaction.Body != nil || full.Body != "a<b>\uFFFD" || !full.Truncated {
		t.Errorf("callback = %+v", full)
	}
	whole, err := s.RecordOOBInteraction(ctx, taskID, tools.OOBInteraction{Protocol: "smtp", Body: []byte("hi"), BodySize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if code := getJSON(t, h, fmt.Sprintf("/api/callbacks/%d", whole.ID), &full); code != http.StatusOK || full.Body != "hi" || full.Truncated {
		t.Errorf("a callback kept whole: %d %+v", code, full)
	}
	for p, want := range map[string]int{"/api/callbacks/0": http.StatusNotFound, "/api/callbacks/x": http.StatusBadRequest, fmt.Sprintf("/api/callbacks/%d", int64(1)<<60): http.StatusNotFound} {
		if code := getJSON(t, h, p, &full); code != want {
			t.Errorf("GET %s = %d, want %d", p, code, want)
		}
	}
	if code := getJSON(t, New(s, nil, otherTask, otherExp).Handler(), path, &full); code != http.StatusNotFound {
		t.Errorf("another engagement's callback: %d, want 404", code)
	}
}

type brokenOOBStore struct{ *mockStore }

func (brokenOOBStore) ListFindings(context.Context, int64) ([]tools.Finding, error) {
	return []tools.Finding{{ID: 1}}, nil
}

func (brokenOOBStore) ListFindingOOB(context.Context, int64, int64) ([]tools.OOBBinding, error) {
	return nil, errors.New("relation is gone")
}

func (brokenOOBStore) GetOOBInteraction(context.Context, int64, int64) (*tools.OOBInteraction, error) {
	return nil, errors.New("relation is gone")
}

// A finding must not look as if it had no callbacks when they could not be read.
func TestCallbacksThatCannotBeRead(t *testing.T) {
	h := New(brokenOOBStore{&mockStore{}}, nil, 1, 1).Handler()
	for _, path := range []string{"/api/findings/1", "/api/callbacks/1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "relation") {
			t.Errorf("GET %s = %d %s, want 500 without the database's words", path, rec.Code, rec.Body)
		}
	}
}
