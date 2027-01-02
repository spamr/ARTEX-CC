package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func reopenRequest(h http.Handler, id int64, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/reopen", id), strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHandleReopenNode_ReasonRequired(t *testing.T) {
	h := newTestAPI(&mockStore{}).Handler()
	for _, body := range []string{`{}`, `{"reason":"  "}`} {
		rec := reopenRequest(h, 5, body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reason is required") {
			t.Errorf("body %s: got %d %s, want 400 reason is required", body, rec.Code, rec.Body.String())
		}
	}
	long := `{"reason":"` + strings.Repeat("é", maxReopenReason+1) + `"}`
	if rec := reopenRequest(h, 5, long); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "longer than") {
		t.Errorf("long reason: got %d %s, want 400", rec.Code, rec.Body.String())
	}
	if rec := reopenRequest(h, 5, `{"reason":"`+strings.Repeat("é", maxReopenReason)+`"}`); rec.Code == http.StatusBadRequest {
		t.Errorf("reason at the limit refused: %s", rec.Body.String())
	}
}

func TestHandleReopenNode_Store(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-reopen goal", "api-reopen description")
	if err != nil {
		t.Fatal(err)
	}
	_, otherExp, err := s.CreateEngagement(ctx, "api-reopen other goal", "api-reopen other description")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := s.AddNode(ctx, expID, tools.KindIntent, map[string]any{"summary": "test login"}, 0, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimIntent(ctx, expID, intent, "sess-a", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateNodeFields(ctx, expID, intent, "done", map[string]any{"result": "nothing"}); err != nil {
		t.Fatal(err)
	}
	openIntent, err := s.AddNode(ctx, expID, tools.KindIntent, map[string]any{"summary": "open"}, 0, "open", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := s.AddNode(ctx, otherExp, tools.KindGoal, map[string]any{"text": "g"}, 0, "met", "system", nil)
	if err != nil {
		t.Fatal(err)
	}

	h := New(s, nil, taskID, expID).Handler()

	rec := reopenRequest(h, intent, `{"reason":"missed the second form"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("reopen done intent: got %d %s", rec.Code, rec.Body.String())
	}
	var res tools.ReopenResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.ID != intent || res.Kind != tools.KindIntent {
		t.Errorf("response = %s (%v)", rec.Body.String(), err)
	}
	n, err := s.NodeDetail(ctx, intent)
	if err != nil {
		t.Fatal(err)
	}
	if n.State != "open" || n.Payload["reopen_reason"] != "missed the second form" || n.Payload["reopened_by"] != "web-ui" {
		t.Errorf("node = %+v", n)
	}

	if rec := reopenRequest(h, openIntent, `{"reason":"why"}`); rec.Code != http.StatusConflict {
		t.Errorf("reopen open intent: got %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := reopenRequest(h, foreign, `{"reason":"why"}`); rec.Code != http.StatusNotFound {
		t.Errorf("reopen node of another exploration: got %d %s, want 404", rec.Code, rec.Body.String())
	}
	if goal, _ := s.NodeDetail(ctx, foreign); goal.State != "met" {
		t.Errorf("foreign goal state = %q, want met", goal.State)
	}
}

func TestHandleWaiveGoal(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-waive goal", "")
	if err != nil {
		t.Fatal(err)
	}
	goal, err := s.AddNode(ctx, expID, tools.KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	a := New(s, nil, taskID, expID)
	h := a.Handler()
	events, done := a.hub.Subscribe(globalTopic)
	defer done()
	long := strings.Repeat("é", maxReopenReason)
	for _, c := range []struct {
		path, body, says string
		code             int
	}{
		{fmt.Sprintf("/api/nodes/%d/waive", goal), `{"reason":" \n"}`, "reason is required", 400},
		{fmt.Sprintf("/api/nodes/%d/waive", goal), `{"reason":"` + long + `e"}`, "longer than 2000", 400},
		{fmt.Sprintf("/api/nodes/%d/waive", goal), `[]`, "invalid body", 400},
		{"/api/nodes/x/waive", `{"reason":"r"}`, "invalid node id", 400},
		{fmt.Sprintf("/api/nodes/%d/waive", int64(1)<<40), `{"reason":"r"}`, "node not found", 404},
		{fmt.Sprintf("/api/nodes/%d/waive", goal), `{"reason":"  ` + long + ` "}`, "", 200},
		{fmt.Sprintf("/api/nodes/%d/waive", goal), `{"reason":"r"}`, `is \"waived\": only open goals can be waived`, 409},
		{fmt.Sprintf("/api/nodes/%d/reopen", goal), `{"reason":"r"}`, "", 200},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(c.body)))
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.says) {
			t.Errorf("%s %.40s: got %d %s, want %d %s", c.path, c.body, rec.Code, rec.Body.String(), c.code, c.says)
		}
		if c.code == 200 {
			select {
			case <-events:
			case <-time.After(5 * time.Second):
				t.Errorf("%s: no event for open pages", c.path)
			}
		}
	}
	n, err := s.NodeDetail(ctx, goal)
	if err != nil || !strings.Contains(fmt.Sprint(n.Payload["history"]), long) {
		t.Errorf("node = %+v, %v, want the whole reason in its history", n, err)
	}
}
