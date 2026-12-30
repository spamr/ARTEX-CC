package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/config"
)

// nestedArrays is a JSON array of n ones inside depth others.
func nestedArrays(depth, n int) string {
	return strings.Repeat("[", depth) + strings.TrimSuffix(strings.Repeat("1,", n), ",") + strings.Repeat("]", depth)
}

// ask holds every call of tool, and returns the hook's answer to one with input.
func (h *hookHarness) ask(t *testing.T, tool, input string) hookDecision {
	t.Helper()
	h.r.shell = ShellConfig{Enabled: true, Capture: true}
	rules := []InterceptRule{{ID: "r1", Pattern: tool, Scope: "tool_name", Action: "ask", Enabled: true}}
	if err := h.a.files.WriteJSON(interceptRulesPath, rules); err != nil {
		t.Fatal(err)
	}
	conv, err := h.a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(`{"tool_name":"`+tool+`","tool_input":`+input+`}`))
	req.Header.Set(scopeTokenHdr, h.r.HookToken(conv.ID))
	rec := httptest.NewRecorder()
	h.a.RunnerHookHandler().ServeHTTP(rec, req)
	var d hookDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d.Decision == "" {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
	return d
}

func TestCallsTooCostlyToHoldAreRefused(t *testing.T) {
	h := newHookHarness(t, WithApprovalTimeout(10*time.Millisecond))
	const replay = "mcp__artex__traffic_replay"
	for name, c := range map[string]struct{ tool, input, want string }{
		"one deep element":     {captureTool, `{"command":"rm -r ./loot","x":` + nestedArrays(9990, 1) + `}`, "more than 100 deep"},
		"known argument":       {replay, `{"id":"e1","modify_headers":` + nestedArrays(100, 1) + `}`, "more than 100 deep"},
		"too long to read":     {replay, `{"id":"e1","modify_body":"` + strings.Repeat("a", maxHeldInput) + `"}`, "Split the work into smaller calls"},
		"larger than the hook": {replay, `{"id":"e1","modify_body":"` + strings.Repeat("a", 1<<20) + `"}`, "larger than 1 MiB"},
	} {
		if d := h.ask(t, c.tool, c.input); d.Decision != "deny" || !strings.Contains(d.Reason, c.want) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if list, err := h.a.loadApprovals(); err != nil || len(list) != 0 {
		t.Errorf("%d refused calls were recorded, %v", len(list), err)
	}

	input := `{"id":"e1","modify_headers":` + nestedArrays(99, 100_000) + `,"modify_body":"` + strings.Repeat("[", 200) + `"}`
	if d := h.ask(t, replay, input); !strings.Contains(d.Reason, "No operator decision") {
		t.Errorf("a call within the limits was not held: %+v", d)
	}
	list, err := h.a.loadApprovals()
	if err != nil || len(list) != 1 || string(list[0].ToolInput) != input {
		t.Fatalf("the input held is not the call's: %d, %v", len(list), err)
	}
	if fi, err := os.Stat(filepath.Join(h.r.dataDir, approvalsPath)); err != nil || fi.Size() > int64(len(input)+1000) {
		t.Errorf("a call of %d bytes takes %d on disk, %v", len(input), fi.Size(), err)
	}
}

func TestCallsHeldAtOnceAreBounded(t *testing.T) {
	h := newHookHarness(t, WithApprovalTimeout(10*time.Millisecond))
	for i := range maxWaiting {
		if _, err := h.a.approvals.add(fmt.Sprint(i), fmt.Sprint("c", i/maxWaitingEach), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if d := h.ask(t, "Write", `{}`); d.Decision != "deny" || !strings.Contains(d.Reason, "50 calls already wait") {
		t.Errorf("past the limit: %+v", d)
	}
	h.a.approvals.remove("0")
	if d := h.ask(t, "Write", `{}`); !strings.Contains(d.Reason, "No operator decision") {
		t.Errorf("below the limit: %+v", d)
	}
}

func TestOneConversationCannotTakeEveryPlace(t *testing.T) {
	w := &approvalWaiters{}
	later := time.Now().Add(time.Hour)
	for i := range maxWaitingEach {
		if _, err := w.add(fmt.Sprint(i), "busy", later); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.add("more", "busy", later); !errors.Is(err, errWaitingEach) {
		t.Errorf("past the limit of a conversation: %v", err)
	}
	if _, err := w.add("other", "other", later); err != nil {
		t.Errorf("another conversation: %v", err)
	}
	w.remove("0")
	if _, err := w.add("more", "busy", later); err != nil {
		t.Errorf("after one was decided: %v", err)
	}
}

// Claude's own file tools are denied the server's files by OwnedPaths.
func TestApprovalFilesAreOwned(t *testing.T) {
	for _, name := range []string{approvalsPath, approvalsArchivePath} {
		if !slices.Contains(config.OwnedPaths(), name) {
			t.Errorf("%s is not among the files ARTEX owns", name)
		}
	}
}

func TestApprovalsAreBounded(t *testing.T) {
	h := newHookHarness(t)
	h.a.approvals.add("waiting", "", time.Now().Add(time.Hour))
	list := []Approval{{ID: "waiting", Status: "pending"}, {ID: "stale", Status: "pending"}}
	for i := range maxDecidedApprovals {
		list = append(list, Approval{ID: fmt.Sprint(i), Status: "denied"})
	}
	ids := func() (out []string) {
		if err := h.a.saveApprovals(list); err != nil {
			t.Fatal(err)
		}
		list, err := h.a.loadApprovals()
		if err != nil {
			t.Fatal(err)
		}
		for _, ap := range list {
			out = append(out, ap.ID)
		}
		return out
	}
	got := ids()
	if len(got) != maxDecidedApprovals+1 || got[0] != "waiting" || got[1] != "0" || got[len(got)-1] != fmt.Sprint(maxDecidedApprovals-1) {
		t.Errorf("by count: %d kept, %v", len(got), got[:2])
	}

	big := json.RawMessage(`"` + strings.Repeat("a", 1<<20) + `"`)
	list = []Approval{{ID: "waiting", ToolInput: big}}
	for i := range 6 {
		list = append(list, Approval{ID: fmt.Sprint(i), ToolInput: big, Status: "denied"})
	}
	if got := ids(); !slices.Equal(got, []string{"waiting", "3", "4", "5"}) {
		t.Errorf("by size: %v", got)
	}
}

// A decision finds its approval again after older ones were dropped.
func TestDecisionOutlivesATrim(t *testing.T) {
	h := newHookHarness(t)
	var list []Approval
	for i := range maxDecidedApprovals {
		list = append(list, Approval{ID: fmt.Sprint(i), Status: "denied"})
	}
	if err := h.a.saveApprovals(list); err != nil {
		t.Fatal(err)
	}
	call := h.hold(t, "ls", func(string) {})
	if d, ap := h.approve(t, call); d.Decision != "allow" || ap.ID != call.id || ap.Status != "approved" {
		t.Errorf("%+v %+v", d, ap)
	}
}

// Files from before approvals were bounded are indented, nested input
// included.
func TestOldApprovalsFileIsReadPieceByPiece(t *testing.T) {
	h := newHookHarness(t)
	input := json.RawMessage(`{"command":"echo \"  a \\\" [ b\"\n\t","x":` + nestedArrays(2500, 2500) + `}`)
	input = json.RawMessage(strings.ReplaceAll(string(input), "\n\t", `\n\t`))
	var want []Approval
	for i := range 4 {
		want = append(want, Approval{ID: fmt.Sprint(i), ToolName: "Bash", ToolInput: input, Status: "denied", Notes: []string{"a  b"}})
	}
	if err := h.a.files.WriteJSON(approvalsPath, want); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.r.dataDir, approvalsPath)
	before, _ := os.Stat(path)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	got, err := h.a.loadApprovals()
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if before.Size() < 90<<20 || after.Size() > 100<<10 {
		t.Errorf("the file went from %d to %d bytes", before.Size(), after.Size())
	}
	if n := m1.TotalAlloc - m0.TotalAlloc; n > 2<<20 {
		t.Errorf("reading it allocated %d bytes", n)
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if string(a) != string(b) {
		t.Error("the approvals read differ from those written")
	}
	mtime := after.ModTime()
	if _, err := h.a.loadApprovals(); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.Stat(path); !again.ModTime().Equal(mtime) {
		t.Error("the file was written again")
	}
}

func TestApprovalsFileThatIsNoList(t *testing.T) {
	h := newHookHarness(t)
	for text, ok := range map[string]bool{"null": true, "[]": true, " [ ]\n": true, "{}": false, "": false, `[{"id":"a"`: false, `["a"]`: false} {
		if err := os.WriteFile(filepath.Join(h.r.dataDir, approvalsPath), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if list, err := h.a.loadApprovals(); (err == nil) != ok || ok && (list == nil || len(list) != 0) {
			t.Errorf("%q: %v, %v", text, list, err)
		}
	}
}

func TestUnindent(t *testing.T) {
	v := map[string]any{"a \t": []any{1, " x \n\" [", `\`, `\\" `, nil, true}, "b": map[string]any{}}
	indented, _ := json.MarshalIndent(v, " ", "\t\r")
	want, _ := json.Marshal(v)
	u := newUnindent(iotest.OneByteReader(strings.NewReader(string(indented))))
	if err := iotest.TestReader(u, want); err != nil {
		t.Error(err)
	}
}

func TestInputDepth(t *testing.T) {
	for raw, want := range map[string]int{``: 0, `1`: 0, `{}`: 1, `{"a":[[]],"b":[1]}`: 3, `{"[[[\"[[":"]]\\"}`: 1} {
		if got := inputDepth(json.RawMessage(raw)); got != want {
			t.Errorf("%s: %d, want %d", raw, got, want)
		}
	}
}
