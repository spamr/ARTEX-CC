package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// archived are the approvals in the archive, one to a line.
func (h *hookHarness) archived(t *testing.T) []Approval {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.r.dataDir, approvalsArchivePath))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []Approval
	for line := range strings.Lines(string(data)) {
		var ap Approval
		if err := json.Unmarshal([]byte(line), &ap); err != nil || !strings.HasSuffix(line, "\n") {
			t.Fatalf("archive line %.80q: %v", line, err)
		}
		out = append(out, ap)
	}
	return out
}

func approvalIDs(list []Approval) []string {
	out := []string{}
	for _, ap := range list {
		out = append(out, ap.ID)
	}
	return out
}

func idRange(from, to int) []string {
	out := []string{}
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprint(i))
	}
	return out
}

// decidedApprovals are n approvals decided a second apart, the oldest first.
func decidedApprovals(n int) []Approval {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var out []Approval
	for i, id := range idRange(0, n) {
		at := start.Add(time.Duration(i) * time.Second)
		out = append(out, Approval{ID: id, ToolName: "Bash", ToolInput: json.RawMessage(`{"command":"echo \"a  b\""}`), Status: "denied", DecidedBy: "web-ui", DecidedAt: at.Format(time.RFC3339), CreatedAt: at})
	}
	return out
}

func TestUpgradeMovesOldApprovalsToTheArchive(t *testing.T) {
	h := newHookHarness(t)
	const n = 5*maxDecidedApprovals + 7
	old := decidedApprovals(n)
	old[3].Status, old[3].DecidedBy, old[3].DecidedAt = "pending", "", ""
	if err := h.a.files.WriteJSON(approvalsPath, old); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		list, err := h.a.loadApprovals()
		if err != nil || !slices.Equal(approvalIDs(list), idRange(n-maxDecidedApprovals, n)) {
			t.Fatalf("%d approvals in the list, %v", len(list), err)
		}
		archive := h.archived(t)
		if !slices.Equal(approvalIDs(archive), idRange(0, n-maxDecidedApprovals)) {
			t.Fatalf("%d approvals in the archive", len(archive))
		}
		old[3].Status = "expired"
		want, _ := json.Marshal(old[:len(archive)])
		if got, _ := json.Marshal(archive); string(got) != string(want) {
			t.Error("the archived approvals differ from the old ones")
		}
	}
	if fi, err := os.Stat(filepath.Join(h.r.dataDir, approvalsArchivePath)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("archive: %v, %v", fi.Mode(), err)
	}
}

func TestLaterApprovalsMoveToTheArchive(t *testing.T) {
	h := newHookHarness(t)
	list := decidedApprovals(maxDecidedApprovals)
	waiting := Approval{ID: "waiting", Status: "pending"}
	h.a.approvals.add("waiting", "", time.Now().Add(time.Hour))
	if err := h.a.saveApprovals(append([]Approval{waiting}, list...)); err != nil {
		t.Fatal(err)
	}
	if got := h.archived(t); got != nil {
		t.Fatalf("archived within the bounds: %v", approvalIDs(got))
	}
	for range 2 {
		h.approve(t, h.hold(t, "ls", func(string) {}))
	}
	if got := approvalIDs(h.archived(t)); !slices.Equal(got, []string{"0", "1"}) {
		t.Errorf("archived %v", got)
	}

	// The oldest call of the list, decided last, is the newest decision.
	h.a.closeApproval("waiting", "denied", "web-ui", "pending")
	h.a.approvals.remove("waiting")
	if got := h.approval(t, "waiting"); got.Status != "denied" {
		t.Errorf("%+v", got)
	}
	if got := approvalIDs(h.archived(t)); !slices.Contains(got, "2") || slices.Contains(got, "waiting") {
		t.Errorf("archived %v", got)
	}
}

func TestApprovalsStayWhenTheArchiveFails(t *testing.T) {
	h := newHookHarness(t)
	const n = maxDecidedApprovals + 5
	archive := filepath.Join(h.r.dataDir, approvalsArchivePath)
	must(t, os.Mkdir(archive, 0o700), h.a.saveApprovals(decidedApprovals(n)))
	list, err := h.a.loadApprovals()
	if err != nil || !slices.Equal(approvalIDs(list), idRange(0, n)) {
		t.Fatalf("%d approvals left, %v", len(list), err)
	}
	must(t, os.Remove(archive))
	if list, err = h.a.loadApprovals(); err != nil || len(list) != maxDecidedApprovals {
		t.Errorf("%d approvals in the list, %v", len(list), err)
	}
	if got := approvalIDs(h.archived(t)); !slices.Equal(got, idRange(0, 5)) {
		t.Errorf("archived %v", got)
	}
}

// When the list cannot be written, it still holds what was archived, and
// trying again and again does not make the archive grow.
func TestArchiveTakenBackWhenTheListCannotBeWritten(t *testing.T) {
	h := newHookHarness(t)
	const n = 3*maxDecidedApprovals + 5
	must(t, h.a.files.WriteJSON(approvalsPath, decidedApprovals(n)))
	_, err := h.a.files.AppendSynced(approvalsArchivePath, []byte(`{"id":"before"}`+"\n"))
	tmp := filepath.Join(h.r.dataDir, approvalsPath+".tmp")
	must(t, err, os.Mkdir(tmp, 0o700))
	for range 3 {
		if _, err := h.a.loadApprovals(); err == nil {
			t.Error("no error from a list that could not be written")
		}
		if err := h.a.saveApprovals(decidedApprovals(n)); err == nil {
			t.Error("no error from a save that failed")
		}
		if got := approvalIDs(h.archived(t)); !slices.Equal(got, []string{"before"}) {
			t.Fatalf("%d archived", len(got))
		}
	}
	must(t, os.Remove(tmp))
	list, err := h.a.loadApprovals()
	if got := append(approvalIDs(h.archived(t))[1:], approvalIDs(list)...); err != nil || !slices.Equal(got, idRange(0, n)) {
		t.Errorf("%d approvals in all, %v", len(got), err)
	}
}

func TestAppendSyncedEndsALineCutOff(t *testing.T) {
	fs := NewFileStore(t.TempDir())
	path := filepath.Join(fs.root, "a.jsonl")
	must(t, os.WriteFile(path, []byte("1\n{\"id"), 0o600))
	undo, err := fs.AppendSynced("a.jsonl", []byte("2\n3\n"))
	must(t, err)
	if data, _ := os.ReadFile(path); string(data) != "1\n{\"id\n2\n3\n" {
		t.Errorf("%q", data)
	}
	undo()
	if data, _ := os.ReadFile(path); string(data) != "1\n{\"id" {
		t.Errorf("after undo: %q", data)
	}
}
