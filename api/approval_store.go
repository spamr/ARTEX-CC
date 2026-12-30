package api

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"
)

// maxDecidedApprovals and maxDecidedBytes bound the approvals kept in
// approvalsPath once nothing waits for them any more. The oldest decisions
// move to approvalsArchivePath, which nothing reads back.
const (
	maxDecidedApprovals = 1000
	maxDecidedBytes     = 4 << 20

	approvalsArchivePath = "approvals-archive.jsonl"
)

// approvalTrim moves approvals past the bounds to the archive. An entry
// leaves the list only once it is in the archive; undo takes back what was
// added there, for when the list without it cannot be written, so that
// trying again does not add it each time.
type approvalTrim struct {
	a     *API
	undos []func()
	err   error
}

func (t *approvalTrim) trim(list []Approval) []Approval {
	if t.err != nil {
		return list
	}
	kept, dropped := t.a.splitApprovals(list)
	if len(dropped) == 0 {
		return list
	}
	var lines []byte
	for _, ap := range dropped {
		if ap.Status == "pending" {
			ap.Status = "expired"
		}
		line, err := json.Marshal(ap)
		if err != nil {
			t.fail(err)
			return list
		}
		lines = append(append(lines, line...), '\n')
	}
	undo, err := t.a.files.AppendSynced(approvalsArchivePath, lines)
	if err != nil {
		t.fail(err)
		return list
	}
	t.a.archiveFailing.Store(false)
	t.undos = append(t.undos, undo)
	return kept
}

// fail logs the first of a run of failures, since open pages have the list
// read every few seconds.
func (t *approvalTrim) fail(err error) {
	t.err = err
	if !t.a.archiveFailing.Swap(true) {
		slog.Error("could not move old approvals to the archive, so they stay in the list", "archive", approvalsArchivePath, "err", err)
	}
}

func (t *approvalTrim) undo() {
	for _, undo := range slices.Backward(t.undos) {
		undo()
	}
}

// loadApprovals reads the approvals. A file from before they were bounded
// and written without indentation, which could take gigabytes for a nested
// input, is read piece by piece and written back.
func (a *API) loadApprovals() ([]Approval, error) {
	list := []Approval{}
	indented := false
	t := approvalTrim{a: a}
	err := a.files.Read(approvalsPath, func(r io.Reader) error {
		src := newUnindent(r)
		dec := json.NewDecoder(src)
		if t, err := dec.Token(); err != nil || t == nil {
			return err
		} else if t != json.Delim('[') {
			return errors.New("not a list")
		}
		size := 0
		for dec.More() {
			var ap Approval
			if err := dec.Decode(&ap); err != nil {
				return err
			}
			list = append(list, ap)
			if size += ap.size(); size > 2*maxDecidedBytes || len(list) > 2*maxDecidedApprovals {
				list = t.trim(list)
				size = 0
			}
		}
		_, err := dec.Token()
		indented = src.dropped
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return []Approval{}, nil
	}
	if err != nil {
		t.undo()
		return nil, &stateFileError{approvalsPath, "read", err}
	}
	list = t.trim(list)
	if len(t.undos) == 0 && !indented {
		return list, nil
	}
	if err := a.files.WriteCompactJSON(approvalsPath, list); err != nil {
		if len(t.undos) > 0 {
			t.undo()
			return nil, &stateFileError{approvalsPath, "write", fmt.Errorf("writing the approvals without the archived ones: %w", err)}
		}
		slog.Warn("could not write the approvals back in the smaller form", "err", err)
	}
	return list, nil
}

func (a *API) saveApprovals(list []Approval) error {
	t := approvalTrim{a: a}
	if err := a.files.WriteCompactJSON(approvalsPath, t.trim(list)); err != nil {
		t.undo()
		return &stateFileError{approvalsPath, "write", err}
	}
	return nil
}

// splitApprovals splits off list the approvals decided longest ago that are
// past the bounds. One a call still waits for is kept and not counted.
func (a *API) splitApprovals(list []Approval) (kept, dropped []Approval) {
	var decided []int
	total := 0
	for i, ap := range list {
		if !a.approvals.waiting(ap.ID) {
			decided = append(decided, i)
			total += ap.size()
		}
	}
	if len(decided) <= maxDecidedApprovals && total <= maxDecidedBytes {
		return list, nil
	}
	when := func(i int) string {
		return cmp.Or(list[i].DecidedAt, list[i].CreatedAt.UTC().Format(time.RFC3339))
	}
	slices.SortStableFunc(decided, func(i, j int) int { return strings.Compare(when(i), when(j)) })
	drop := map[int]bool{}
	n, size := 0, 0
	for _, i := range slices.Backward(decided) {
		n++
		size += list[i].size()
		if n > maxDecidedApprovals || size > maxDecidedBytes {
			drop[i] = true
		}
	}
	for i, ap := range list {
		if drop[i] {
			dropped = append(dropped, ap)
		} else {
			kept = append(kept, ap)
		}
	}
	return kept, dropped
}

// size is about how many bytes ap takes, stored or in memory.
func (ap Approval) size() int {
	n := 512 + len(ap.ToolInput) + len(ap.Dir)
	for _, f := range ap.Files {
		n += 128 + len(f.Path) + len(f.Note)
	}
	for _, s := range slices.Concat(ap.Notes, ap.Unread) {
		n += len(s)
	}
	return n
}

// unindent reads JSON without the white space between its tokens.
type unindent struct {
	r        *bufio.Reader
	inString bool
	escaped  bool
	dropped  bool
}

func newUnindent(r io.Reader) *unindent { return &unindent{r: bufio.NewReader(r)} }

func (u *unindent) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		b, err := u.r.ReadByte()
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		switch {
		case u.escaped:
			u.escaped = false
		case u.inString:
			u.escaped = b == '\\'
			u.inString = b != '"'
		case b == '"':
			u.inString = true
		case b == ' ', b == '\n', b == '\t', b == '\r':
			u.dropped = true
			continue
		}
		p[n] = b
		n++
	}
	return n, nil
}

// inputDepth is how many objects and arrays of raw lie inside one another.
func inputDepth(raw json.RawMessage) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for _, b := range raw {
		switch {
		case escaped:
			escaped = false
		case inString:
			escaped = b == '\\'
			inString = b != '"'
		case b == '"':
			inString = true
		case b == '[', b == '{':
			depth++
			deepest = max(deepest, depth)
		case b == ']', b == '}':
			depth--
		}
	}
	return deepest
}
