package api

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
)

// MaxHookCall is the largest tool call, as the JSON the pre-tool-use hook
// sends, that the server checks.
const MaxHookCall = 1 << 20

const notScope = "This is a server problem, not a scope decision. "

// HookCallTooLarge is why a call over MaxHookCall is blocked.
var HookCallTooLarge = fmt.Sprintf("it is larger than %d MiB, the most ARTEX checks in one call. This is not a scope decision. Sending it again does not help: make the call smaller, for example by writing a long file in parts.", MaxHookCall>>20)

var errHookPanic = errors.New("the check of this call panicked")

// stateFileError is a file of the data directory the server cannot use.
type stateFileError struct {
	file, op string
	err      error
}

func (e *stateFileError) Error() string { return e.file + ": " + e.err.Error() }

func (e *stateFileError) Unwrap() error { return e.err }

// stateFileFixes say what the operator can do about each file.
var stateFileFixes = map[string]string{
	interceptRulesPath: "Repair the file, or delete it to start again with the default rules.",
	approvalsPath:      "Repair the file, or delete it to start again with an empty list.",
}

// hookFailure is the status and the text the hook gets for err, an error of
// the check itself: what failed and whether trying again helps.
func hookFailure(err error) (int, string) {
	var file *stateFileError
	switch {
	case errors.As(err, &file):
		return http.StatusInternalServerError, fmt.Sprintf("the server cannot %s its file %s. %sTrying again does not help until the operator has fixed that: stop and tell the operator.", file.op, file.file, notScope)
	case errors.Is(err, errHookPanic):
		return http.StatusInternalServerError, "the check itself failed on it with an internal error. " + notScope + "The same call fails the same way again: tell the operator, who finds the details in the server log, or do the work with a different call."
	}
	return http.StatusInternalServerError, "the server had an error, such as a database it cannot reach. " + notScope + "Try again shortly; if it fails again, stop and tell the operator."
}

// stateFileNotices tells the operator, once in a conversation while the
// problem lasts, that a state file blocks its calls.
type stateFileNotices struct {
	mu   sync.Mutex
	sent map[[2]string]bool
}

func (n *stateFileNotices) first(conversation, file string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := [2]string{conversation, file}
	if n.sent[key] {
		return false
	}
	if n.sent == nil {
		n.sent = map[[2]string]bool{}
	}
	n.sent[key] = true
	return true
}

func (n *stateFileNotices) clear(conversation, file string) {
	n.mu.Lock()
	delete(n.sent, [2]string{conversation, file})
	n.mu.Unlock()
}

func (a *API) noteStateFile(conversation string, err error) {
	var file *stateFileError
	if a.chat == nil || !errors.As(err, &file) || !a.stateFiles.first(conversation, file.file) {
		return
	}
	calls := "Every tool call"
	if file.file == approvalsPath {
		calls = "Every tool call that needs your approval"
	}
	emitChatEvent(a.chat, a.hub, conversation, ChatEvent{
		Kind: ChatKindNotice,
		Text: fmt.Sprintf("%s is blocked: ARTEX cannot %s %s in its data directory (%v). %s", calls, file.op, file.file, file.err, stateFileFixes[file.file]),
	})
}
