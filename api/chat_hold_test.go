package api

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func historyPath(s *ChatStore, id string) string {
	return filepath.Join(s.files.root, "conversations", id, "events.jsonl")
}

// loseLastEvent leaves only the first keep bytes of the last line.
func loseLastEvent(t *testing.T, s *ChatStore, id string, keep int) {
	t.Helper()
	data, err := os.ReadFile(historyPath(s, id))
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
	if !bytes.Contains(data[start:], []byte(ChatKindWrapupHold)) {
		t.Fatalf("the last event is not a pause notice: %s", data[start:])
	}
	if err := os.WriteFile(historyPath(s, id), data[:start+keep], 0o600); err != nil {
		t.Fatal(err)
	}
}

// blockMeta makes every write of a conversation's meta.json fail until the
// returned function runs.
func blockMeta(t *testing.T, s *ChatStore, id string) (unblock func()) {
	t.Helper()
	dir := filepath.Join(s.files.root, "conversations", id, "meta.json.tmp")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
	}
}

// hold pauses a conversation over the window, which resets in reset.
func (h *wrapupHarness) hold(id, window string, reset time.Duration) {
	at := h.clock.Now().Add(reset)
	h.r.markHeld(context.Background(), id, tools.WrapupRow{Window: window, Level: tools.WrapupHard, Reason: "near", ResetsAt: &at}, nil,
		func(c *Conversation) { c.HeldMessage = "scan 10.0.20.0/24" })
}

// A lost pause notice does not make an earlier one count.
func TestAHoldWhoseNoticeIsLost(t *testing.T) {
	for name, keep := range map[string]int{"cut": 40, "not written": 0} {
		for _, tc := range []struct {
			first, last string
			sent        int
		}{
			{tools.WindowFiveHour, tools.WindowBudget, 0},
			{tools.WindowBudget, tools.WindowFiveHour, 1},
			{"", tools.WindowBudget, 0},
			{"", tools.WindowFiveHour, 1},
		} {
			for _, restart := range []bool{false, true} {
				t.Run(name+" "+tc.first+" then "+tc.last, func(t *testing.T) {
					h := newResumeHarness(t)
					conv, err := h.chat.Create(CreateConversationRequest{})
					if err != nil {
						t.Fatal(err)
					}
					if tc.first != "" {
						h.hold(conv.ID, tc.first, time.Hour)
					}
					h.hold(conv.ID, tc.last, time.Hour)
					loseLastEvent(t, h.chat, conv.ID, keep)
					if restart {
						h.restart()
					}
					if released, _ := h.r.HeldByDecision(); len(released) != tc.sent {
						t.Errorf("a decision made elsewhere releases %d, want %d", len(released), tc.sent)
					}
					h.tick(62 * time.Minute)
					if tc.sent > 0 {
						waitFor(t, func() bool { return h.linesContaining("scan") == tc.sent })
						return
					}
					settle()
					if h.linesContaining("scan") != 0 || h.status(t, conv.ID) != ChatStatusHeld {
						t.Errorf("sent the held message %d times, status %s", h.linesContaining("scan"), h.status(t, conv.ID))
					}
				})
			}
		}
	}
}

// What the transcript said about an earlier hold is not about this one.
func TestALostNoticeDoesNotHideThatTheLimitReset(t *testing.T) {
	h := newResumeHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = false })
	conv, err := h.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= 2; want++ {
		h.hold(conv.ID, tools.WindowFiveHour, time.Hour)
		if want == 2 {
			loseLastEvent(t, h.chat, conv.ID, 0)
		}
		for range 3 - want { // With its notice lost, it is said again after a restart.
			h.restart()
			h.tick(62 * time.Minute)
		}
		if n := h.notices(t, conv.ID, heldResetNotice); n != want {
			t.Errorf("said %d times that the limit has reset, want %d", n, want)
		}
	}
}

// Two serves on one data directory: the other one holds the chat again after
// this one has noted that an earlier hold has reset.
func TestAHoldByAnotherServeCounts(t *testing.T) {
	h := newResumeHarness(t)
	h.set(func(s *WrapupSettings) { s.Resume = false })
	id := h.held(t, "scan 10.0.20.0/24")
	h.tick(62 * time.Minute)
	if h.notices(t, id, heldResetNotice) != 1 {
		t.Fatal("did not say that the limit has reset")
	}
	if _, err := h.chat.Update(id, func(c *Conversation) { c.Hold = &ChatWrapupHold{Window: tools.WindowBudget, Level: tools.WrapupHard} }); err != nil {
		t.Fatal(err)
	}
	h.set(func(s *WrapupSettings) { s.Resume = true })
	h.tick(time.Minute)
	settle()
	if n := h.linesContaining("scan"); n != 0 || h.status(t, id) != ChatStatusHeld {
		t.Errorf("sent the held message %d times, status %s", n, h.status(t, id))
	}
}

// A chat that an older version held has its hold in the history alone. When
// something after that hold is damaged, it can have been a later hold.
func TestAnOlderHoldBeforeADamagedLineWaits(t *testing.T) {
	for name, damage := range map[string]string{
		"cut":             `{"seq":3,"kind":"wrapup_h`,
		"cut and joined":  `{"seq":3,"kind":"wrapup_h{"seq":3,"kind":"notice","text":"x","time":""}` + "\n",
		"cut and go on":   `{"seq":3,"kind":"wrapup_h` + "\n" + `{"seq":4,"kind":"notice","text":"x","time":""}` + "\n",
		"nothing damaged": "",
	} {
		t.Run(name, func(t *testing.T) {
			h := newResumeHarness(t)
			now := h.clock.Now()
			id := h.storedHold(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
			f, err := os.OpenFile(historyPath(h.chat, id), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(damage); err != nil {
				t.Fatal(err)
			}
			f.Close()
			h.tick(0)
			if damage == "" {
				waitFor(t, func() bool { return h.linesContaining("scan") == 1 })
				return
			}
			settle()
			if h.linesContaining("scan") != 0 || h.status(t, id) != ChatStatusHeld {
				t.Errorf("sent the held message %d times, status %s", h.linesContaining("scan"), h.status(t, id))
			}
		})
	}
}

func TestAHoldIsForgottenOnceTheChatGoesOn(t *testing.T) {
	h := newResumeHarness(t)
	id := h.held(t, "scan 10.0.20.0/24")
	if c, _ := h.chat.Get(id); c.Hold == nil || c.Hold.Window != tools.WindowFiveHour || c.Hold.LastReset == nil {
		t.Fatalf("stored hold = %+v", c.Hold)
	}
	if err := h.r.Stop(id); err != nil {
		t.Fatal(err)
	}
	if c, _ := h.chat.Get(id); c.Hold != nil {
		t.Errorf("a stopped chat keeps its hold: %+v", c.Hold)
	}
}

func TestAMessageThatCannotBeHeldIsNotSent(t *testing.T) {
	h := newRestartHarness(t)
	h.r.SetWrapup(&mockStore{}, 1, nil)
	h.r.wrapupRateLimit("", weekly(0.95, time.Now().Add(72*time.Hour)))
	id := h.create("claude-opus-5-5")
	if _, err := h.store.Update(id, func(c *Conversation) { c.Title = "t" }); err != nil {
		t.Fatal(err)
	}
	if err := h.r.Start(context.Background(), id, "claude-opus-5-5", "", ""); err != nil {
		t.Fatal(err)
	}
	unblock := blockMeta(t, h.store, id)
	if code := h.send(id, "scan"); code != http.StatusInternalServerError {
		t.Errorf("send = %d", code)
	}
	settle()
	if got := h.received(); got != "" {
		t.Errorf("claude got %q", got)
	}
	evs, _ := h.store.Events(id, 0)
	if last := evs[len(evs)-1]; !strings.Contains(last.Text, "Claude did not get the message above") {
		t.Errorf("last event = %+v", last)
	}
	unblock()
	if code := h.send(id, "scan again"); code != http.StatusAccepted {
		t.Errorf("next send = %d", code)
	}
	if c, _ := h.store.Get(id); c.Status != ChatStatusHeld || c.HeldMessage != "scan again" {
		t.Errorf("after the next send: status %s, held message %q", c.Status, c.HeldMessage)
	}
}

// A chat that went on while meta.json still says it is held would go on again
// at every check.
func TestAHeldChatWaitsWhileItsStateCannotBeStored(t *testing.T) {
	h := newResumeHarness(t)
	id := h.held(t, "scan 10.0.20.0/24")
	unblock := blockMeta(t, h.chat, id)
	h.tick(62 * time.Minute)
	h.tick(time.Minute)
	h.tick(time.Hour)
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, id); err != nil {
		t.Fatal(err)
	}
	settle()
	if n := h.linesContaining("scan"); n != 0 || h.status(t, id) != ChatStatusHeld {
		t.Errorf("sent the held message %d times, status %s", n, h.status(t, id))
	}
	if n := h.notices(t, id, "ARTEX sends the message on hold"); n != 0 {
		t.Errorf("said %d times that it sends the message", n)
	}
	evs, _ := h.chat.Events(id, 0)
	if last := evs[len(evs)-1]; !strings.HasPrefix(last.Text, "Could not resume the conversation") {
		t.Errorf("last event after the click = %+v", last)
	}
	if err := h.r.Stop(id); err == nil {
		t.Error("a stop that could not be stored reported success")
	}
	unblock()
	h.tick(time.Hour)
	waitFor(t, func() bool { return h.linesContaining("scan") == 1 })
	h.tick(time.Hour)
	settle()
	if n := h.linesContaining("scan"); n != 1 {
		t.Errorf("sent the held message %d times, want once", n)
	}
}

func TestAHeldChatWithACutMetaFileWaits(t *testing.T) {
	h := newResumeHarness(t)
	id := h.held(t, "scan 10.0.20.0/24")
	if err := os.Truncate(filepath.Join(filepath.Dir(historyPath(h.chat, id)), "meta.json"), 300); err != nil {
		t.Fatal(err)
	}
	h.tick(62 * time.Minute)
	if _, err := h.r.DecideWrapup(context.Background(), WrapupDecisionProceed, id); err != nil {
		t.Fatal(err)
	}
	settle()
	if n := h.linesContaining("scan"); n != 0 || h.resumes() != 0 {
		t.Errorf("sent the held message %d times, resumed %d times", n, h.resumes())
	}
}

func TestADamagedHistoryIsLoggedOnce(t *testing.T) {
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	s := newTestChatStore(t)
	conv, err := s.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(historyPath(s, conv.ID), []byte("{\"se\n{\"seq\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.Events(conv.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	evs, _ := s.Events(conv.ID, 0)
	if len(evs) != 2 || evs[1].Seq != 2 || evs[1].Text != damagedNotice {
		t.Errorf("events = %+v, want a notice for each damaged line", evs)
	}
	if n := strings.Count(log.String(), "damaged line in a chat history\" conversation="+conv.ID); n != 1 {
		t.Errorf("%d warnings, want one:\n%s", n, log.String())
	}
}
