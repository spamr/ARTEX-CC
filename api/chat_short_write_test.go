//go:build linux || darwin

package api

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// A full disk loses the event that does not fit, and no other.
func TestChatHistoryOnFullDisk(t *testing.T) {
	s := newTestChatStore(t)
	conv, err := s.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	add := func(text string) error {
		_, err := s.AppendEvent(conv.ID, ChatEvent{Kind: ChatKindText, Text: text})
		return err
	}
	if err := add("one"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.files.root, "conversations", conv.ID, "events.jsonl")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	restore := shortwrite.Limit(t, int64(len(before))+20)
	err = add(strings.Repeat("x", 100))
	restore()
	if err == nil && runtime.GOOS == "linux" {
		t.Fatal("the event was stored, want the write cut")
	}
	if after, _ := os.ReadFile(path); runtime.GOOS == "linux" && string(after) != string(before) {
		t.Errorf("history after the failed write = %q, want %q", after, before)
	}
	if _, ok := s.seqs[conv.ID]; ok && runtime.GOOS == "linux" {
		t.Error("the last sequence number is kept, want the lines counted again")
	}
	if err := add("two"); err != nil {
		t.Fatal(err)
	}
	checkChatHistory(t, s, conv.ID, "one", "two")
}

// A full disk can have room for meta.json but not for the pause notice.
func TestAHoldWhoseNoticeDoesNotFit(t *testing.T) {
	for _, room := range []int64{0, 60} {
		h := newResumeHarness(t)
		conv, err := h.chat.Create(CreateConversationRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.chat.AppendEvent(conv.ID, ChatEvent{Kind: ChatKindText, Text: strings.Repeat("x", 1<<16)}); err != nil {
			t.Fatal(err)
		}
		h.hold(conv.ID, tools.WindowFiveHour, time.Hour)
		before, err := os.Stat(historyPath(h.chat, conv.ID))
		if err != nil {
			t.Fatal(err)
		}
		restore := shortwrite.Limit(t, before.Size()+room)
		held, err := h.r.markHeld(context.Background(), conv.ID, tools.WrapupRow{Window: tools.WindowBudget, Level: tools.WrapupHard, Reason: "spent"}, nil, nil)
		restore()
		if !held || err != nil {
			t.Fatalf("held = %v, %v", held, err)
		}
		if after, _ := os.Stat(historyPath(h.chat, conv.ID)); runtime.GOOS == "linux" && after.Size() != before.Size() {
			t.Fatalf("the history went from %d to %d bytes, want the notice lost", before.Size(), after.Size())
		}
		h.tick(62 * time.Minute)
		settle()
		if n := h.linesContaining("scan"); n != 0 || h.status(t, conv.ID) != ChatStatusHeld {
			t.Errorf("room for %d bytes: sent the held message %d times, status %s", room, n, h.status(t, conv.ID))
		}
	}
}
