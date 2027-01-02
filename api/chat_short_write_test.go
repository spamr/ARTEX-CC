//go:build linux || darwin

package api

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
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
