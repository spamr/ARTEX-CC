//go:build linux || darwin

// Package shortwrite makes file writes of a test come up short, as on a full
// disk.
package shortwrite

import (
	"os/signal"
	"syscall"
	"testing"
)

// Limit lets no file grow past n bytes until restore runs: a write stores what
// fits and fails. The limit holds for the whole process, so Limit panics in a
// parallel test, and parallel tests wait while any other runs. macOS checks it
// against the offset of the descriptor, also with O_APPEND, so there it does not
// cut an append through a descriptor that has written nothing yet.
func Limit(t *testing.T, n int64) (restore func()) {
	t.Helper()
	t.Setenv("ARTEX_TEST_FILE_LIMIT", "on") // panics in a parallel test
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	set := func(lim syscall.Rlimit) {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { set(old) })
	set(syscall.Rlimit{Cur: uint64(n), Max: old.Max})
	return func() { set(old) }
}
