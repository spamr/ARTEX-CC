package api

import (
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

func setProcessGroup(*exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) error {
	return cmd.Process.Kill()
}

// Windows has no SIGINT for child processes, so stopping a run kills it.
func interruptProcessGroup(cmd *exec.Cmd) error {
	return cmd.Process.Kill()
}

func fileOwner(os.FileInfo) (int, bool) {
	return 0, false
}

// lockFile waits for an exclusive lock on f, held until f is closed.
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, new(windows.Overlapped))
}
