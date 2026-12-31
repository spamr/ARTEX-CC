//go:build unix

package plugin

import (
	"os/exec"
	"syscall"
)

// setProcessGroup starts cmd in a process group of its own, which is killed
// as a whole when cmd's context ends.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
