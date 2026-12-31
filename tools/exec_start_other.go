//go:build !linux

package tools

import (
	"context"
	"errors"
	"os/exec"
)

// errNotStarted is runDropped's error when the command never ran.
var errNotStarted = errors.New("the command did not start")

// BecomeExecutor fails where commands never drop privileges.
func BecomeExecutor(_, _ int) error { return errors.New("dropping to an executor uid needs Linux") }

// ConfineExecutor fails where there is no no_new_privs flag.
func ConfineExecutor() error { return errors.New("confining an executor needs Linux") }

// TryConfinedExec fails where commands never drop privileges.
func TryConfinedExec(context.Context, int, int) error { return ConfineExecutor() }

func runDropped(*exec.Cmd, int, int, bool) error {
	return errors.New("dropping to an executor uid needs Linux")
}
