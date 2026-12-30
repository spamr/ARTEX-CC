package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// os/exec starts a child that shares serve's memory until its exec. Were the
// child given an executor uid there, any process of that uid could stop it
// first, and serve would freeze at its next garbage collection. So serve
// starts every command as itself, by running this binary again under one of
// these names, and the new process changes its own uid.
const (
	dropHelperName = "artex-cc-run-as-executor"
	killHelperName = "artex-cc-kill-executor"

	selfExe = "/proc/self/exe"
)

// dropHelperStatus is the descriptor on which the drop helper reports why
// it could not start the command.
const dropHelperStatus = 3

func init() {
	switch {
	case os.Args[0] == dropHelperName && len(os.Args) > 5:
		syscall.CloseOnExec(dropHelperStatus)
		fmt.Fprint(os.NewFile(dropHelperStatus, "status"), runDropHelper(os.Args[1:]))
		os.Exit(126)
	case os.Args[0] == killHelperName && len(os.Args) == 2:
		fmt.Fprint(os.Stderr, runKillHelper(os.Args[1]))
		os.Exit(2)
	}
}

// maxExecProcs is how many processes and threads an executor uid may have,
// counted by the kernel across everything running as that uid.
const maxExecProcs = 1024

// BecomeExecutor turns the calling process into an executor for good: uid
// and gid without supplementary groups, only CAP_NET_RAW left in the
// bounding set, and at most maxExecProcs processes. The caller must hold
// the thread with runtime.LockOSThread, exec from it, and exit on an error.
func BecomeExecutor(uid, gid int) error {
	if uid <= 0 || gid <= 0 {
		return fmt.Errorf("%d and %d are not unprivileged ids", uid, gid)
	}
	if err := LimitExecCaps(); err != nil {
		return err
	}
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("dropping the supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("changing to gid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("changing to uid %d: %w", uid, err)
	}
	if r, e, s := unix.Getresuid(); r != uid || e != uid || s != uid {
		return fmt.Errorf("still uid %d after changing to %d", e, uid)
	}
	// Set once the uid has changed: a uid over its limit when it is changed to
	// cannot exec.
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &lim); err != nil {
		return fmt.Errorf("reading the process limit: %w", err)
	}
	lim.Max = min(lim.Max, maxExecProcs)
	lim.Cur = lim.Max
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &lim); err != nil {
		return fmt.Errorf("limiting processes: %w", err)
	}
	return nil
}

// runDropHelper is the drop helper: UID GID CONFINED PATH ARGV... executes
// PATH as the executor, under ConfineExecutor when CONFINED, and returns
// only when it could not.
func runDropHelper(args []string) error {
	uid, err1 := strconv.Atoi(args[0])
	gid, err2 := strconv.Atoi(args[1])
	confined, err3 := strconv.ParseBool(args[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	runtime.LockOSThread()
	if err := BecomeExecutor(uid, gid); err != nil {
		return err
	}
	if confined {
		if err := ConfineExecutor(); err != nil {
			return err
		}
	}
	return syscall.Exec(args[3], args[4:], os.Environ()) //nolint:gosec // the command is capture_command_output's
}

// errNotStarted is runDropped's error when the command never ran.
var errNotStarted = errors.New("the command did not start")

// runDropped runs cmd as uid and gid, as BecomeExecutor leaves a process,
// and under ConfineExecutor and with UnprivilegedEnv when noNewPrivs is set,
// in a process group of its own that is killed when cmd's context ends and once
// cmd has exited. The drop helper starts it, with cmd's environment.
func runDropped(cmd *exec.Cmd, uid, gid int, noNewPrivs bool) error {
	if noNewPrivs {
		cmd.Env = UnprivilegedEnv(cmd.Env)
	}
	path := cmd.Path
	cmd.Args = append([]string{dropHelperName, strconv.Itoa(uid), strconv.Itoa(gid), strconv.FormatBool(noNewPrivs), path}, cmd.Args...)
	cmd.Path = selfExe
	status, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer status.Close()
	cmd.ExtraFiles = []*os.File{w}
	err = runInGroup(cmd)
	w.Close()
	if cmd.ProcessState == nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			pathErr.Path = path
		}
		return err
	}
	// The helper has ended, so what it reported is there. The deadline is for
	// a pipe that is still open and empty.
	reason := make([]byte, 1024)
	_ = status.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := status.Read(reason); n > 0 {
		return fmt.Errorf("%w: %s", errNotStarted, reason[:n])
	}
	return err
}

// killAsUID runs the kill helper as uid, and the same gid. Processes of that
// uid can stop it, and it is killed from root once timeout passes.
func killAsUID(uid int, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, selfExe)
	cmd.Args, cmd.Env, cmd.Dir = []string{killHelperName, strconv.Itoa(uid)}, []string{}, "/"
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runKillHelper is the kill helper: it becomes the executor uid and sends
// SIGKILL to every process that uid may signal, itself excepted, then
// exits. It returns only when it could not. It starts as root, whose
// kill(-1) would end everything in the pid namespace, so it signals only
// once neither root nor a capability is left.
func runKillHelper(arg string) error {
	uid, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	if err := BecomeExecutor(uid, uid); err != nil {
		return err
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		return err
	}
	if caps[0].Effective != 0 || caps[1].Effective != 0 {
		return errors.New("still holds capabilities")
	}
	if err := syscall.Kill(-1, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	os.Exit(0)
	return nil
}
