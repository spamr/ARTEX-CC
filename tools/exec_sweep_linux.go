package tools

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// droppedRuns counts the dropped commands running. killUID runs under its
// lock, so no command starts as the uid while it sweeps.
var droppedRuns struct {
	sync.Mutex
	n int
}

// holdDroppedRun counts a dropped command in, waiting out a sweep in
// progress. The returned func counts it out and, when it was the last one
// running, kills every process left running as uid.
func holdDroppedRun(uid int) func() {
	droppedRuns.Lock()
	droppedRuns.n++
	droppedRuns.Unlock()
	return func() {
		droppedRuns.Lock()
		defer droppedRuns.Unlock()
		if droppedRuns.n--; droppedRuns.n == 0 {
			killUID(uid)
		}
	}
}

// killUID kills what capture_command_output commands left running as uid,
// with KillUIDRange. Seen from the host's pid namespace, that reaches other
// containers' processes running as uid too, which is why the uid must be
// unused host-wide; ClaimExecUID checks that when serve starts, and
// killUID warns when it finds such processes.
func killUID(uid int) {
	if uid <= 0 || uid == os.Geteuid() {
		return
	}
	if _, nested := uidProcesses(uid); len(nested) > 0 {
		slog.Warn("processes in other pid namespaces run as the base executor uid and will be killed; give this serve a uid range of its own", "uid", uid, "pid", nested[0], "count", len(nested))
	}
	if _, err := KillUIDRange(uid, uid); err != nil {
		slog.Warn("processes capture_command_output left running survived the sweep", "uid", uid, "err", err)
	}
}

const (
	sweepPasses   = 20
	sweepPause    = 50 * time.Millisecond
	sweepTimeout  = 15 * time.Second
	helperTimeout = 2 * time.Second
)

// ExecutorsLeftError is KillUIDRange's error when executor processes still
// run after its bound.
type ExecutorsLeftError struct {
	UIDs  []int
	Count int
	Err   error
}

func (e *ExecutorsLeftError) Error() string {
	msg := fmt.Sprintf("%d executor processes still running as uids %v", e.Count, e.UIDs)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// KillUIDRange kills every process whose real, effective or saved uid is
// from from to to. Each pass sends SIGKILL from root to every such process
// it finds, which an executor cannot block or delay, then, for processes
// forked meanwhile, runs a helper that becomes each of their uids in turn,
// with an empty environment and a deadline of helperTimeout, and calls
// kill(-1, SIGKILL): the kernel then kills everything the uid may signal,
// in namespaces the executor created too, and never root. That relies on
// the uids being this serve's alone on the host. It stops when a scan finds
// none, or after sweepPasses passes or sweepTimeout, and returns how many
// processes it found, with an *ExecutorsLeftError when some still run.
func KillUIDRange(from, to int) (int, error) {
	if from <= 0 || to < from {
		return 0, fmt.Errorf("uids %d to %d are not executor uids", from, to)
	}
	deadline := time.Now().Add(sweepTimeout)
	seen := map[int]bool{}
	var helperErr error
	for range sweepPasses {
		procs, err := executorProcesses(from, to)
		if err != nil {
			return len(seen), err
		}
		if len(procs) == 0 {
			return len(seen), nil
		}
		uids := uidsOf(procs)
		for pid := range procs {
			seen[pid] = true
			killExecutor(pid, from, to)
		}
		for _, uid := range uids {
			left := time.Until(deadline)
			if left <= 0 {
				break
			}
			if err := killAsUID(uid, min(helperTimeout, left)); err != nil {
				helperErr = fmt.Errorf("the kill helper as uid %d: %w", uid, err)
			}
		}
		if time.Until(deadline) <= sweepPause {
			break
		}
		time.Sleep(sweepPause)
	}
	time.Sleep(sweepPause)
	procs, err := executorProcesses(from, to)
	if err != nil {
		return len(seen), err
	}
	if len(procs) > 0 {
		return len(seen), &ExecutorsLeftError{UIDs: uidsOf(procs), Count: len(procs), Err: helperErr}
	}
	return len(seen), nil
}

func uidsOf(procs map[int][]int) []int {
	var uids []int
	for _, ids := range procs {
		for _, uid := range ids {
			if !slices.Contains(uids, uid) {
				uids = append(uids, uid)
			}
		}
	}
	slices.Sort(uids)
	return uids
}

// executorProcesses maps each live process with a real, effective or saved
// uid from from to to onto those of its uids that are.
func executorProcesses(from, to int) (map[int][]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	procs := map[int][]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if uids := executorUIDs(pid, from, to); len(uids) > 0 {
			procs[pid] = uids
		}
	}
	return procs, nil
}

func executorUIDs(pid, from, to int) []int {
	st, ok := readProcStatus(strconv.Itoa(pid))
	if !ok || !st.live {
		return nil
	}
	var uids []int
	for _, uid := range st.uids {
		if uid >= from && uid <= to && !slices.Contains(uids, uid) {
			uids = append(uids, uid)
		}
	}
	return uids
}

// killExecutor sends SIGKILL to pid through a pidfd, checking once the
// pidfd holds the process that it still runs as an executor uid, so a pid
// reused in between is never signaled. Where pidfds are unavailable or
// refused, it falls back to kill after the same check.
func killExecutor(pid, from, to int) {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return
	}
	if err == nil {
		defer unix.Close(fd)
	}
	if len(executorUIDs(pid, from, to)) == 0 {
		return
	}
	if err == nil {
		err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		if err == nil || !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
			return
		}
	}
	_ = unix.Kill(pid, unix.SIGKILL)
}

// execUIDLock is held open for the life of the process.
var execUIDLock *os.File

// ClaimExecUID makes sure uid is free for capture_command_output, whose
// commands run as uid and whose leftovers are killed by uid: no other
// serve on this host holds it, no account but ARTEX's own executor entry
// has it, and nothing runs as it yet. The lock lives under /run, shared by
// every serve in the same mount namespace and cleared on reboot; the
// kernel drops it when the process exits.
func ClaimExecUID(uid int) error {
	if uid <= 0 {
		return fmt.Errorf("uid %d cannot be an executor uid", uid)
	}
	dir := "/run/artex-cc"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("locking uid %d: %w", uid, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "exec-uid-"+strconv.Itoa(uid)+".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("locking uid %d: %w", uid, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("another serve on this host runs commands as uid %d; set ARTEX_EXEC_UID to a range of its own for this one", uid)
	}
	if err := checkExecUID(uid); err != nil {
		f.Close()
		return err
	}
	execUIDLock = f
	return nil
}

func checkExecUID(uid int) error {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "artex-exec-"+strconv.Itoa(uid) {
		return fmt.Errorf("uid %d belongs to the account %q; set ARTEX_EXEC_UID to a range no account uses", uid, u.Username)
	}
	own, foreign := uidProcesses(uid)
	if pids := append(own, foreign...); len(pids) > 0 {
		return fmt.Errorf("%d processes already run as uid %d (pid %d first); stop them, or set ARTEX_EXEC_UID to a range nothing uses", len(pids), uid, pids[0])
	}
	return nil
}

// uidProcesses lists the live processes, other than this one, with uid as
// their real, effective or saved uid: own in this pid namespace, foreign
// in any other. Zombies are left out, since they are already dead and
// stay listed until reaped.
func uidProcesses(uid int) (own, foreign []int) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil
	}
	self := os.Getpid()
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		st, ok := readProcStatus(e.Name())
		if !ok || !st.live || !st.uids.has(uid) {
			continue
		}
		if st.local() {
			own = append(own, pid)
		} else {
			foreign = append(foreign, pid)
		}
	}
	return own, foreign
}

// procUIDs are a process's real, effective and saved uids, -1 where
// unknown.
type procUIDs [3]int

func (u procUIDs) has(uid int) bool { return u[0] == uid || u[1] == uid || u[2] == uid }

// procStatus is what uidProcesses reads from /proc/<pid>/status. nsDepth is how
// many pid namespaces, from the one /proc was mounted for down, the
// process has a pid in. It needs no ptrace access, unlike /proc/<pid>/ns,
// which root without CAP_SYS_PTRACE, as in Docker, cannot read for
// another user's process.
type procStatus struct {
	uids    procUIDs
	live    bool
	nsDepth int
}

// local reports whether the process is in the pid namespace /proc was
// mounted for, which is serve's own unless /proc is someone else's.
func (st procStatus) local() bool { return st.nsDepth == 1 }

func readProcStatus(pid string) (procStatus, bool) {
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return procStatus{}, false
	}
	return parseProcStatus(b), true
}

func parseProcStatus(status []byte) procStatus {
	st := procStatus{uids: procUIDs{-1, -1, -1}}
	for line := range bytes.Lines(status) {
		key, val, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		f := bytes.Fields(val)
		switch string(key) {
		case "State":
			st.live = len(f) > 0 && f[0][0] != 'Z' && f[0][0] != 'X'
		case "Uid":
			for i := range min(len(f), 3) {
				st.uids[i] = atoiOr(f[i], -1)
			}
		case "NSpid":
			st.nsDepth = len(f)
		}
	}
	return st
}

func atoiOr(b []byte, fallback int) int {
	n, err := strconv.Atoi(string(b))
	if err != nil {
		return fallback
	}
	return n
}
