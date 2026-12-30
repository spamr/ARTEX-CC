package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseProcStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status string
		want   procStatus
	}{
		{"running", "Name:\tsleep\nState:\tS (sleeping)\nUid:\t10001\t0\t5\t0\nNSpid:\t42\n", procStatus{procUIDs{10001, 0, 5}, true, 1}},
		{"nested", "State:\tS (sleeping)\nUid:\t10001\t10001\t10001\t10001\nNSpid:\t42\t1\n", procStatus{procUIDs{10001, 10001, 10001}, true, 2}},
		{"zombie", "State:\tZ (zombie)\nUid:\t10001\t10001\t10001\t10001\n", procStatus{procUIDs{10001, 10001, 10001}, false, 0}},
		{"dead", "State:\tX (dead)\nUid:\t10001\t10001\t10001\t10001\n", procStatus{procUIDs{10001, 10001, 10001}, false, 0}},
		{"no uid", "State:\tR (running)\n", procStatus{procUIDs{-1, -1, -1}, true, 0}},
		{"bad uid", "State:\tR (running)\nUid:\tx\ty\n", procStatus{procUIDs{-1, -1, -1}, true, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseProcStatus([]byte(tt.status)); got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestProcUIDsHas(t *testing.T) {
	t.Parallel()
	u := procUIDs{1, 2, 3}
	for _, uid := range []int{1, 2, 3} {
		if !u.has(uid) {
			t.Errorf("%v lacks %d", u, uid)
		}
	}
	if u.has(4) {
		t.Errorf("%v has 4", u)
	}
}

func TestUIDProcesses(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pids, foreign := uidProcesses(os.Getuid())
	if !slices.Contains(pids, cmd.Process.Pid) || slices.Contains(foreign, cmd.Process.Pid) {
		t.Errorf("the child %d is not listed in this namespace", cmd.Process.Pid)
	}
	if slices.Contains(pids, os.Getpid()) {
		t.Error("this process is listed")
	}
}

func TestRunDroppedKillsEscapedChildren(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10001
	setCaptureLimits(t, 20*time.Second, 1000)
	dir, err := os.MkdirTemp("", "capture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "pid")
	res, _ := runCapture(t, ExecConfig{Drop: true, UID: uid, GID: uid}, "setsid sleep 30 >/dev/null 2>&1 & echo $! > "+pidFile)
	if res.ExitCode != 0 {
		t.Fatalf("want a clean exit, got %+v", res)
	}
	waitGone(t, readPid(t, pidFile))
}

func TestRunDroppedLimitsProcesses(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	setCaptureLimits(t, 20*time.Second, 100000)
	_, ev := runCapture(t, ExecConfig{Drop: true, UID: 10001, GID: 10001}, "grep 'Max processes' /proc/self/limits")
	if !regexp.MustCompile(`Max processes +1024 +1024`).MatchString(ev) {
		t.Errorf("the command's process limit is not 1024:\n%s", ev)
	}
}

func TestCheckExecUIDRefusesAccount(t *testing.T) {
	t.Parallel()
	err := checkExecUID(0)
	if err == nil || !strings.Contains(err.Error(), `account "root"`) {
		t.Errorf("checkExecUID(0) = %v, want the root account refused", err)
	}
}

func TestClaimExecUIDRefusesBusyUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10002
	cmd := exec.Command("sleep", "30")
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	err := ClaimExecUID(uid)
	if err == nil || !strings.Contains(err.Error(), "already run as uid 10002") {
		t.Errorf("ClaimExecUID = %v, want a refusal naming the running process", err)
	}
	if syscall.Kill(cmd.Process.Pid, 0) != nil {
		t.Error("the foreign process was killed")
	}
}

func TestClaimExecUIDLock(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10003
	if err := ClaimExecUID(uid); err != nil {
		t.Fatal(err)
	}
	held := execUIDLock
	t.Cleanup(func() {
		held.Close()
		execUIDLock = nil
	})
	err := ClaimExecUID(uid)
	if err == nil || !strings.Contains(err.Error(), "ARTEX_EXEC_UID") {
		t.Errorf("second ClaimExecUID = %v, want a refusal naming ARTEX_EXEC_UID", err)
	}
}

func startAs(t *testing.T, uid int, cloneflags uintptr) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: cloneflags, Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}} //nolint:gosec // a test's constant uid
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a process with clone flags %#x: %v", cloneflags, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

func TestKillUIDReachesOtherPidNamespaces(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10004
	nested := startAs(t, uid, syscall.CLONE_NEWPID)
	own := startAs(t, uid, 0)
	if err := checkExecUID(uid); err == nil || !strings.Contains(err.Error(), "2 processes") {
		t.Errorf("checkExecUID = %v, want both processes counted", err)
	}
	killUID(uid)
	waitGone(t, own.Process.Pid)
	waitGone(t, nested.Process.Pid)
}

func TestRunDroppedKillsChildrenInUserNamespaces(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10001
	ec := ExecConfig{Drop: true, UID: uid, GID: uid}
	setCaptureLimits(t, 20*time.Second, 100000)
	if res, out := runCapture(t, ec, "unshare -Urpf true"); res.ExitCode != 0 {
		t.Skipf("user namespaces unavailable to the executor: %s", res.Preview+out[len(out)-min(len(out), 200):])
	}
	dir, err := os.MkdirTemp("", "capture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "pid")
	runCapture(t, ec, "setsid unshare -Urpf sleep 300 >/dev/null 2>&1 & echo $! > "+pidFile+"; sleep 0.3")
	waitGone(t, readPid(t, pidFile))
	deadline := time.Now().Add(5 * time.Second)
	for {
		own, nested := uidProcesses(uid)
		if len(own)+len(nested) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("processes still run as uid %d: %v %v", uid, own, nested)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunDroppedSweepSurvivesStoppingAttacker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const uid = 10001
	setCaptureLimits(t, time.Second, 100000)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runCapture(t, ExecConfig{Drop: true, UID: uid, GID: uid}, "setsid sh -c 'while :; do kill -STOP -1; done' >/dev/null 2>&1 & sleep 0.3")
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep hung behind a process stopping the helper")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		own, nested := uidProcesses(uid)
		if len(own)+len(nested) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("processes still run as uid %d: %v %v", uid, own, nested)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestKillAsUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	start := func(t *testing.T, uid uint32, args ...string) chan error {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = "/"
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		return exited
	}
	ended := func(t *testing.T, name string, ch chan error) {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Errorf("%s still runs", name)
		}
	}

	t.Run("helper", func(t *testing.T) {
		victim := start(t, 10008, "sleep", "3600")
		bystander := start(t, 10009, "sleep", "3600")
		time.Sleep(100 * time.Millisecond)
		if err := killAsUID(10008, helperTimeout); err != nil {
			t.Errorf("the helper: %v", err)
		}
		ended(t, "the helper's victim", victim)
		select {
		case <-bystander:
			t.Error("the helper killed another uid's process")
		case <-time.After(100 * time.Millisecond):
		}
	})

	t.Run("an executor stopping the helper", func(t *testing.T) {
		for range 5 {
			attacker := start(t, 10006, "sh", "-c", "while :; do kill -STOP -1 2>/dev/null; done")
			time.Sleep(50 * time.Millisecond)
			begun := time.Now()
			_ = killAsUID(10006, 200*time.Millisecond)
			if took := time.Since(begun); took > time.Second {
				t.Errorf("the helper took %v", took)
			}
			if n, err := KillUIDRange(10006, 10006); err != nil {
				t.Errorf("KillUIDRange = %d, %v", n, err)
			}
			ended(t, "the attacker", attacker)
		}
	})
}

// TestKillHelperNeedsAnExecutorUID checks that the kill helper, which root
// starts, signals nothing unless it became an unprivileged uid.
func TestKillHelperNeedsAnExecutorUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, uid := range []string{"0", "-1", "x", "4294967296"} {
		cmd := exec.Command(selfExe)
		cmd.Args = []string{killHelperName, uid}
		if out, err := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 2 || len(out) == 0 {
			t.Errorf("uid %s: %v, %q, want exit status 2 and a reason", uid, err, out)
		}
	}
}
