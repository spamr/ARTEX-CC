package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestExecShellNoNewPrivs runs exec-shell --no-new-privs in a child of the
// test binary and checks the command runs under no_new_privs and without
// NMAP_PRIVILEGED.
func TestExecShellNoNewPrivs(t *testing.T) {
	if os.Getenv("ARTEX_TEST_EXEC_SHELL") == "1" {
		cmdExecShell([]string{"--no-new-privs", "grep NoNewPrivs /proc/self/status; echo nmap=$NMAP_PRIVILEGED"})
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("exec-shell needs bash")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecShellNoNewPrivs$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_EXEC_SHELL=1", "NMAP_PRIVILEGED=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("exec-shell: %v\n%s", err, out)
	}
	if got := strings.Join(strings.Fields(string(out)), " "); got != "NoNewPrivs: 1 nmap=" {
		t.Errorf("exec-shell output = %q", got)
	}
}

// TestExecShellDropLimitsProcesses checks that a chat command has the
// process limit of capture_command_output's.
func TestExecShellDropLimitsProcesses(t *testing.T) {
	if os.Getenv("ARTEX_TEST_EXEC_SHELL") == "1" {
		cmdExecShell([]string{"--drop", "65534", "65534", "id -u; umask; grep 'Max processes' /proc/self/limits"})
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to drop to another uid")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("exec-shell needs bash")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecShellDropLimitsProcesses$")
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "ARTEX_TEST_EXEC_SHELL=1")
	out, err := cmd.CombinedOutput()
	if got := strings.Join(strings.Fields(string(out)), " "); err != nil || got != "65534 0077 Max processes 1024 1024 processes" {
		t.Errorf("exec-shell --drop: %v, %q", err, got)
	}
}

func TestExecShellReadsNoStartupFile(t *testing.T) {
	if os.Getenv("ARTEX_TEST_EXEC_SHELL") == "1" {
		cmdExecShell([]string{"echo ran; bash -c 'echo nested'; exec bash -c 'echo execed'"})
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("exec-shell needs bash")
	}
	workspace := t.TempDir()
	rc := filepath.Join(workspace, ".bashrc")
	for _, name := range []string{".bashrc", ".bash_profile", ".profile"} {
		if err := os.WriteFile(filepath.Join(workspace, name), []byte("exit 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// claude gives its children a socket as stdin.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	stdin, peer := os.NewFile(uintptr(fds[0]), "stdin"), os.NewFile(uintptr(fds[1]), "peer")
	defer stdin.Close()
	defer peer.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecShellReadsNoStartupFile$")
	cmd.Dir = workspace
	cmd.Env = append(os.Environ(), "ARTEX_TEST_EXEC_SHELL=1", "BASH_ENV="+rc, "ENV="+rc, "SHLVL=0")
	cmd.Stdin = stdin
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "ran\nnested\nexeced\n" {
		t.Errorf("exec-shell = %q, %v, want the command's output", out, err)
	}
}
