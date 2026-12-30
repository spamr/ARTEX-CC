//go:build linux

package api

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestExecFirewallLive installs the executor firewall in the kernel and
// dials through it as an executor uid. It changes the host's filter table,
// so it runs only with ARTEX_TEST_LIVE_FIREWALL=1, as root, which CI sets.
func TestExecFirewallLive(t *testing.T) {
	if os.Getenv("ARTEX_TEST_LIVE_FIREWALL") != "1" {
		t.Skip("set ARTEX_TEST_LIVE_FIREWALL=1 to change the filter table")
	}
	if os.Geteuid() != 0 {
		t.Fatal("ARTEX_TEST_LIVE_FIREWALL needs root")
	}
	const base = 100001
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	fw := NewExecFirewall(base, nil, nil)
	allowed := netip.MustParsePrefix("198.51.100.7/32")
	if err := fw.Install([]netip.Prefix{allowed}); err != nil {
		t.Fatal(err)
	}
	defer fw.Remove()

	self := executableCopy(t)
	dial := func(uid int, addr string) string {
		t.Helper()
		cmd := exec.Command(self, "-test.run=^TestExecFirewallLiveDial$") //nolint:gosec // a copy of the test binary itself
		cmd.Dir = filepath.Dir(self)
		cmd.Env = append(os.Environ(), "ARTEX_TEST_DIAL="+addr)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}}
		out, err := cmd.CombinedOutput()
		for line := range strings.SplitSeq(string(out), "\n") {
			if r, ok := strings.CutPrefix(line, "DIAL "); ok {
				return r
			}
		}
		t.Fatalf("dial %s as %d: %v: %s", addr, uid, err, out)
		return ""
	}
	type dialCase struct {
		uid  int
		addr string
		want string
	}
	cases := []dialCase{
		{base, "203.0.113.9:80", "prohibited"},
		{base + execIDRange - 1, "203.0.113.9:80", "prohibited"},
		{base + 1, ln.Addr().String(), "ok"},
		{base + 1, "198.51.100.7:80", "other"},
		{base + execIDRange, "203.0.113.9:80", "other"},
	}
	if c, err := net.Dial("udp6", "[2001:db8:2::9]:9"); err == nil {
		c.Close()
		cases = append(cases, dialCase{base, "[2001:db8:2::9]:80", "prohibited"})
	}
	for _, c := range cases {
		if got := dial(c.uid, c.addr); got != c.want {
			t.Errorf("uid %d to %s: %s, want %s", c.uid, c.addr, got, c.want)
		}
	}

	if _, err := fw.Update(nil); err != nil {
		t.Fatal(err)
	}
	if got := dial(base+1, "198.51.100.7:80"); got != "prohibited" {
		t.Errorf("after the allow list emptied: %s, want prohibited", got)
	}
	for bin, want := range map[string]int{"iptables": 3, "ip6tables": 4} {
		out, err := exec.Command(bin, "-S", fw.Chain()).CombinedOutput() //nolint:gosec // fixed binaries
		if err != nil {
			t.Fatalf("%s: %v: %s", bin, err, out)
		}
		if n := strings.Count(string(out), "-A "+fw.Chain()); n != want {
			t.Errorf("%s chain has %d rules after an update, want %d:\n%s", bin, n, want, out)
		}
	}
	fw.Remove()
	for _, bin := range []string{"iptables", "ip6tables"} {
		if err := exec.Command(bin, "-S", fw.Chain()).Run(); err == nil { //nolint:gosec // fixed binaries
			t.Errorf("the %s chain is still there after Remove", bin)
		}
	}
}

// TestExecFirewallLiveDial is the child TestExecFirewallLive runs as an
// executor uid.
func TestExecFirewallLiveDial(t *testing.T) {
	addr := os.Getenv("ARTEX_TEST_DIAL")
	if addr == "" {
		t.Skip("run by TestExecFirewallLive")
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	switch {
	case err == nil:
		c.Close()
		os.Stdout.WriteString("DIAL ok\n")
	case errors.Is(err, syscall.ECONNREFUSED):
		os.Stdout.WriteString("DIAL refused\n")
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EACCES):
		os.Stdout.WriteString("DIAL prohibited\n")
	default:
		os.Stdout.WriteString("DIAL other\n")
	}
}

// executableCopy copies the test binary into a fresh directory every uid can
// traverse, since the one go test or CI built it in, such as a 0750 home,
// may keep the executor uids from running it. TMPDIR itself must be
// traversable by them.
func executableCopy(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "artex-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // executor uids must reach the copy
		t.Fatal(err)
	}
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(src) //nolint:gosec // the test binary itself
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "api.test")
	if err := os.WriteFile(dst, b, 0o755); err != nil { //nolint:gosec // executor uids must run the copy
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o755); err != nil { //nolint:gosec // past a 077 umask
		t.Fatal(err)
	}
	return dst
}
