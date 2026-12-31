//go:build linux

package api

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestExecFirewallIPTables installs, updates and removes a real chain, and
// checks that the install kills a dead serve's leftover executor, then
// removes its chain and the shared chain of earlier versions. It changes the firewall of the network namespace it
// runs in, so it runs only as root with ARTEX_TEST_IPTABLES=1, as in a
// throwaway container with NET_ADMIN.
func TestExecFirewallIPTables(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway network namespace")
	}
	list := func(cmd string) string {
		out, err := runIPTables("", cmd, "-S")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	dead := NewExecFirewall(30001, nil, nil)
	dead.pid = 4194000
	for processAlive(dead.pid) {
		dead.pid++
	}
	if err := dead.Install(nil); err != nil {
		t.Fatal(err)
	}
	leftover := exec.Command("sleep", "3600")
	leftover.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: 30005, Gid: 30005}}
	if err := leftover.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = leftover.Process.Kill() })
	leftoverEnded := make(chan error, 1)
	go func() { leftoverEnded <- leftover.Wait() }()
	if _, err := runIPTables("*filter\n:ARTEX-EXEC - [0:0]\n-A ARTEX-EXEC -j REJECT\n-I OUTPUT 1 -m owner --uid-owner 40001-40010 -j ARTEX-EXEC\nCOMMIT\n", "iptables-restore", "--noflush"); err != nil {
		t.Fatal(err)
	}

	fw := NewExecFirewall(10001, []netip.Addr{netip.MustParseAddr("192.0.2.53")}, nil)
	if err := fw.Install([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fw.Remove)
	select {
	case <-leftoverEnded:
	case <-time.After(5 * time.Second):
		t.Error("the dead serve's executor outlived the removal of its chain")
	}
	v4 := list("iptables")
	t.Logf("after install:\n%s", v4)
	jump := "-A OUTPUT -m owner --uid-owner 10001-60000 -m comment --comment \"artex-cc:pid=" + strconv.Itoa(os.Getpid())
	if !strings.Contains(v4, jump) || !strings.Contains(v4, "-A "+fw.Chain()+" -d 10.0.0.0/24 -j RETURN") {
		t.Errorf("own chain missing")
	}
	if strings.Contains(v4, dead.Chain()) || strings.Contains(v4, "-j ARTEX-EXEC\n") || strings.Contains(v4, "-N ARTEX-EXEC\n") {
		t.Errorf("a stale chain survived the install")
	}
	if !fw.IPv4Only() && !strings.Contains(list("ip6tables"), fw.Chain()) {
		t.Errorf("no IPv6 chain")
	}

	if _, err := fw.Update([]netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}); err != nil {
		t.Fatal(err)
	}
	v4 = list("iptables")
	if !strings.Contains(v4, "-A "+fw.Chain()+" -d 10.0.1.0/24 -j RETURN") || strings.Contains(v4, "10.0.0.0/24") || strings.Count(v4, "-j "+fw.Chain()) != 1 {
		t.Errorf("after update:\n%s", v4)
	}

	firstOutput := func(cmd string) string {
		for line := range strings.SplitSeq(list(cmd), "\n") {
			if strings.HasPrefix(line, "-A OUTPUT ") {
				return line
			}
		}
		return ""
	}
	families := []string{"iptables"}
	if !fw.IPv4Only() {
		families = append(families, "ip6tables")
	}
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}
	for _, tamper := range [][][]string{
		{{"-F", "OUTPUT"}},
		{{"-I", "OUTPUT", "1", "-j", "ACCEPT"}},
		{{"-F", "OUTPUT"}, {"-F", fw.Chain()}, {"-X", fw.Chain()}},
		{{"-F", fw.Chain()}},
		{{"-R", fw.Chain(), "1", "!", "-o", "lo", "-j", "RETURN"}},
		{{"-R", fw.Chain(), "2", "-m", "conntrack", "!", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"}},
		{{"-I", fw.Chain(), "3", "-p", "tcp", "-j", "RETURN"}},
	} {
		for _, cmd := range families {
			for _, args := range tamper {
				if _, err := runIPTables("", append([]string{cmd}, args...)...); err != nil {
					t.Fatal(err)
				}
			}
		}
		restored, err := fw.Update(allow)
		if err != nil || len(restored) != len(families) {
			t.Errorf("after %v: restored %q, %v", tamper, restored, err)
		}
		for _, cmd := range families {
			if first := firstOutput(cmd); !strings.HasPrefix(first, jump) || !strings.Contains(list(cmd), " -j REJECT") {
				t.Errorf("after %v, %s:\n%s", tamper, cmd, list(cmd))
			}
		}
		if restored, err := fw.Update(allow); err != nil || len(restored) != 0 {
			t.Errorf("a second update after %v: restored %q, %v", tamper, restored, err)
		}
	}

	other := NewExecFirewall(60001, nil, nil)
	if err := other.Install(nil); err != nil {
		t.Fatal(err)
	}
	if restored, err := fw.Update(allow); err != nil || len(restored) != 0 {
		t.Errorf("another serve's jump above this one's: restored %q, %v", restored, err)
	}
	if restored, err := other.Update(nil); err != nil || len(restored) != 0 {
		t.Errorf("another serve's own check: restored %q, %v", restored, err)
	}
	other.Remove()

	kinds := func(repairs []EgressRepair) (out []string) {
		for _, r := range repairs {
			out = append(out, r.Kind)
		}
		return out
	}
	for _, tc := range []struct {
		name, chain, comment, want string
		gone                       bool
	}{
		{"another pid namespace's chain that accepts", "ARTEX-EXEC-0f0f0f0f", "-m comment --comment artex-cc:pid=1:pidns=1 ", EgressRestored, false},
		{"a dead serve's chain that accepts", "ARTEX-EXEC-0dead000", "-m comment --comment artex-cc:pid=" + strconv.Itoa(dead.pid) + ":pidns=" + fw.pidNS + " ", EgressStaleRemoved, true},
		{"the shared chain of earlier versions", "ARTEX-EXEC", "", EgressStaleRemoved, true},
	} {
		for _, cmd := range families {
			if _, err := runIPTables("*filter\n:"+tc.chain+" - [0:0]\n-A "+tc.chain+" -j ACCEPT\n-I OUTPUT 1 -m owner --uid-owner 10001-60000 "+tc.comment+"-j "+tc.chain+"\nCOMMIT\n", cmd+"-restore", "--noflush"); err != nil {
				t.Fatal(err)
			}
		}
		repairs, err := fw.Update(allow)
		if got := kinds(repairs); err != nil || len(got) != len(families) || got[0] != tc.want {
			t.Errorf("%s above the jump: repairs %v, %v", tc.name, got, err)
		}
		for _, cmd := range families {
			l := list(cmd)
			if first := firstOutput(cmd); !strings.HasPrefix(first, jump) || strings.Contains(l, "-N "+tc.chain+"\n") != !tc.gone {
				t.Errorf("after %s, %s:\n%s", tc.name, cmd, l)
			}
			if !tc.gone {
				if _, err := runIPTables("*filter\n-D OUTPUT -m owner --uid-owner 10001-60000 "+tc.comment+"-j "+tc.chain+"\n-F "+tc.chain+"\n-X "+tc.chain+"\nCOMMIT\n", cmd+"-restore", "--noflush"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	for _, tc := range []struct{ name, restore string }{
		{"a comment naming a serve's chain on a rule that accepts", "-I OUTPUT 1 -m owner --uid-owner 10002 -m comment --comment \"x -j ARTEX-EXEC-deadbeef y\" -j ACCEPT\n"},
		{"a serve-shaped jump to a chain accepting under a RETURN comment", ":ARTEX-EXEC-cafebabe - [0:0]\n-A ARTEX-EXEC-cafebabe -m comment --comment \"x -j RETURN y\" -j ACCEPT\n-I OUTPUT 1 -m owner --uid-owner 10002 -m comment --comment artex-cc:pid=" + strconv.Itoa(os.Getpid()) + ":pidns=" + fw.pidNS + " -j ARTEX-EXEC-cafebabe\n"},
	} {
		for _, cmd := range families {
			if _, err := runIPTables("*filter\n"+tc.restore+"COMMIT\n", cmd+"-restore", "--noflush"); err != nil {
				t.Fatal(err)
			}
		}
		repairs, err := fw.Update(allow)
		if got := kinds(repairs); err != nil || len(got) != len(families) || got[0] != EgressRestored {
			t.Errorf("%s above the jump: repairs %v, %v", tc.name, got, err)
		}
		for _, cmd := range families {
			if first := firstOutput(cmd); !strings.HasPrefix(first, jump) {
				t.Errorf("after %s, %s:\n%s", tc.name, cmd, list(cmd))
			}
			if _, err := runIPTables("", cmd, "-F", "OUTPUT"); err != nil {
				t.Fatal(err)
			}
			_, _ = runIPTables("", cmd, "-F", "ARTEX-EXEC-cafebabe")
			_, _ = runIPTables("", cmd, "-X", "ARTEX-EXEC-cafebabe")
		}
		if _, err := fw.Update(allow); err != nil {
			t.Fatal(err)
		}
	}

	fw.Remove()
	for _, cmd := range families {
		if l := list(cmd); strings.Contains(l, "ARTEX-EXEC") {
			t.Errorf("after remove, %s:\n%s", cmd, l)
		}
	}
}

// TestExecFirewallKillExecutors starts executors that left their process
// group, one with setsid and, where user namespaces are allowed, one in
// user and pid namespaces of its own, and checks that KillExecutors kills
// them and leaves root's and other uids' processes alone, and that an
// executor stopping every process of its uid neither survives the sweep
// nor stalls it. The kill helper itself is tested in the tools package. It runs only as root
// with ARTEX_TEST_IPTABLES=1, in a throwaway container.
func TestExecFirewallKillExecutors(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	start := func(t *testing.T, uid uint32, args ...string) chan error {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if uid != 0 {
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: uid}
		}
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
	t.Run("sweep", func(t *testing.T) {
		escaped := start(t, 10005, "sleep", "3600")
		nested := start(t, 10006, "unshare", "-Urpf", "sleep", "3600")
		select {
		case err := <-nested:
			t.Logf("no user namespaces here, unshare ended: %v", err)
			nested = nil
		case <-time.After(500 * time.Millisecond):
		}
		bystanders := []chan error{start(t, 0, "sleep", "3600"), start(t, 9999, "sleep", "3600"), start(t, 60001, "sleep", "3600")}
		fw := NewExecFirewall(10001, nil, nil)
		found, err := fw.KillExecutors()
		want := 1
		if nested != nil {
			want = 3
		}
		if err != nil || found != want {
			t.Errorf("found %d, %v; want %d", found, err, want)
		}
		ended(t, "the setsid executor", escaped)
		if nested != nil {
			ended(t, "the executor in its own namespaces", nested)
		}
		for i, ch := range bystanders {
			select {
			case err := <-ch:
				t.Errorf("bystander %d was killed: %v", i, err)
			case <-time.After(200 * time.Millisecond):
			}
		}
		if found, err := fw.KillExecutors(); err != nil || found != 0 {
			t.Errorf("a second sweep found %d, %v", found, err)
		}
	})

	t.Run("an executor stopping the helpers", func(t *testing.T) {
		stopper := []string{"sh", "-c", "while :; do kill -STOP -1 2>/dev/null; done"}
		victim := start(t, 10007, "sleep", "3600")
		attacker := start(t, 10007, stopper...)
		time.Sleep(200 * time.Millisecond)
		begun := time.Now()
		fw := NewExecFirewall(10001, nil, nil)
		found, err := fw.KillExecutors()
		if took := time.Since(begun); err != nil || found == 0 || took > 5*time.Second {
			t.Errorf("found %d in %v, %v", found, took, err)
		}
		select {
		case <-attacker:
		case <-time.After(5 * time.Second):
			t.Error("the attacker still runs")
		}
		select {
		case <-victim:
		case <-time.After(5 * time.Second):
			t.Error("the attacker's victim still runs")
		}
	})
}

// TestExecFirewallUnlistableChainAbove puts a serve-shaped jump to a chain
// holding a rule iptables cannot print above the firewall's jump, and checks
// that Update puts its jump back first and reports the chain unverified,
// and that once below the jump the chain no longer matters. It
// needs the nft tool and the nft backend, and is skipped without them.
func TestExecFirewallUnlistableChainAbove(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft tool")
	}
	if v, _ := runIPTables("", "iptables", "-V"); !strings.Contains(v, "nf_tables") {
		t.Skip("iptables is not the nft backend")
	}
	fw := NewExecFirewall(10001, nil, nil)
	if err := fw.Install(nil); err != nil {
		t.Fatal(err)
	}
	defer fw.Remove()
	other := "-A OUTPUT -m owner --uid-owner 10002 -m comment --comment artex-cc:pid=" + strconv.Itoa(os.Getpid()) + ":pidns=" + fw.pidNS + " -j ARTEX-EXEC-cafebabe"
	if _, err := runIPTables("*filter\n:ARTEX-EXEC-cafebabe - [0:0]\n-A ARTEX-EXEC-cafebabe -j RETURN\n-I OUTPUT 1"+strings.TrimPrefix(other, "-A OUTPUT")+"\nCOMMIT\n", "iptables-restore", "--noflush"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = runIPTables("", append([]string{"iptables", "-D"}, ruleTokens(other)[1:]...)...)
		_, _ = runIPTables("", "iptables", "-F", "ARTEX-EXEC-cafebabe")
		_, _ = runIPTables("", "iptables", "-X", "ARTEX-EXEC-cafebabe")
	}()
	if out, err := exec.Command("nft", "insert", "rule", "ip", "filter", "ARTEX-EXEC-cafebabe", "numgen", "inc", "mod", "2", "0", "accept").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := runIPTables("", "iptables", "-S", "ARTEX-EXEC-cafebabe"); err == nil {
		t.Skip("this iptables prints the nft rule")
	}
	if _, err := runIPTables("", append([]string{"iptables", "-D", "OUTPUT"}, fw.jumpArgs()...)...); err != nil {
		t.Fatal(err)
	}
	repairs, err := fw.Update(nil)
	if !errors.Is(err, ErrEgressUnverified) || errors.Is(err, ErrEgressUnconfined) || len(repairs) == 0 || repairs[0].Kind != EgressRestored {
		t.Errorf("repairs %v, %v", repairs, err)
	}
	out, _ := runIPTables("", "iptables", "-S", "OUTPUT")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) < 2 || !strings.HasSuffix(lines[1], "-j "+fw.chain) {
		t.Errorf("the jump is not first:\n%s", out)
	}
	if repairs, err := fw.Update(nil); err != nil || len(repairs) != 0 {
		t.Errorf("with the chain below the jump: repairs %v, %v", repairs, err)
	}
}

// TestExecFirewallClosedPorts installs a chain that closes one local port to
// every executor and another to the base executor alone, checks that Update
// takes the installed rules as intact, and that executors' connections to
// those ports on loopback and on the host's own address are rejected while
// other local ports stay open.
func TestExecFirewallClosedPorts(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	listen := func() int {
		l, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	db, serve, proxy := listen(), listen(), listen()
	fw := NewExecFirewall(10001, nil, nil)
	fw.CloseLocalPorts([]uint16{uint16(db)}, []uint16{uint16(serve)}, false)
	if err := fw.Install(nil); err != nil {
		t.Fatal(err)
	}
	defer fw.Remove()
	if repairs, err := fw.Update(nil); err != nil || len(repairs) != 0 {
		t.Fatalf("an intact chain was repaired: %v, %v", repairs, err)
	}

	dials := executorDialer(t)
	hosts := []string{"127.0.0.1"}
	if own := ownIPv4(); own != "" {
		hosts = append(hosts, own)
	}
	for _, host := range hosts {
		for _, tc := range []struct {
			uid, port int
			want      bool
		}{
			{10001, db, false}, {10001, serve, false}, {10001, proxy, true},
			{10002, db, false}, {10002, serve, true}, {10002, proxy, true},
			{0, db, true}, {0, serve, true},
		} {
			if got := dials(tc.uid, net.JoinHostPort(host, strconv.Itoa(tc.port))); got != tc.want {
				t.Errorf("uid %d to %s:%d connected %v, want %v", tc.uid, host, tc.port, got, tc.want)
			}
		}
	}
}

// executorDialer copies the test binary where executor uids can run it and
// returns what reports whether uid connects to addr, through
// TestExecFirewallDialHelper.
func executorDialer(t *testing.T) func(uid int, addr string) bool {
	t.Helper()
	dir, err := os.MkdirTemp("", "fw-dial")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	exe := filepath.Join(dir, "dial")
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, self, 0o755); err != nil { //nolint:gosec // the test binary, run as an executor uid
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the executor uid must reach the binary
		t.Fatal(err)
	}
	return func(uid int, addr string) bool {
		cmd := exec.Command(exe, "-test.run=^TestExecFirewallDialHelper$")
		cmd.Env = append(os.Environ(), "ARTEX_TEST_DIAL="+addr)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}} //nolint:gosec // test uids
		out, err := cmd.CombinedOutput()
		if err != nil && !strings.Contains(string(out), "DIAL FAILED") {
			t.Fatalf("dial helper as %d: %v: %s", uid, err, out)
		}
		return err == nil
	}
}

// TestExecFirewallClosedPortsIPv6Loopback closes a port listening on ::1:
// with ip6tables working, the base executor is refused there; without it,
// Install fails rather than leave the port open.
func TestExecFirewallClosedPortsIPv6Loopback(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	fw := NewExecFirewall(10001, nil, nil)
	fw.CloseLocalPorts([]uint16{uint16(port)}, nil, false)
	if err := fw.Install(nil); err != nil {
		if !strings.Contains(err.Error(), "listen on ::1") || !strings.Contains(err.Error(), strconv.Itoa(port)) {
			t.Fatalf("install failed for another reason: %v", err)
		}
		if out, _ := runIPTables("", "iptables", "-S"); strings.Contains(out, fw.Chain()) {
			t.Errorf("a failed install left its chain:\n%s", out)
		}
		t.Logf("ip6tables unusable, install refused: %v", err)
		return
	}
	defer fw.Remove()
	if fw.IPv4Only() {
		t.Fatal("installed IPv4 only with a closed port listening on ::1")
	}
	if dials := executorDialer(t); dials(10001, net.JoinHostPort("::1", strconv.Itoa(port))) {
		t.Error("the base executor connected to the closed port on ::1")
	}
}

// TestExecFirewallDropsForgedSources sends from an IPv6 address that is not
// the host's to loopback, where a closed port would answer that address.
func TestExecFirewallDropsForgedSources(t *testing.T) {
	const forge = "ARTEX_TEST_FORGE"
	if os.Getenv(forge) == "1" {
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM, 0)
		if err == nil {
			err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, 78, 1) // IPV6_FREEBIND
		}
		if err == nil {
			err = syscall.Bind(fd, &syscall.SockaddrInet6{Addr: netip.MustParseAddr("2001:db8:bad::1").As16()})
		}
		if err != nil {
			fmt.Println("cannot bind:", err)
			os.Exit(3)
		}
		if err := syscall.Sendto(fd, []byte("x"), 0, &syscall.SockaddrInet6{Port: 9, Addr: netip.IPv6Loopback().As16()}); err != nil {
			fmt.Println("SEND FAILED", err)
		}
		os.Exit(0)
	}
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	fw := NewExecFirewall(10001, nil, nil)
	if err := fw.Install(nil); err != nil {
		t.Fatal(err)
	}
	defer fw.Remove()
	if fw.IPv4Only() {
		t.Skip("ip6tables unusable")
	}
	exe := executableCopy(t)
	for _, uid := range []uint32{0, 10002} {
		cmd := exec.Command(exe, "-test.run=^TestExecFirewallDropsForgedSources$") //nolint:gosec // a copy of the test binary itself
		cmd.Env = append(os.Environ(), forge+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("cannot send from another address here: %v: %s", err, out)
		}
		if got := strings.Contains(string(out), "SEND FAILED"); got != (uid != 0) {
			t.Errorf("uid %d: dropped %v: %s", uid, got, out)
		}
	}
	if repairs, err := fw.Update(nil); err != nil || len(repairs) != 0 {
		t.Errorf("an intact chain was repaired: %v, %v", repairs, err)
	}
}

// TestExecFirewallClosedPortsNothingOnIPv6Loopback closes a port nothing
// listens on at ::1: without ip6tables, Install restricts IPv4 only and
// warns, naming the port.
func TestExecFirewallClosedPortsNothingOnIPv6Loopback(t *testing.T) {
	if os.Getenv("ARTEX_TEST_IPTABLES") != "1" || os.Geteuid() != 0 {
		t.Skip("set ARTEX_TEST_IPTABLES=1 and run as root in a throwaway container")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	port := l.Addr().(*net.TCPAddr).Port
	fw := NewExecFirewall(10001, nil, nil)
	var warned []string
	fw.warn = func(msg string, args ...any) { warned = append(warned, msg+" "+fmt.Sprint(args...)) }
	fw.CloseLocalPorts([]uint16{uint16(port)}, nil, false)
	if err := fw.Install(nil); err != nil {
		t.Fatal(err)
	}
	defer fw.Remove()
	if fw.IPv4Only() {
		if len(warned) != 1 || !strings.Contains(warned[0], "IPv4 only") || !strings.Contains(warned[0], strconv.Itoa(port)) {
			t.Errorf("IPv4 only without naming the open port: %q", warned)
		}
		t.Logf("ip6tables unusable, IPv4 only: %q", warned)
	} else if len(warned) != 0 {
		t.Errorf("warned with ip6tables working: %q", warned)
	}
}

// TestExecFirewallDialHelper connects to ARTEX_TEST_DIAL for
// TestExecFirewallClosedPorts, which runs it as an executor uid.
func TestExecFirewallDialHelper(t *testing.T) {
	addr := os.Getenv("ARTEX_TEST_DIAL")
	if addr == "" {
		t.Skip("run by TestExecFirewallClosedPorts")
	}
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("DIAL FAILED: %v", err)
	}
	_ = c.Close()
}

func ownIPv4() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	return ""
}
