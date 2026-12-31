package tools

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// TestSocketFilter runs the filter for each architecture on the system
// calls it has to tell apart.
func TestSocketFilter(t *testing.T) {
	t.Parallel()
	const (
		allow  = unix.Errno(0)
		x86    = 0x40000003
		highly = 1 << 32
	)
	for goarch, auditArch := range auditArchs {
		vm, err := bpf.NewVM(socketFilter(auditArch))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bpf.Assemble(socketFilter(auditArch)); err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			name string
			arch uint32
			nr   uint32
			args [3]uint64
			want unix.Errno
		}{
			{"another system call", auditArch, unix.SYS_READ, [3]uint64{43, 1, 256}, allow},
			{"unix", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0}, allow},
			{"unix pair", auditArch, unix.SYS_SOCKETPAIR, [3]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0}, allow},
			{"netlink", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_GENERIC}, allow},
			{"tcp", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, 0}, allow},
			{"udp6", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_UDP}, allow},
			{"ping", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP}, allow},
			{"high half of the family", auditArch, unix.SYS_SOCKET, [3]uint64{highly | unix.AF_INET, unix.SOCK_STREAM, 0}, allow},
			{"smc", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_SMC, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"smc with a high half", auditArch, unix.SYS_SOCKET, [3]uint64{highly | unix.AF_SMC, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"smc pair", auditArch, unix.SYS_SOCKETPAIR, [3]uint64{unix.AF_SMC, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"rxrpc", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_RXRPC, unix.SOCK_DGRAM, unix.AF_INET}, unix.EAFNOSUPPORT},
			{"rds", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_RDS, unix.SOCK_SEQPACKET, 0}, unix.EAFNOSUPPORT},
			{"pppoe", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_PPPOX, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"vsock", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_VSOCK, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"a family yet to come", auditArch, unix.SYS_SOCKET, [3]uint64{99, unix.SOCK_STREAM, 0}, unix.EAFNOSUPPORT},
			{"packet", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_PACKET, unix.SOCK_RAW, 0x300}, unix.EPERM},
			{"smc over inet", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SMC}, unix.EPROTONOSUPPORT},
			{"smc over inet with a high half", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET6, unix.SOCK_STREAM, highly | unix.IPPROTO_SMC}, unix.EPROTONOSUPPORT},
			{"mptcp", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP}, unix.EPROTONOSUPPORT},
			{"sctp", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SCTP}, unix.EPROTONOSUPPORT},
			{"sctp by its type", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET6, unix.SOCK_SEQPACKET | unix.SOCK_NONBLOCK, 0}, unix.ESOCKTNOSUPPORT},
			{"dccp by its type", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_DCCP, 0}, unix.ESOCKTNOSUPPORT},
			{"unix seqpacket", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_UNIX, unix.SOCK_SEQPACKET, 0}, allow},
			{"raw", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW}, allow},
			{"l2tp", auditArch, unix.SYS_SOCKET, [3]uint64{unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_L2TP}, unix.EPROTONOSUPPORT},
			{"tcp ulp", auditArch, unix.SYS_SETSOCKOPT, [3]uint64{3, unix.SOL_TCP, unix.TCP_ULP}, unix.ENOPROTOOPT},
			{"tcp ulp with high halves", auditArch, unix.SYS_SETSOCKOPT, [3]uint64{3, highly | unix.SOL_TCP, highly | unix.TCP_ULP}, unix.ENOPROTOOPT},
			{"tcp nodelay", auditArch, unix.SYS_SETSOCKOPT, [3]uint64{3, unix.SOL_TCP, unix.TCP_NODELAY}, allow},
			{"socket option with the number of tcp ulp", auditArch, unix.SYS_SETSOCKOPT, [3]uint64{3, unix.SOL_SOCKET, unix.TCP_ULP}, allow},
			{"io_uring setup", auditArch, unix.SYS_IO_URING_SETUP, [3]uint64{}, unix.ENOSYS},
			{"io_uring enter", auditArch, unix.SYS_IO_URING_ENTER, [3]uint64{}, unix.ENOSYS},
			{"io_uring register", auditArch, unix.SYS_IO_URING_REGISTER, [3]uint64{}, unix.ENOSYS},
			{"x32 socket", auditArch, x32SyscallBit | unix.SYS_SOCKET, [3]uint64{unix.AF_SMC}, unix.ENOSYS},
			{"x32 getpid", auditArch, x32SyscallBit | unix.SYS_GETPID, [3]uint64{}, unix.ENOSYS},
			{"32-bit socketcall", x86, 102, [3]uint64{1}, unix.ENOSYS},
			{"32-bit socket", x86, 359, [3]uint64{unix.AF_INET, unix.SOCK_STREAM, 0}, unix.ENOSYS},
		} {
			// The VM reads big-endian and the kernel in its own order, so each
			// 32-bit word is written big-endian here, low half first.
			data := make([]byte, 64)
			binary.BigEndian.PutUint32(data[seccompNr:], tt.nr)
			binary.BigEndian.PutUint32(data[seccompArch:], tt.arch)
			for i, a := range tt.args {
				binary.BigEndian.PutUint32(data[seccompArg0+8*i:], uint32(a)) //nolint:gosec // the low half
				binary.BigEndian.PutUint32(data[seccompArg0+8*i+4:], uint32(a>>32))
			}
			got, err := vm.Run(data)
			if err != nil {
				t.Fatal(err)
			}
			want := unix.SECCOMP_RET_ERRNO | int(tt.want)
			if tt.want == allow {
				want = unix.SECCOMP_RET_ALLOW
			}
			if got != want {
				t.Errorf("%s, %s: %#x, want %#x", goarch, tt.name, got, want)
			}
		}
	}
}

// TestConfineExecutor checks the filter in the kernel, in a program that a
// confined process started. It needs no root.
func TestConfineExecutor(t *testing.T) {
	switch os.Getenv("ARTEX_TEST_CONFINE") {
	case "confine":
		runtime.LockOSThread()
		if err := ConfineExecutor(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		err := unix.Exec(selfExe, []string{"tools.test", "-test.run=^TestConfineExecutor$"}, []string{"ARTEX_TEST_CONFINE=probe"})
		fmt.Println("error:", err)
		os.Exit(1)
	case "probe":
		for _, s := range [][3]int{
			{unix.AF_INET, unix.SOCK_STREAM, 0},
			{unix.AF_INET6, unix.SOCK_DGRAM, 0},
			{unix.AF_UNIX, unix.SOCK_STREAM, 0},
			{unix.AF_NETLINK, unix.SOCK_RAW, 0},
			{unix.AF_SMC, unix.SOCK_STREAM, 0},
			{unix.AF_PACKET, unix.SOCK_RAW, 0},
			{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SMC},
			{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP},
		} {
			_, err := unix.Socket(s[0], s[1], s[2])
			fmt.Printf("%d/%d=%s ", s[0], s[2], errName(err))
		}
		_, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0)
		fmt.Println("io_uring=" + errName(errno))
		os.Exit(0)
	}
	t.Parallel()
	if _, ok := auditArchs[runtime.GOARCH]; !ok {
		t.Skip("no filter for this architecture")
	}
	cmd := exec.Command(selfExe, "-test.run=^TestConfineExecutor$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_CONFINE=confine")
	// Not standard error: with -cover, the exec'd test binary writes a warning there.
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "2/0=ok 10/0=ok 1/0=ok 16/0=ok 43/0=EAFNOSUPPORT 17/0=EPERM 2/256=EPROTONOSUPPORT 2/262=EPROTONOSUPPORT io_uring=ENOSYS"
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func errName(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) && errno != 0 {
		return unix.ErrnoName(errno)
	}
	return "ok"
}
