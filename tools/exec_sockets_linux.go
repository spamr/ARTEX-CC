package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// The executor firewall tells executors apart by the owner of a packet's
// socket, so it sees only sockets the process itself holds. The kernel sends
// what is written to an SMC, RxRPC, RDS or PPPoE socket from sockets of its
// own, which have no owner. executorProtocols and the families in
// socketFilter are those the firewall was seen to hold.
//
// MPTCP and SCTP are left out, since a peer can name further addresses. The
// kernel connects to those of an MPTCP peer from sockets of its own, and
// sends what is left to those of an SCTP peer once the program has closed
// its socket, which then has no owner.
var executorProtocols = []uint32{
	unix.IPPROTO_IP, // the default of the socket's type
	unix.IPPROTO_ICMP,
	unix.IPPROTO_TCP,
	unix.IPPROTO_UDP,
	unix.IPPROTO_ICMPV6,
	unix.IPPROTO_UDPLITE,
	unix.IPPROTO_RAW,
}

var auditArchs = map[string]uint32{
	"amd64": unix.AUDIT_ARCH_X86_64,
	"arm64": unix.AUDIT_ARCH_AARCH64,
}

// Offsets into struct seccomp_data, with the low half of each 64-bit
// argument on a little-endian machine. The kernel reads the arguments used
// here as int, so the filter ignores the high half as well.
const (
	seccompNr   = 0
	seccompArch = 4
	seccompArg0 = 16
	seccompArg1 = 24
	seccompArg2 = 32
)

// sockTypeMask is the part of socket's type argument that is not a flag.
const sockTypeMask = 0xf

// x32SyscallBit marks a system call of the x32 ABI, which reports the same
// architecture as amd64.
const x32SyscallBit = 0x40000000

// socketFilter is the seccomp filter of confined executors for auditArch. It
// refuses system calls of another ABI, whose numbers differ, io_uring, which
// opens sockets without a system call for each, sockets of any family,
// type or protocol but those listed, and changing a TCP socket's protocol. Every
// refusal is the error a kernel without the feature gives, so programs fall
// back or say what they lack.
func socketFilter(auditArch uint32) []bpf.Instruction {
	allow := bpf.RetConstant{Val: unix.SECCOMP_RET_ALLOW}
	refuse := func(errno unix.Errno) bpf.Instruction {
		return bpf.RetConstant{Val: unix.SECCOMP_RET_ERRNO | uint32(errno)}
	}
	load := func(off uint32) bpf.Instruction { return bpf.LoadAbsolute{Off: off, Size: 4} }
	// when returns ret if the loaded value is one of vals.
	when := func(ret bpf.Instruction, vals ...uint32) []bpf.Instruction {
		var out []bpf.Instruction
		for _, v := range vals {
			out = append(out, bpf.JumpIf{Cond: bpf.JumpEqual, Val: v, SkipFalse: 1}, ret)
		}
		return out
	}
	// unless returns ret if the loaded value is none of vals.
	unless := func(ret bpf.Instruction, vals ...uint32) []bpf.Instruction {
		var out []bpf.Instruction
		for i, v := range vals {
			out = append(out, bpf.JumpIf{Cond: bpf.JumpEqual, Val: v, SkipTrue: uint8(len(vals) - i)}) //nolint:gosec // a handful of values
		}
		return append(out, ret)
	}

	setsockopt := []bpf.Instruction{load(seccompArg1)}
	setsockopt = append(setsockopt, unless(allow, unix.SOL_TCP)...)
	setsockopt = append(setsockopt, load(seccompArg2))
	setsockopt = append(setsockopt, when(refuse(unix.ENOPROTOOPT), unix.TCP_ULP)...)
	setsockopt = append(setsockopt, allow)

	f := []bpf.Instruction{load(seccompArch)}
	f = append(f, unless(refuse(unix.ENOSYS), auditArch)...)
	f = append(f, load(seccompNr),
		bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: x32SyscallBit, SkipFalse: 1}, refuse(unix.ENOSYS))
	f = append(f, when(refuse(unix.ENOSYS), unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER)...)
	f = append(f, bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.SYS_SETSOCKOPT, SkipFalse: uint8(len(setsockopt))}) //nolint:gosec // a handful of instructions
	f = append(f, setsockopt...)
	f = append(f, unless(allow, unix.SYS_SOCKET, unix.SYS_SOCKETPAIR)...)

	f = append(f, load(seccompArg0))
	f = append(f, when(allow, unix.AF_UNIX, unix.AF_NETLINK)...)
	// no_new_privs already keeps executors from packet sockets, with this error.
	f = append(f, when(refuse(unix.EPERM), unix.AF_PACKET)...)
	f = append(f, unless(refuse(unix.EAFNOSUPPORT), unix.AF_INET, unix.AF_INET6)...)
	// Protocol 0 with another type is SCTP or DCCP.
	f = append(f, load(seccompArg1), bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: sockTypeMask})
	f = append(f, unless(refuse(unix.ESOCKTNOSUPPORT), unix.SOCK_STREAM, unix.SOCK_DGRAM, unix.SOCK_RAW)...)
	f = append(f, load(seccompArg2))
	f = append(f, unless(refuse(unix.EPROTONOSUPPORT), executorProtocols...)...)
	return append(f, allow)
}

// ConfineExecutor sets no_new_privs, as SetNoNewPrivs does, and installs
// socketFilter on the calling thread, for the executor firewall: both hold
// for every program the thread starts and cannot be undone. The caller must
// hold the thread with runtime.LockOSThread.
func ConfineExecutor() error {
	auditArch, ok := auditArchs[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("there is no socket filter for %s", runtime.GOARCH)
	}
	raw, err := bpf.Assemble(socketFilter(auditArch))
	if err != nil {
		return fmt.Errorf("assembling the socket filter: %w", err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := SetNoNewPrivs(); err != nil {
		return fmt.Errorf("setting no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // a few dozen instructions
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return fmt.Errorf("installing the socket filter: %w", err)
	}
	return nil
}

// TryConfinedExec runs a command that does nothing as uid and gid the way
// confined ones run, so that serve can refuse to start where they cannot.
func TryConfinedExec(ctx context.Context, uid, gid int) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", ":")
	cmd.Env, cmd.Dir = ExecEnv(os.Environ(), nil), "/"
	return runDropped(cmd, uid, gid, true)
}
