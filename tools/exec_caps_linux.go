package tools

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// LimitExecCaps drops every capability but CAP_NET_RAW from the calling
// thread's bounding set, so a process it starts after dropping root can
// never regain another one, such as CAP_NET_ADMIN, through a setuid or
// file-capability binary. CAP_NET_RAW stays for nmap's file capability.
// Without CAP_SETPCAP it drops nothing; CanLimitExecCaps reports that.
// The caller must hold the thread with runtime.LockOSThread.
func LimitExecCaps() error {
	caps, err := execCapsToDrop()
	if err != nil || len(caps) == 0 || !holdsSetpcap() {
		return err
	}
	for _, c := range caps {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			return fmt.Errorf("dropping capability %d: %w", c, err)
		}
	}
	return nil
}

// CanLimitExecCaps reports whether LimitExecCaps leaves only CAP_NET_RAW
// in the bounding set: whether the process holds CAP_SETPCAP, or there is
// nothing else to drop.
func CanLimitExecCaps() bool {
	caps, err := execCapsToDrop()
	return err == nil && (len(caps) == 0 || holdsSetpcap())
}

// execCapsToDrop lists the capabilities in the calling thread's bounding
// set other than CAP_NET_RAW.
func execCapsToDrop() ([]int, error) {
	var out []int
	for c := 0; ; c++ {
		in, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if errors.Is(err, unix.EINVAL) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading capability %d: %w", c, err)
		}
		if in != 0 && c != unix.CAP_NET_RAW {
			out = append(out, c)
		}
	}
}

// SetNoNewPrivs sets no_new_privs on the calling thread, so no program it
// starts gains privileges through a setuid or file-capability binary, such
// as the CAP_NET_RAW on nmap that lets it open packet sockets, which bypass
// the executor firewall. The caller must hold the thread with
// runtime.LockOSThread.
func SetNoNewPrivs() error {
	return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
}

func holdsSetpcap() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	return unix.Capget(&hdr, &data[0]) == nil && data[0].Effective&(1<<unix.CAP_SETPCAP) != 0
}
