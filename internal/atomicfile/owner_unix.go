//go:build !windows

package atomicfile

import (
	"os"
	"syscall"
)

// keepModeAndOwner gives f, which replaces old, its mode and owner.
func keepModeAndOwner(f *os.File, old os.FileInfo) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	now, was := info.Sys().(*syscall.Stat_t), old.Sys().(*syscall.Stat_t)
	if now.Uid != was.Uid || now.Gid != was.Gid {
		if err := f.Chown(int(was.Uid), int(was.Gid)); err != nil {
			return err
		}
	}
	return f.Chmod(old.Mode().Perm())
}
