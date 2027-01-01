package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestPrivatePathAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ec := tools.ExecConfig{Drop: true, UID: DefaultExecID, GID: DefaultExecID}
	refused := func(path, want string) {
		t.Helper()
		if _, err := ReadWebPasswordFile(path, ec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	accepted := func(path string) {
		t.Helper()
		if _, err := ReadWebPasswordFile(path, ec); err != nil {
			t.Error(err)
		}
	}
	dir := privateDir(t)
	conf := filepath.Join(dir, "conf")
	pw := filepath.Join(conf, "pw")
	if err := os.Mkdir(conf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pw, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	accepted(pw)
	for _, ids := range [][2]int{{1000, 1000}, {DefaultExecID, 0}} {
		if err := os.Chown(conf, ids[0], ids[1]); err != nil {
			t.Fatal(err)
		}
		if ids[0] == DefaultExecID {
			refused(pw, "agents' commands can run as")
		} else {
			accepted(pw)
		}
	}
	if err := os.Chown(conf, 0, 0); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(conf, "link")
	if err := os.Symlink("pw", link); err != nil {
		t.Fatal(err)
	}
	accepted(link)
	if err := os.Lchown(link, DefaultExecID+3, 0); err != nil {
		t.Fatal(err)
	}
	refused(link, "agents' commands can run as")

	// A link to a file of root's that no mode or owner check would refuse.
	if err := os.Chmod(conf, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pw, filepath.Join(conf, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/1/personality", pw); err != nil {
		t.Fatal(err)
	}
	refused(pw, "chmod go-w")

	// The layout of a Kubernetes secret volume.
	vol := filepath.Join(dir, "volume")
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", vol, "tmpfs", 0, "mode=1777"); err != nil {
		t.Skip("mounting a tmpfs: ", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(vol, 0); err != nil {
			t.Error(err)
		}
	})
	if err := os.Mkdir(filepath.Join(vol, "..2026_01_01"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "..2026_01_01", "pw"), []byte("correct horse"), 0o400); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"..data": "..2026_01_01", "pw": "..data/pw"} {
		if err := os.Symlink(target, filepath.Join(vol, name)); err != nil {
			t.Fatal(err)
		}
	}
	refused(filepath.Join(vol, "pw"), "a directory of its own")
	if err := unix.Mount("", vol, "", unix.MS_REMOUNT|unix.MS_RDONLY, "mode=1777"); err != nil {
		t.Fatal(err)
	}
	accepted(filepath.Join(vol, "pw"))
}
