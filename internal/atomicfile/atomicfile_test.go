//go:build linux || darwin

package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

func seed(t *testing.T, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("old"), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

// want checks path's content and that nothing else is left next to it.
func want(t *testing.T, path, content string) {
	t.Helper()
	if data, err := os.ReadFile(path); err != nil || string(data) != content {
		t.Errorf("content = %q, %v, want %q", data, err, content)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("directory holds %v, want the file alone", entries)
	}
}

func TestWriteFileKeepsTheOldFileOnAFullDisk(t *testing.T) {
	path, fresh := seed(t, 0o600), filepath.Join(t.TempDir(), "f")
	restore := shortwrite.Limit(t, 4)
	err, freshErr := WriteFile(path, []byte("newer"), 0o600), WriteFile(fresh, []byte("newer"), 0o600)
	restore()
	if err == nil || freshErr == nil {
		t.Errorf("errors = %v, %v, want both writes to fail", err, freshErr)
	}
	want(t, path, "old")
	if entries, _ := os.ReadDir(filepath.Dir(fresh)); len(entries) != 0 {
		t.Errorf("a first write that failed left %v", entries)
	}
}

func TestWriteFileReplacesTheFileWhole(t *testing.T) {
	path := seed(t, 0o640)
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := WriteFile(path, []byte("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, path, "newer")
	b := make([]byte, 10)
	if n, _ := reader.Read(b); string(b[:n]) != "old" {
		t.Errorf("a reader that had the file open got %q, want the old content", b[:n])
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want the old file's 640", info.Mode().Perm())
	}
}

func TestWriteFileKeepsTheOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("giving a file to another user needs root")
	}
	path := seed(t, 0o600)
	if err := os.Chown(path, 1234, 2345); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, path, "newer")
	info, _ := os.Stat(path)
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 2345 {
		t.Errorf("owner = %d:%d, want 1234:2345", st.Uid, st.Gid)
	}
}

func TestWriteFileFollowsALink(t *testing.T) {
	target := seed(t, 0o600)
	for _, path := range []string{target, filepath.Join(t.TempDir(), "missing")} {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(link, []byte("newer"), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, path, "newer")
		if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
			t.Error("the link was replaced")
		}
	}
}

func TestWriteFileWhereTheDirectoryIsReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	path := seed(t, 0o600)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := WriteFile(path, []byte("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	want(t, path, "newer")
}

func TestWriteFileRefusesAReadOnlyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	path := seed(t, 0o400)
	if err := WriteFile(path, []byte("newer"), 0o600); err == nil {
		t.Error("replaced a file its owner made read-only")
	}
	want(t, path, "old")
}

func TestWriteFileNewModeIgnoresUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	path := filepath.Join(t.TempDir(), "f")
	if err := WriteFile(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("new file mode = %v, %v, want 0644 with umask 077", info, err)
	}
	// A symlink to a file that does not exist writes in place; the new target
	// still gets the requested mode.
	link := filepath.Join(t.TempDir(), "link")
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(link, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("new target mode = %v, %v, want 0644 with umask 077", info, err)
	}
}
