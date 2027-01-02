//go:build linux || darwin

package tools

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

func writeCA(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Commands of other users read these files, also while they are replaced.
func TestProxyEnvCAFilesWhole(t *testing.T) {
	dir, src := t.TempDir(), t.TempDir()
	ca := filepath.Join(src, "ca.pem")
	caPath, bundlePath := filepath.Join(dir, proxyCAFile), filepath.Join(dir, proxyCABundle)
	writeCA(t, ca, "first CA")
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{caPath, bundlePath} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %v, %v; want 0644 with umask 077", p, info, err)
		}
	}

	// An open reader keeps the old whole file while the new one replaces it.
	reader, err := os.Open(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writeCA(t, ca, "second CA")
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(reader)
	if !strings.HasPrefix(string(b), "first CA") {
		t.Errorf("open reader got %.40q, want the old bundle", b)
	}
	if b, err := os.ReadFile(bundlePath); err != nil || !strings.HasPrefix(string(b), "second CA") {
		t.Errorf("new bundle = %.40q, %v", b, err)
	}

	// On a full disk, a changed file keeps its old whole content and leaves no
	// temporary file; a new file is not left cut or empty.
	writeCA(t, ca, "third CA")
	restore := shortwrite.Limit(t, 4)
	_, err = ProxyEnv(dir, "http://127.0.0.1:8788", ca)
	restore()
	if err == nil {
		t.Error("full disk write succeeded")
	}
	for _, p := range []string{caPath, bundlePath} {
		if b, err := os.ReadFile(p); err != nil || !strings.HasPrefix(string(b), "second CA") {
			t.Errorf("%s after full disk = %.40q, %v; want the old whole file", p, b, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("left a temporary file %s", e.Name())
		}
	}

	fresh := t.TempDir()
	restore = shortwrite.Limit(t, 4)
	_, err = ProxyEnv(fresh, "http://127.0.0.1:8788", ca)
	restore()
	if err == nil {
		t.Error("first write on a full disk succeeded")
	}
	if entries, _ := os.ReadDir(fresh); len(entries) != 0 {
		t.Errorf("first write on a full disk left %v", entries)
	}
}
