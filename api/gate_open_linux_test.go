package api

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShellGateOpensDeepLinksQuickly(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, strings.Repeat("d/", 1800))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "l0"), []byte("nmap evil.htb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 39 {
		if err := os.Symlink(filepath.Join(deep, fmt.Sprintf("l%d", i)), filepath.Join(deep, fmt.Sprintf("l%d", i+1))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(deep, "l39"), filepath.Join(root, "x.sh")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	msg, _, err := checkCommand(t.Context(), &mockStore{inScope: []string{"in.htb"}}, 1, "bash x.sh", Workspace{Cwd: root, Root: root})
	if err != nil || !strings.Contains(msg, "evil.htb") {
		t.Errorf("a script behind links through deep directories: %q, %v", msg, err)
	}
	if d := time.Since(start); d > time.Second && !raceEnabled {
		t.Errorf("reading one script took %v", d)
	}
}
