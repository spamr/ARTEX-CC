//go:build linux || darwin

package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

// init and a second serve write the CA files a running serve's commands read.
func TestProxyEnvLeavesCurrentCAFilesAlone(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(ca, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(content string) {
		t.Helper()
		for _, name := range []string{proxyCAFile, proxyCABundle} {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !strings.HasPrefix(string(b), content) {
				t.Errorf("%s = %.40q, %v, want %q first", name, b, err, content)
			}
		}
	}
	write("first CA")
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca); err != nil {
		t.Fatal(err)
	}
	restore := shortwrite.Limit(t, 4)
	_, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca)
	restore()
	if err != nil {
		t.Errorf("with nothing to write: %v", err)
	}
	check("first CA")
	write("other CA")
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca); err != nil {
		t.Fatal(err)
	}
	check("other CA")
}
