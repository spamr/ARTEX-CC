//go:build linux || darwin

package shortwrite

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestLimitSparesTheTestLog runs itself with go test's log on, and with its
// buffer filled to a different level each time.
func TestLimitSparesTheTestLog(t *testing.T) {
	if pad, err := strconv.Atoi(os.Getenv("ARTEX_TEST_LOG_PAD")); err == nil {
		os.Getenv(strings.Repeat("p", pad+1))
		restore := Limit(t, 1)
		for range 10 {
			os.Getenv(strings.Repeat("w", 100))
		}
		restore()
		return
	}
	for pad := 0; pad < 4096; pad += 512 {
		log := filepath.Join(t.TempDir(), "testlog.txt")
		cmd := exec.Command(os.Args[0], "-test.run=^TestLimitSparesTheTestLog$", "-test.testlogfile="+log)
		cmd.Env = append(os.Environ(), "ARTEX_TEST_LOG_PAD="+strconv.Itoa(pad))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("with %d bytes logged before: %v\n%s", pad, err, out)
		}
	}
}
