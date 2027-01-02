//go:build linux || darwin

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

// shortWrite emits a record to the target stream of which only the first fits
// bytes reach the file.
func shortWrite(t *testing.T, l *Log, fits int64) {
	t.Helper()
	st, err := os.Stat(targetPath(l))
	if err != nil {
		t.Fatal(err)
	}
	restore := shortwrite.Limit(t, st.Size()+fits)
	err = l.Emit(StreamTarget, Event{Name: EventHTTP, Body: "cut"})
	restore()
	if err == nil {
		t.Fatal("the write on a full disk succeeded")
	}
}

func TestShortWrite(t *testing.T) {
	for name, restart := range map[string]bool{"same run": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "audit")
			l := openTest(t, Options{Dir: dir, Heartbeat: time.Hour})
			emitTarget(t, l, "before")
			shortWrite(t, l, 100)
			shortWrite(t, l, 0)
			if restart {
				if err := l.Close(); err != nil {
					t.Fatal(err)
				}
				l = openTest(t, Options{Dir: dir, Heartbeat: time.Hour})
			}
			emitTarget(t, l, "after")
			emitTarget(t, l, "last")
			checkBodies(t, targetPath(l), "before", "", "after", "last")

			st, err := os.Stat(targetPath(l))
			if err != nil {
				t.Fatal(err)
			}
			if got := l.files[StreamTarget].size; got != st.Size() {
				t.Errorf("size for rotation = %d, the file has %d bytes", got, st.Size())
			}
		})
	}
}
