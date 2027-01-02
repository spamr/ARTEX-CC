//go:build linux || darwin

package traffic

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

func TestBodyOnFullDisk(t *testing.T) {
	body, hash := bigBody()
	for name, store := range bodyWriters(t, body, hash) {
		t.Run(name, func(t *testing.T) {
			tr := openTestTraffic(t)
			restore := shortwrite.Limit(t, 1<<20)
			_ = store(tr)
			restore()
			if left, err := filepath.Glob(filepath.Join(tr.dir, "_blobs", "sha256", hash[:2], "*")); err != nil || len(left) != 0 {
				t.Errorf("a failed write left %v, %v", left, err)
			}
			if err := store(tr); err != nil {
				t.Fatal(err)
			}
			checkBlob(t, tr, hash, body)
		})
	}
}

func TestAnthropicStoreOnFullDisk(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the store opens the file for each record, which the limit does not cut on macOS")
	}
	a := &anthropicStream{dir: t.TempDir()}
	u, _ := url.Parse("https://api.anthropic.com/v1/messages")
	now := time.Now()
	put := func(id string) error {
		return a.store(id, anthropicExchange{url: u, reqHeader: http.Header{"X": {strings.Repeat("x", 500)}}}, audit.Event{}, now)
	}
	if err := put("before"); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(a.dir, now.UTC().Format(time.DateOnly)+".jsonl")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	restore := shortwrite.Limit(t, st.Size()+100)
	err = put("cut")
	restore()
	if err == nil {
		t.Fatal("the write on a full disk succeeded")
	}
	if err := put("after"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var rec storedAnthropic
	if len(lines) != 3 || json.Unmarshal([]byte(lines[2]), &rec) != nil || rec.ID != "after" {
		t.Errorf("the record after the cut one is not on a line of its own: %q", lines)
	}
}
