//go:build linux || darwin

package jsonl

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

// The disk stays full for several records, each leaving as much as fits.
func TestAppendOnFullDisk(t *testing.T) {
	const rec = "{\"a\":1}\n"
	for _, tc := range []struct {
		name string
		fits []int64
		want string
	}{
		{"part of the record", []int64{3}, rec + "{\"a\n" + rec},
		{"all but the newline", []int64{7}, rec + "{\"a\":1}\n" + rec},
		{"then nothing", []int64{3, 0, 0}, rec + "{\"a\n" + rec},
		{"then only the newline", []int64{3, 1}, rec + "{\"a\n" + rec},
		{"then the newline, then nothing", []int64{3, 1, 0, 0}, rec + "{\"a\n" + rec},
		{"then part of the next", []int64{3, 4}, rec + "{\"a\n{\"a\n" + rec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "f.jsonl")
			f := openAppend(t, p)
			if _, err := Append(f, []byte(rec)); err != nil {
				t.Fatal(err)
			}
			for _, n := range tc.fits {
				st, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				restore := shortwrite.Limit(t, st.Size()+n)
				got, err := Append(f, []byte(rec))
				restore()
				if err == nil || int64(got) != n {
					t.Fatalf("Append with room for %d bytes = %d, %v", n, got, err)
				}
			}
			if _, err := Append(f, []byte(rec)); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(p); string(got) != tc.want {
				t.Errorf("file = %q, want %q", got, tc.want)
			}
		})
	}
}

// Another process's write shows up in the file piece by piece, which must not
// pass for a cut line.
func TestAppendBesideAnotherWriter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.jsonl")
	const each = 5000
	line := []byte(`{"a":"` + strings.Repeat("x", 3000) + "\"}\n")
	var wg sync.WaitGroup
	for range 2 {
		f := openAppend(t, p)
		wg.Go(func() {
			for range each {
				if _, err := Append(f, line); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	blank, records := 0, 0
	for l := range bytes.Lines(data) {
		switch {
		case len(l) == 1:
			blank++
		case json.Valid(l):
			records++
		default:
			t.Fatalf("invalid line: %.80q", l)
		}
	}
	// A writer held up in the middle of a write for long can still cost one.
	if records != 2*each || blank > each/100 {
		t.Errorf("%d records and %d blank lines, want %d and next to none", records, blank, 2*each)
	}
}

// Opened for reading too, a FIFO would keep what no one else reads, and block
// once it is full.
func TestOpenAppendFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	reader := make(chan *os.File, 1)
	go func() {
		r, _ := os.Open(p)
		reader <- r
	}()
	f := openAppend(t, p)
	r := <-reader
	defer r.Close()
	if n, err := Append(f, []byte("{}\n")); n != 3 || err != nil {
		t.Fatalf("Append = %d, %v", n, err)
	}
	if n, err := syscall.Read(int(f.Fd()), make([]byte, 3)); err == nil {
		t.Fatalf("the writer could read %d bytes back", n)
	}
	got := make([]byte, 3)
	if _, err := r.Read(got); err != nil || string(got) != "{}\n" {
		t.Errorf("the reader got %q, %v", got, err)
	}
}
