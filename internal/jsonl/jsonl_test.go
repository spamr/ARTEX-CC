package jsonl

import (
	"os"
	"path/filepath"
	"testing"
)

func openAppend(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := OpenAppend(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestAppend(t *testing.T) {
	for _, tc := range []struct{ name, before, line, want string }{
		{"empty file", "", "{}\n", "{}\n"},
		{"whole line", "{}\n", "{}\n", "{}\n{}\n"},
		{"cut line", "{}\n{\"a", "{}\n", "{}\n{\"a\n{}\n"},
		{"whole line, nothing to add", "{}\n", "", "{}\n"},
		{"cut line, nothing to add", "{\"a", "", "{\"a\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "f.jsonl")
			if err := os.WriteFile(p, []byte(tc.before), 0o600); err != nil {
				t.Fatal(err)
			}
			n, err := Append(openAppend(t, p), []byte(tc.line))
			if err != nil || n != len(tc.want)-len(tc.before) {
				t.Errorf("Append = %d, %v, want %d bytes", n, err, len(tc.want)-len(tc.before))
			}
			if got, _ := os.ReadFile(p); string(got) != tc.want {
				t.Errorf("file = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOpenAppendWithoutReadPermission(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("root and Windows read any file")
	}
	p := filepath.Join(t.TempDir(), "f.jsonl")
	if err := os.WriteFile(p, []byte("{}\n"), 0o200); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(openAppend(t, p), []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != "{}\n{}\n" {
		t.Errorf("file = %q", got)
	}
}
