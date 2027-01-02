//go:build unix

package traffic

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOpenCreatesCAOwnerOnly(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	assertMode(t, filepath.Join(dir, "_ca", caKeyName), 0o600)
	assertMode(t, filepath.Join(dir, "_ca", caCertName), 0o644)
	entries, err := os.ReadDir(filepath.Join(dir, "_ca"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("_ca holds %d entries, want the key and the certificate", len(entries))
	}
}

func TestOpenKeepsExistingCA(t *testing.T) {
	dir := t.TempDir()
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "_ca", caKeyName)
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	certBefore, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tr.CACertPath() != certPath {
		t.Fatalf("CACertPath = %q, want %q", tr.CACertPath(), certPath)
	}
	tr.Close()
	assertMode(t, key, 0o600)
	after, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	certAfter, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || !bytes.Equal(certBefore, certAfter) {
		t.Fatal("the existing CA was changed")
	}
}

func TestCreateCAConcurrentFirstStarts(t *testing.T) {
	dir := t.TempDir()
	const n = 4
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := CreateCA(dir)
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "_ca"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("_ca holds %v, want the key and the certificate", entries)
	}
	data, err := os.ReadFile(filepath.Join(dir, "_ca", caKeyName))
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseCA(data)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "_ca", caCertName))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || !bytes.Equal(block.Bytes, c.RootCert.Raw) {
		t.Fatal("certificate does not match the key")
	}
}

func TestOpenCleansKeyTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	if _, err := CreateCA(dir); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(dir, "_ca")
	key := filepath.Join(caDir, caKeyName)
	linked := filepath.Join(caDir, "."+caKeyName+".0123456789abcdef.tmp")
	if err := os.Link(key, linked); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(caDir, "."+caKeyName+".fedcba9876543210.tmp")
	if err := os.WriteFile(stale, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * staleTempAge)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(caDir, "."+caKeyName+".aaaaaaaaaaaaaaaa.tmp")
	if err := os.WriteFile(fresh, []byte("in progress"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	for _, p := range []string{linked, stale} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", filepath.Base(p), err)
		}
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatalf("a recent temp was removed: %v", err)
	}
}

func TestOpenRefusesOtherKeyHardLink(t *testing.T) {
	dir := t.TempDir()
	if _, err := CreateCA(dir); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "_ca", "backup.pem")
	if err := os.Link(filepath.Join(dir, "_ca", caKeyName), other); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Fatal("Open accepted a key with another hard link")
	}
	if !strings.Contains(err.Error(), "2 links") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("the other link was removed: %v", err)
	}
}

func TestCreateCALeavesExistingKeyAlone(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "_ca")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(caDir, caKeyName)
	if err := os.WriteFile(key, []byte("unreadable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(key, 0o600) })
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if certPath != filepath.Join(caDir, caCertName) {
		t.Fatalf("cert path = %q", certPath)
	}
	assertMode(t, key, 0)
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(key); err != nil || string(data) != "unreadable" {
		t.Fatalf("key changed: %q, %v", data, err)
	}
}

func TestOpenRestoresMissingCACert(t *testing.T) {
	dir := t.TempDir()
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	got, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("restored certificate differs from the key's")
	}
}

// Each damage is repaired by serve (Open) and by init (CreateCA).
func TestDamagedCACertIsWrittenAgain(t *testing.T) {
	damage := map[string]func(t *testing.T, certPath string, good []byte){
		"empty": func(t *testing.T, certPath string, _ []byte) { writeCert(t, certPath, nil) },
		"cut":   func(t *testing.T, certPath string, good []byte) { writeCert(t, certPath, good[:len(good)/2]) },
		"missing": func(t *testing.T, certPath string, _ []byte) {
			if err := os.Remove(certPath); err != nil {
				t.Fatal(err)
			}
		},
		"no certificate": func(t *testing.T, certPath string, _ []byte) {
			writeCert(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}))
		},
		"another key": func(t *testing.T, certPath string, _ []byte) {
			_, other, err := newCA()
			if err != nil {
				t.Fatal(err)
			}
			writeCert(t, certPath, other)
		},
	}
	repair := map[string]func(dir string) error{
		"serve": func(dir string) error {
			tr, err := Open(dir, "127.0.0.1:0")
			if err == nil {
				tr.Close()
			}
			return err
		},
		"init": func(dir string) error { _, err := CreateCA(dir); return err },
	}
	for what, harm := range damage {
		for by, run := range repair {
			t.Run(what+"/"+by, func(t *testing.T) {
				dir := t.TempDir()
				certPath, err := CreateCA(dir)
				if err != nil {
					t.Fatal(err)
				}
				key := filepath.Join(dir, "_ca", caKeyName)
				wantCert, wantKey := readFile(t, certPath), readFile(t, key)
				harm(t, certPath, wantCert)
				logs := captureLogs(t)
				if err := run(dir); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(readFile(t, certPath), wantCert) {
					t.Error("the certificate was not written again from the key")
				}
				if !bytes.Equal(readFile(t, key), wantKey) {
					t.Error("the key was changed")
				}
				if what != "missing" && !strings.Contains(logs.String(), "did not match its key and was written again") {
					t.Errorf("the repair was not logged: %s", logs)
				}
				assertMode(t, certPath, 0o644)
				if entries, err := os.ReadDir(filepath.Dir(certPath)); err != nil || len(entries) != 2 {
					t.Errorf("_ca holds %v, %v; want the key and the certificate", entries, err)
				}
			})
		}
	}
}

// A certificate that clients can verify the proxy with stays as it is, although
// it is not byte for byte the one in the key file.
func TestUsableCACertIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	good := readFile(t, certPath)
	c, err := parseCA(readFile(t, filepath.Join(dir, "_ca", caKeyName)))
	if err != nil {
		t.Fatal(err)
	}
	renewed := c.RootCert
	renewed.SerialNumber = big.NewInt(7)
	renewed.NotAfter = renewed.NotAfter.AddDate(1, 0, 0)
	der, err := x509.CreateCertificate(rand.Reader, &renewed, &renewed, &c.PublicKey, &c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := newCA()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"after another": append(bytes.Clone(other), good...),
		"note and CRLF": append([]byte("my note\r\n"), bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n"))...),
		"renewed":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	} {
		writeCert(t, certPath, data)
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tr.Close()
		if !bytes.Equal(readFile(t, certPath), data) {
			t.Errorf("%s: the certificate was replaced", name)
		}
	}
}

// The key file's own certificate cannot repair anything when it is for another key.
func TestCACertStaysWhenKeyFileIsMixedUp(t *testing.T) {
	dir := t.TempDir()
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := newCA()
	if err != nil {
		t.Fatal(err)
	}
	good := readFile(t, certPath)
	if err := os.WriteFile(filepath.Join(dir, "_ca", caKeyName), append(key, good...), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := captureLogs(t)
	if _, err := CreateCA(dir); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, certPath), good) || strings.Contains(logs.String(), "written again") ||
		!strings.Contains(logs.String(), "holds the certificate of another key") {
		t.Errorf("certificate changed or wrong log: %s", logs)
	}
}

// A repair that fails does not keep serve from starting, as it started before.
func TestOpenStartsWhenCACertCannotBeRepaired(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	dir := t.TempDir()
	certPath, err := CreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	writeCert(t, certPath, nil)
	if err := os.Chmod(filepath.Dir(certPath), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Dir(certPath), 0o755) })
	logs := captureLogs(t)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	if !strings.Contains(logs.String(), "could not be written again") {
		t.Errorf("the failed repair was not logged: %s", logs)
	}
	if len(readFile(t, certPath)) != 0 {
		t.Error("the certificate was written in a read-only directory")
	}
}

func writeCert(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOpenRefusesUnsafeCAKey(t *testing.T) {
	cases := map[string]func(t *testing.T, ca, outside string){
		"symlink": func(t *testing.T, ca, outside string) {
			if err := os.Symlink(outside, filepath.Join(ca, caKeyName)); err != nil {
				t.Fatal(err)
			}
		},
		"dangling symlink": func(t *testing.T, ca, outside string) {
			if err := os.Remove(outside); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(ca, caKeyName)); err != nil {
				t.Fatal(err)
			}
		},
		"hard link": func(t *testing.T, ca, outside string) {
			if err := os.Link(outside, filepath.Join(ca, caKeyName)); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, ca, outside string) {
			if err := os.Mkdir(filepath.Join(ca, caKeyName), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"cert without key": func(t *testing.T, ca, outside string) {
			if err := os.WriteFile(filepath.Join(ca, caCertName), []byte("cert"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			src := t.TempDir()
			if _, err := CreateCA(src); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(src, "_ca", caKeyName))
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "host-file")
			if err := os.WriteFile(outside, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(outside, 0o644); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "_ca"), 0o755); err != nil {
				t.Fatal(err)
			}
			plant(t, filepath.Join(dir, "_ca"), outside)
			if tr, err := Open(dir, "127.0.0.1:0"); err == nil {
				tr.Close()
				t.Fatal("Open accepted the planted key")
			}
			fi, err := os.Lstat(outside)
			if name == "dangling symlink" {
				if !os.IsNotExist(err) {
					t.Fatalf("symlink target created: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0o644 {
				t.Fatalf("outside file mode = %o, want 644", got)
			}
		})
	}
}

func TestOpenRefusesSymlinkedCADir(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "_ca")); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Fatal("Open accepted a symlinked _ca")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("err = %v", err)
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("files written outside: %v", entries)
	}
}

func TestOpenRefusesSymlinkedTrafficDir(t *testing.T) {
	outside := t.TempDir()
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "traffic")
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Fatal("Open accepted a symlinked traffic directory")
	}
	if !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("err = %v", err)
	}
	if _, err := CreateCA(dir); err == nil || !strings.Contains(err.Error(), "is a symlink") {
		t.Fatalf("CreateCA err = %v", err)
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("files written outside: %v", entries)
	}
	assertMode(t, outside, 0o755)
}
