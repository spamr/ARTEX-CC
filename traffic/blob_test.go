package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func bigBody() (body []byte, hash string) {
	body = bytes.Repeat([]byte("line of a large text response\n"), 100_000)
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

// bodyWriters are the ways a body gets into the store.
func bodyWriters(t *testing.T, body []byte, hash string) map[string]func(*Traffic) error {
	t.Helper()
	archive := t.TempDir()
	if err := os.Mkdir(filepath.Join(archive, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archive, "blobs", hash+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ArchiveSnapshot{Version: archiveVersionV2, Blobs: []string{hash}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archive, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]func(*Traffic) error{
		"exchange": func(tr *Traffic) error {
			return tr.RecordExternal(ExternalExchange{Method: "GET", URL: "http://full.test/big", ResponseHeaders: map[string]string{"content-type": "text/plain"}, ResponseBody: string(body)})
		},
		"tcp stream": func(tr *Traffic) error {
			id, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "full.test", Port: 22, S2CData: body, S2CBytes: int64(len(body))}, 0)
			if err != nil {
				return err
			}
			if s, err := tr.GetRawTCPStream(id); err != nil || s.S2CBlob != hash {
				return errors.Join(errors.New("the stream does not name its body"), err)
			}
			return nil
		},
		"archive": func(tr *Traffic) error {
			_, err := tr.ImportArchive(archive)
			return err
		},
	}
}

func checkBlob(t *testing.T, tr *Traffic, hash string, want []byte) {
	t.Helper()
	f, size, err := tr.Blob(hash)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(want)) || !bytes.Equal(got, want) {
		t.Errorf("the stored body has %d bytes, want the %d recorded", size, len(want))
	}
}

// Earlier versions left the start of a body under its hash when the disk was
// full.
func TestCutBodyIsReplaced(t *testing.T) {
	t.Parallel()
	body, hash := bigBody()
	for name, store := range bodyWriters(t, body, hash) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tr := openTestTraffic(t)
			dir := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2])
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, hash+".bin")
			if err := os.WriteFile(path, body[:1<<20], 0o600); err != nil {
				t.Fatal(err)
			}
			if err := store(tr); err != nil {
				t.Fatal(err)
			}
			checkBlob(t, tr, hash, body)

			whole, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := store(tr); err != nil {
				t.Fatal(err)
			}
			if again, err := os.Stat(path); err != nil || !os.SameFile(whole, again) {
				t.Errorf("a body already there was written again (%v)", err)
			}
		})
	}
}

func TestWriteBlobAtomicKeepsNoCutFile(t *testing.T) {
	t.Parallel()
	locked := filepath.Join(t.TempDir(), "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(locked, "cafe.bin")
	if err := os.WriteFile(dest, []byte("hel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	err := writeBlobAtomic(t.TempDir(), dest, "cafe", []byte("hello"))
	if got, _ := os.ReadFile(dest); err == nil && string(got) != "hello" {
		t.Errorf("no error, but the file still holds %q", got)
	}
}
