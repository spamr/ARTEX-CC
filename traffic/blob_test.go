package traffic

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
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
	if os.Geteuid() <= 0 {
		t.Skip("needs a directory this user cannot write to, which root and Windows have not")
	}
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
	if err := writeBlobAtomic(t.TempDir(), dest, "cafe", []byte("hello")); err == nil {
		t.Error("no error, but the file is still cut")
	}
}

// failBlob makes every write of body to the store fail.
func failBlob(t *testing.T, tr *Traffic, body []byte) {
	t.Helper()
	sum := sha256.Sum256(body)
	dir := filepath.Join(tr.dir, "_blobs", "sha256")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(sum[:1])), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordBodies(t *testing.T, tr *Traffic, respHeader http.Header, req, resp []byte, lines ...rewrite.TraceLine) string {
	t.Helper()
	u, _ := url.Parse("http://full.test/upload")
	id, _ := tr.writeViews(requestView{method: "POST", url: u, proto: "HTTP/1.1", header: http.Header{"Content-Type": {"text/plain"}}, body: req},
		responseView{status: 200, header: respHeader, body: resp}, lines)
	if id == "" {
		t.Fatal("the exchange was not recorded")
	}
	return id
}

func TestUnstoredBodySaysSo(t *testing.T) {
	t.Parallel()
	text := []byte(strings.Repeat("é", 200_000) + " the very end")
	binary := bytes.Repeat([]byte("\x89PNG\x00"), 60_000)
	mark := func(b []byte) string {
		return fmt.Sprintf("\n…[truncated] rest not stored, sha256:%x (len=%d)", sha256.Sum256(b), len(b))
	}
	tr := openTestTraffic(t)
	failBlob(t, tr, text)
	failBlob(t, tr, binary)
	id := recordBodies(t, tr, http.Header{"Content-Type": {"image/png"}}, text, binary, rewrite.TraceLine{Outcome: rewrite.OutcomeApplied, After: text})

	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if want := "\n" + strings.Repeat("é", blobPreview/2) + mark(text); !strings.HasSuffix(req, want) {
		t.Errorf("request ends %q", req[max(0, len(req)-150):])
	}
	if want := "\n[binary image/png, 300000 bytes, magic=89504e47]" + mark(binary); !strings.HasSuffix(resp, want) {
		t.Errorf("response = %q, want it to end %q", resp, want)
	}
	var traced []byte
	if err := tr.db.QueryRow(`SELECT after_inline FROM exchange_rewrites WHERE exchange_id=?`, id).Scan(&traced); err != nil || !bytes.HasSuffix(traced, []byte(mark(text))) {
		t.Errorf("the rewrite trace does not say that its value is cut (%v)", err)
	}

	tr.ftsq.resume()
	if rows, _, err := tr.Page(t.Context(), PageQuery{Body: "the very end", RespMin: -1, RespMax: -1}, 0, 10); err != nil || len(rows) != 1 {
		t.Errorf("search for what was not stored = %v, %v, want the exchange", rows, err)
	}

	doc, meta, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !meta.Truncated || meta.TruncatedReason != "body_not_stored" || !doc.Log.Truncated || !doc.Log.Entries[0].Truncated {
		t.Errorf("HAR export = %+v, want it marked truncated", meta)
	}
}

func TestUnstoredBodies(t *testing.T) {
	t.Parallel()
	big := []byte(strings.Repeat("x", maxInlineBody+1))
	// What a target can send to look like a body that was not stored.
	fake := unstoredMark + strings.Repeat("0", 64) + " (len=3000000)"
	for _, tc := range []struct {
		name      string
		req, resp string
		fail      bool
		wantReq   bool
		wantResp  bool
	}{
		{name: "request", req: string(big), resp: "ok", fail: true, wantReq: true},
		{name: "response", req: "ok", resp: string(big), fail: true, wantResp: true},
		{name: "stored", req: string(big), resp: string(big)},
		{name: "small body with the mark", req: fake, resp: fake},
		{name: "largest inline body with the mark", req: fake + string(big[:maxInlineBody-len(fake)]), resp: fake + string(big[:maxInlineBody-len(fake)])},
		{name: "stored body with the mark", req: fake + string(big), resp: fake + string(big)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := openTestTraffic(t)
			if tc.fail {
				failBlob(t, tr, big)
			}
			id := recordBodies(t, tr, http.Header{"Content-Type": {"text/plain"}}, []byte(tc.req), []byte(tc.resp))
			req, resp, err := tr.UnstoredBodies(id)
			if err != nil || req != tc.wantReq || resp != tc.wantResp {
				t.Errorf("UnstoredBodies = %v, %v, %v, want %v, %v", req, resp, err, tc.wantReq, tc.wantResp)
			}
			_, meta, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
			if err != nil || meta.Truncated != (tc.wantReq || tc.wantResp) {
				t.Errorf("HAR export truncated = %v, %v", meta.Truncated, err)
			}
		})
	}
}

// A long body without the mark is an event stream, or a preview an earlier
// version stored, and one recorded before bodies moved into SQLite has no row.
func TestUnstoredBodiesNeedTheMark(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	id := recordBodies(t, tr, http.Header{"Content-Type": {"text/plain"}}, []byte("a"), []byte("b"))
	if _, err := tr.db.Exec(`UPDATE exchanges SET req_len=3000000, resp_len=3000000`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{id, "legacy"} {
		if req, resp, err := tr.UnstoredBodies(id); req || resp || err != nil {
			t.Errorf("UnstoredBodies(%s) = %v, %v, %v", id, req, resp, err)
		}
	}
}

// The start of a compressed body that could not be stored is still read as
// text, and says that it is cut.
func TestUnstoredCompressedBody(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 1))
	text := []byte("first line of the page\n")
	for len(text) < 400_000 {
		text = append(text, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[r.IntN(62)])
	}
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	_, _ = w.Write(text)
	w.Close()
	tr := openTestTraffic(t)
	failBlob(t, tr, packed.Bytes())
	id := recordBodies(t, tr, http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {"gzip"}}, nil, packed.Bytes())
	_, got, ok := tr.DecodedResponse(id)
	start, mark, cut := bytes.Cut(got, []byte(unstoredMark))
	if !ok || !cut || len(start) < 4096 || !bytes.HasPrefix(text, start) {
		t.Fatalf("decoded = %v, %d bytes, cut %v, want the start of the text and the mark", ok, len(start), cut)
	}
	if want := fmt.Sprintf("%x (len=%d)", sha256.Sum256(packed.Bytes()), packed.Len()); string(mark) != want {
		t.Errorf("mark ends %q, want %q", mark, want)
	}
	last := string(text[len(text)-20:]) // search also covers what was not stored
	tr.ftsq.resume()
	rows, _, err := tr.Page(t.Context(), PageQuery{Body: last, RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Errorf("search for the end of the text = %v, %v, want the exchange", rows, err)
	}
}

func TestUnstoredMessageAndTCPStream(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte{0, 1, 2, 3}, 25_000)
	tr := openTestTraffic(t)
	failBlob(t, tr, body)
	u, _ := url.Parse("http://full.test/ws")
	id, err := tr.recordStreamStart(requestView{method: "GET", url: u, header: http.Header{}}, responseView{}, "websocket", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.writeMessages(&streamState{id: id}, []streamRow{{direction: "s2c", kind: wsBinary, size: len(body), payload: body}}, nil); err != nil {
		t.Fatal(err)
	}
	msgs, _, err := tr.StreamMessages(id, 0, 10)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("messages = %v, %v", msgs, err)
	}
	if m := msgs[0]; !m.Truncated || m.Size != len(body) || m.Blob != "" || !strings.HasPrefix(m.Payload, "AAECAwABAgMA") {
		t.Errorf("message = truncated %v, size %d, blob %q, payload %.20q", m.Truncated, m.Size, m.Blob, m.Payload)
	}

	for _, rec := range []RawTCPCapture{{C2SData: body}, {S2CData: body}} {
		sid, err := tr.RecordRawTCPStream(rec, 0)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := tr.GetRawTCPStream(sid); err != nil || !s.Truncated {
			t.Errorf("TCP stream = %+v, %v, want it truncated", s, err)
		}
	}
}
