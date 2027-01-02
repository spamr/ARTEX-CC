package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const compressedPage = "<html><body>Welcome admin. root:x:0:0:root:/root:/bin/bash</body></html>"

func zstdCompressed(t *testing.T, body []byte, opts ...zstd.EOption) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for part := range slices.Chunk(body, 1<<20) {
		if _, err := w.Write(part); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func recordCompressed(t *testing.T, tr *Traffic, path, enc string, body []byte) {
	t.Helper()
	u, _ := url.Parse("http://api.example.com" + path)
	tr.recordViews(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {enc}}, body: body},
		nil,
	)
}

func bodyHits(t *testing.T, tr *Traffic, term string) int {
	t.Helper()
	rows, _, err := tr.Page(t.Context(), PageQuery{Host: "api.example.com", Body: term, RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func TestCompressedBodyIndexEncodings(t *testing.T) {
	var gz, br, zl bytes.Buffer
	gw := gzip.NewWriter(&gz)
	io.WriteString(gw, compressedPage)
	gw.Close()
	bw := brotli.NewWriter(&br)
	io.WriteString(bw, compressedPage)
	bw.Close()
	zw := zlib.NewWriter(&zl)
	io.WriteString(zw, compressedPage)
	zw.Close()

	for _, tc := range []struct {
		enc  string
		body []byte
	}{{"gzip", gz.Bytes()}, {"br", br.Bytes()}, {"deflate", zl.Bytes()}, {"zstd", zstdCompressed(t, []byte(compressedPage))}} {
		t.Run(tc.enc, func(t *testing.T) {
			tr := openTestTraffic(t)
			if !tr.fts {
				t.Skip("no full-text index in this build")
			}
			recordCompressed(t, tr, "/"+tc.enc, tc.enc, tc.body)
			if n := bodyHits(t, tr, "root:x:0"); n != 1 {
				t.Fatalf("body search for text of a %s response: %d rows, want 1", tc.enc, n)
			}
		})
	}
}

// A compression bomb from a target must not expand past the index limit.
func TestDecodeBodyIsBounded(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(make([]byte, 4*maxIndexBody))
	gz.Close()
	out, ok := decodeBody(http.Header{"Content-Encoding": {"gzip"}}, buf.Bytes(), maxIndexBody)
	if !ok || len(out) != maxIndexBody {
		t.Fatalf("decodeBody returned %d bytes, ok=%v; want %d", len(out), ok, maxIndexBody)
	}
}

func TestDecodeBodyBoundsZstd(t *testing.T) {
	h := http.Header{"Content-Encoding": {"zstd"}}
	bomb := zstdCompressed(t, make([]byte, 4*maxIndexBody), zstd.WithWindowSize(8<<20))
	if out, ok := decodeBody(h, bomb, maxIndexBody); !ok || len(out) != maxIndexBody {
		t.Errorf("decodeBody returned %d bytes, ok=%v; want %d", len(out), ok, maxIndexBody)
	}
	window := zstdCompressed(t, []byte(compressedPage), zstd.WithWindowSize(16<<20), zstd.WithSingleSegment(false))
	if out, ok := decodeBody(h, window, maxIndexBody); ok {
		t.Errorf("a window of 16 MiB was decoded to %d bytes", len(out))
	}
}

func TestTruncatedCompressedBodyIsIndexed(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	for i := range 4096 {
		fmt.Fprintf(gz, "row %d\n", i)
	}
	gz.Close()
	cut := buf.Bytes()[:buf.Len()/2]

	tr := openTestTraffic(t)
	if !tr.fts {
		t.Skip("no full-text index in this build")
	}
	recordCompressed(t, tr, "/cut", "gzip", cut)
	if n := bodyHits(t, tr, "root:x:0"); n != 1 {
		t.Fatalf("body search for text of a truncated gzip response: %d rows, want 1", n)
	}
}

func TestDecodeBodyKeepsTextBeforeBrotliCut(t *testing.T) {
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	io.WriteString(bw, compressedPage)
	for i := range 4096 {
		fmt.Fprintf(bw, "row %d\n", i)
	}
	bw.Close()
	out, ok := decodeBody(http.Header{"Content-Encoding": {"br"}}, buf.Bytes()[:buf.Len()/2], maxIndexBody)
	if !ok || !bytes.Contains(out, []byte("root:x:0")) {
		t.Fatalf("decodeBody on truncated br = (%d bytes, %v), want the text before the cut", len(out), ok)
	}
}

func TestIndexBodySkipsBinaryContentType(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()
	h := http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"image/png"}}
	if text, ok := indexBody(h, buf.Bytes()); ok || text != "" {
		t.Fatalf("indexBody on an image/png body = (%q, %v), want (\"\", false)", text, ok)
	}
}

func TestDecodeBodyRejectsStackedAndUnknown(t *testing.T) {
	for _, enc := range []string{"", "identity", "gzip, br", "zstd", "compress"} {
		if _, ok := decodeBody(http.Header{"Content-Encoding": {enc}}, []byte("x"), 10); ok {
			t.Errorf("decodeBody(%q) ok=true, want false", enc)
		}
	}
}

func TestDecodedResponse(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()

	tr := openTestTraffic(t)
	recordCompressed(t, tr, "/passwd", "gzip", buf.Bytes())
	u, _ := url.Parse("http://api.example.com/plain")
	tr.recordViews(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/html"}}, body: []byte(compressedPage)},
		nil,
	)
	rows, _, err := tr.Page(t.Context(), PageQuery{Host: "api.example.com", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Page: %d rows, err=%v; want 2", len(rows), err)
	}
	byPath := map[string]string{}
	for _, r := range rows {
		byPath[r.URLTemplate] = r.ID
	}

	head, body, ok := tr.DecodedResponse(byPath["/passwd"])
	if !ok || string(body) != compressedPage || !strings.Contains(head, "Content-Encoding: gzip") {
		t.Fatalf("DecodedResponse(gzip) = (%q, %q, %v)", head, body, ok)
	}
	if _, _, ok := tr.DecodedResponse(byPath["/plain"]); ok {
		t.Fatal("DecodedResponse on an unencoded body returned ok=true")
	}

	pu, _ := url.Parse("http://api.example.com/doc.pdf")
	tr.recordViews(
		requestView{method: "GET", url: pu, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"application/pdf"}, "Content-Encoding": {"gzip"}}, body: buf.Bytes()},
		nil,
	)
	rows, _, _ = tr.Page(t.Context(), PageQuery{Host: "api.example.com", Path: "/doc.pdf", RespMin: -1, RespMax: -1}, 0, 10)
	if len(rows) != 1 {
		t.Fatalf("pdf capture: %d rows, want 1", len(rows))
	}
	if _, _, ok := tr.DecodedResponse(rows[0].ID); ok {
		t.Fatal("DecodedResponse on an application/pdf body returned ok=true")
	}
}

func TestDecodeBodyKeepsTextOnBadGzipChecksum(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()
	b := buf.Bytes()
	b[len(b)-8] ^= 0xff
	out, ok := decodeBody(http.Header{"Content-Encoding": {"gzip"}}, b, maxIndexBody)
	if !ok || string(out) != compressedPage {
		t.Fatalf("decodeBody on a bad gzip checksum = (%q, %v), want the decoded text", out, ok)
	}
}

// onlyExchange returns the id of the single exchange recorded on api.example.com.
func onlyExchange(t *testing.T, tr *Traffic) string {
	t.Helper()
	rows, _, err := tr.Page(t.Context(), PageQuery{Host: "api.example.com", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("Page: %d rows, err=%v; want 1", len(rows), err)
	}
	return rows[0].ID
}

func TestSearchTextReadsBodiesInTheBlobStore(t *testing.T) {
	pad := strings.Repeat("a", 300*1024)
	tr := openTestTraffic(t)
	u, _ := url.Parse("http://api.example.com/export")
	tr.recordViews(
		requestView{method: "POST", url: u, proto: "HTTP/1.1", header: http.Header{"Content-Type": {"text/plain"}}, body: []byte(pad + "request-marker-xyz")},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte(pad + "response-marker-xyz")},
		nil,
	)
	id := onlyExchange(t, tr)
	if _, resp, _ := tr.Get(id); strings.Contains(resp, "response-marker-xyz") {
		t.Fatal("Get shows the whole spilled body; the test no longer covers a preview")
	}
	req, resp, err := tr.SearchText(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(req, pad+"request-marker-xyz") || !strings.HasPrefix(req, "POST /export") {
		t.Errorf("request text is %d bytes ending %q, want the head and the whole body", len(req), req[max(0, len(req)-40):])
	}
	if !strings.HasSuffix(resp, pad+"response-marker-xyz") || !strings.HasPrefix(resp, "HTTP 200") {
		t.Errorf("response text is %d bytes ending %q, want the head and the whole body", len(resp), resp[max(0, len(resp)-40):])
	}
}

func TestSearchTextDecodesAndCapsTheResponse(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, compressedPage)
	gz.Close()
	tr := openTestTraffic(t)
	recordCompressed(t, tr, "/passwd", "gzip", buf.Bytes())
	_, resp, err := tr.SearchText(onlyExchange(t, tr))
	if err != nil || !strings.HasSuffix(resp, "\n"+compressedPage) {
		t.Fatalf("SearchText(gzip) response = %q, %v; want the decoded body", resp, err)
	}

	tr = openTestTraffic(t)
	u, _ := url.Parse("http://api.example.com/huge")
	tr.recordViews(
		requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte(strings.Repeat("b", maxIndexBody) + "past-the-index")},
		nil,
	)
	_, resp, err = tr.SearchText(onlyExchange(t, tr))
	if err != nil || strings.Contains(resp, "past-the-index") || !strings.HasSuffix(resp, "\n"+strings.Repeat("b", maxIndexBody)) {
		t.Fatalf("SearchText of a body over %d bytes: err=%v, ends %q; want it cut where the index cuts it", maxIndexBody, err, resp[max(0, len(resp)-20):])
	}
}

func TestSearchTextUnknownID(t *testing.T) {
	if _, _, err := openTestTraffic(t).SearchText("1-0001"); err == nil {
		t.Fatal("SearchText of an unknown id returned no error")
	}
}
