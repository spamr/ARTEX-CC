package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// maxZstdWindow is the largest window RFC 9659 allows for the zstd encoding.
// The decoder allocates what a frame declares, up to this.
const maxZstdWindow = 8 << 20

// decodeBody undoes one Content-Encoding layer (gzip, deflate, br or zstd). The
// proxy stores bodies as they crossed the wire, so compressed text has to be
// decoded before it can be searched. Output is capped at limit because the target
// controls the input. A truncated or corrupt stream yields whatever decoded
// before the error.
func decodeBody(header http.Header, body []byte, limit int) (out []byte, ok bool) {
	enc := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" || len(body) == 0 {
		return nil, false
	}
	out, err := decodeEncoding(enc, body, limit)
	return out, err == nil || len(out) > 0
}

var errEncoding = errors.New("unsupported Content-Encoding")

// decodeEncoding is decodeBody for a lowercase encoding, with the error that
// ended the output early.
func decodeEncoding(enc string, body []byte, limit int) ([]byte, error) {
	var zr io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		zr = gz
	case "deflate":
		// HTTP deflate is zlib (RFC 9110); some servers send a raw deflate stream.
		if z, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			zr = z
		} else {
			zr = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		zr = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		z, err := zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdWindow))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		zr = z
	default:
		return nil, errEncoding
	}
	return io.ReadAll(io.LimitReader(zr, int64(limit)))
}

// indexBody returns the index text for a compressed body. When ok is false the
// text spill computed is kept.
func indexBody(header http.Header, body []byte) (text string, ok bool) {
	ct := header.Get("Content-Type")
	if isBinaryBody(ct, nil) {
		return "", false
	}
	dec, ok := decodeBody(header, body, maxIndexBody)
	if !ok {
		return "", false
	}
	if isBinaryBody(ct, dec) {
		return "", true
	}
	return string(dec), true
}

// DecodedResponse returns the stored head and decoded body of a compressed
// text response, with ok false for anything else. Where only the start of the
// body could be stored, its text ends with unstoredMark as well.
func (t *Traffic) DecodedResponse(id string) (head string, body []byte, ok bool) {
	head, body, _, ok = t.DecodedResponseCut(id)
	return head, body, ok
}

// DecodedResponseCut is DecodedResponse, also saying whether the decoded body
// was cut at MaxDecodedBody. A body of exactly MaxDecodedBody is not cut.
func (t *Traffic) DecodedResponseCut(id string) (head string, body []byte, cut, ok bool) {
	// Check the head first so uncompressed exchanges never load their blobs.
	var respHead string
	if err := t.db.QueryRow(`SELECT resp_head FROM exchange_bodies WHERE id=?`, id).Scan(&respHead); err != nil {
		return "", nil, false, false
	}
	if _, ok := decodableHead(respHead); !ok {
		return "", nil, false, false
	}
	_, _, _, respBody, err := t.loadFullExchange(id, "")
	if err != nil {
		return "", nil, false, false
	}
	_, unstored, err := t.UnstoredBodies(id)
	if err != nil {
		return "", nil, false, false
	}
	var mark []byte
	if i := bytes.LastIndex(respBody, []byte(unstoredMark)); unstored && i >= 0 {
		respBody, mark = respBody[:i], respBody[i:]
	}
	dec, cut, ok := decodeStoredBody(respHead, respBody)
	if !ok {
		return "", nil, false, false
	}
	return respHead, append(dec, mark...), cut, true
}

// MaxDecodedBody is how much of a compressed body DecodedResponse decodes, as
// much as body search reads.
const MaxDecodedBody = maxIndexBody

// decodableHead returns the headers to decode a body with when a stored
// response head names a Content-Encoding and a Content-Type that may be text.
func decodableHead(respHead string) (http.Header, bool) {
	_, _, headers := parseStoredResponseHead(respHead)
	h := http.Header{}
	h.Set("Content-Encoding", findHeaderValue(headers, "Content-Encoding"))
	h.Set("Content-Type", findHeaderValue(headers, "Content-Type"))
	if h.Get("Content-Encoding") == "" || isBinaryBody(h.Get("Content-Type"), nil) {
		return nil, false
	}
	return h, true
}

// decodeStoredBody decodes up to MaxDecodedBody bytes of a response body
// stored under respHead, with cut true when it decodes to more, and ok false
// unless it is compressed text.
func decodeStoredBody(respHead string, body []byte) (dec []byte, cut, ok bool) {
	h, ok := decodableHead(respHead)
	if !ok {
		return nil, false, false
	}
	// One byte more tells a body of exactly MaxDecodedBody from a longer one.
	dec, ok = decodeBody(h, body, MaxDecodedBody+1)
	if !ok || isBinaryBody(h.Get("Content-Type"), dec) {
		return nil, false, false
	}
	if len(dec) > MaxDecodedBody {
		return dec[:MaxDecodedBody], true, true
	}
	return dec, false, true
}

// SearchText returns an exchange's request and response as body search sees
// them: each head followed by its full recorded body, not the preview Get
// shows of a body in the blob store, and a compressed text response decoded.
// Each body is cut at maxIndexBody, as the index cuts it.
func (t *Traffic) SearchText(id string) (req, resp string, err error) {
	var legacy string
	if err := t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&legacy); err != nil {
		return "", "", err
	}
	reqHead, reqBody, respHead, respBody, err := t.loadFullExchange(id, legacy)
	if err != nil {
		return "", "", err
	}
	if dec, _, ok := decodeStoredBody(respHead, respBody); ok {
		respBody = dec
	}
	return reqHead + "\n" + string(clipBytes(reqBody, maxIndexBody)),
		respHead + "\n" + string(clipBytes(respBody, maxIndexBody)), nil
}
