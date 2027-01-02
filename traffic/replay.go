package traffic

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http/httpguts"
)

// Replay sends an edited HTTP request through the local recording proxy, so the
// exchange is captured by the proxy's sink like any other traffic and shows up
// in the Traffic list. The traffic_replay tool drives it.

const (
	// maxReplayBody bounds the request body an operator can replay.
	maxReplayBody = 8 * 1024 * 1024
	// maxReplayResponse bounds the response body returned to the caller; the
	// recorded exchange keeps whatever the proxy captured.
	maxReplayResponse = 2 * 1024 * 1024
	// maxReplayHeaders bounds the number of request header lines.
	maxReplayHeaders = 200
	// replayNonceHeader is the internal header Replay attaches. The capture
	// proxy strips it unconditionally before forwarding, and takes the request
	// for a replay only when the value matches a live registered nonce.
	replayNonceHeader = "X-Artex-Replay-Nonce"
	// replayStreamWait bounds how long Replay waits for an event stream to be
	// recorded, which happens while the client already reads it.
	replayStreamWait = 5 * time.Second
)

// replayFlight is one Replay call as the capture proxy sees it.
type replayFlight struct {
	applyRules bool
	// stream is set, before the client gets an answer, when the exchange is
	// recorded alongside the answer. Any other is recorded before the answer.
	stream atomic.Bool
	id     chan string   // holds the exchange id once recorded, "" when that failed
	ended  chan struct{} // closed once every event of a stream is recorded
	wait   time.Duration // the most exchange waits
}

func newReplayFlight(applyRules bool) *replayFlight {
	return &replayFlight{applyRules: applyRules, id: make(chan string, 1), ended: make(chan struct{}), wait: replayStreamWait}
}

// recorded hands the id of the recorded exchange to Replay. A nil f is a
// request that is no replay.
func (f *replayFlight) recorded(id string) {
	if f == nil {
		return
	}
	select {
	case f.id <- id:
	default:
	}
}

// finished tells Replay that a stream's recording is over.
func (f *replayFlight) finished() {
	if f != nil {
		close(f.ended)
	}
}

// exchange returns the id of the recorded exchange, "" when there is none. Of a
// stream the client read whole, it waits for the last event to be recorded too.
// pending reports that the exchange, or with an id some of its events, can
// still follow: f.wait or ctx ran out first, or the client read only a part.
// Call it only once the answer arrived or failed.
func (f *replayFlight) exchange(ctx context.Context, whole bool) (id string, pending bool) {
	if !f.stream.Load() {
		select {
		case id = <-f.id:
		default:
		}
		return id, false
	}
	timeout := time.NewTimer(f.wait)
	defer timeout.Stop()
	select {
	case id = <-f.id:
	default:
		select {
		case id = <-f.id:
		case <-ctx.Done():
			return "", true
		case <-timeout.C:
			return "", true
		}
	}
	if id == "" {
		return id, false
	}
	if !whole {
		select {
		case <-f.ended:
		default:
			pending = true
		}
	} else {
		select {
		case <-f.ended:
		case <-ctx.Done():
			pending = true
		case <-timeout.C:
			pending = true
		}
	}
	return id, pending
}

type replayFlightKey struct{}

// markReplay strips the replay header from f and, when it names a live replay,
// attaches that replay to the request. It runs on the request's headers, since
// no later hook sees a request whose body go-mitmproxy streams.
func markReplay(f *mproxy.Flow) {
	flight := consumeReplayNonce(takeReplayNonce(f.Request.Header))
	if raw := f.Request.Raw(); flight != nil && raw != nil {
		*raw = *raw.WithContext(context.WithValue(raw.Context(), replayFlightKey{}, flight))
	}
}

// replayOf returns the replay f belongs to, nil when it is none.
func replayOf(f *mproxy.Flow) *replayFlight {
	if f.Request == nil {
		return nil
	}
	raw := f.Request.Raw()
	if raw == nil {
		return nil
	}
	flight, _ := raw.Context().Value(replayFlightKey{}).(*replayFlight)
	return flight
}

// bypassesRules reports whether f is a replay that leaves the rewrite rules out.
func bypassesRules(f *mproxy.Flow) bool {
	flight := replayOf(f)
	return flight != nil && !flight.applyRules
}

// replayNonces holds the single-use nonces of in-flight Replay calls.
var replayNonces struct {
	mu   sync.Mutex
	live map[string]*replayFlight
}

func registerReplayNonce(flight *replayFlight) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("replay nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw[:])
	replayNonces.mu.Lock()
	if replayNonces.live == nil {
		replayNonces.live = map[string]*replayFlight{}
	}
	replayNonces.live[nonce] = flight
	replayNonces.mu.Unlock()
	return nonce, nil
}

func deleteReplayNonce(nonce string) {
	replayNonces.mu.Lock()
	delete(replayNonces.live, nonce)
	replayNonces.mu.Unlock()
}

// consumeReplayNonce returns the replay nonce stands for, nil for an unknown or
// used one.
func consumeReplayNonce(nonce string) *replayFlight {
	if nonce == "" {
		return nil
	}
	replayNonces.mu.Lock()
	defer replayNonces.mu.Unlock()
	flight := replayNonces.live[nonce]
	delete(replayNonces.live, nonce)
	return flight
}

// ErrReplayInvalid marks a replay request rejected before anything is sent.
var ErrReplayInvalid = errors.New("invalid replay request")

// ErrReplayTooLarge marks a request body over maxReplayBody.
var ErrReplayTooLarge = errors.New("replay body too large")

// ReplayHeader is one request header line, kept as a list so duplicates and
// their order survive.
type ReplayHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// WholeRequest returns the request of exchange id as Get does, but with all of a
// body that Get shows only the start of. It fails when the store does not hold
// the body as it was recorded, when the record never had it, as an imported one
// can, and when the body is too large for Replay.
func (t *Traffic) WholeRequest(id string) (string, error) {
	var head, blob sql.NullString
	var body []byte
	var size int
	var legacy string
	err := t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,e.req_len,e.path
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?`, id).Scan(&head, &body, &blob, &size, &legacy)
	if err != nil {
		return "", err
	}
	if head.Valid && len(body) == 0 && blob.String == "" {
		// spill keeps at least the start of any body, so there was none: req_len
		// then counts the messages a WebSocket client sent.
		size = 0
	}
	if size > maxReplayBody {
		return "", fmt.Errorf("%w: body is %d bytes, over the %d-byte limit", ErrReplayTooLarge, size, maxReplayBody)
	}
	if !head.Valid { // recorded before bodies moved into SQLite
		raw, err := os.ReadFile(filepath.Join(t.dir, legacy, "request.http"))
		if err != nil {
			return "", fmt.Errorf("read the recorded request: %w", err)
		}
		start, rest, _ := bytes.Cut(raw, []byte("\n\n"))
		head.String, body = string(start)+"\n", rest
	}
	whole := true
	if blob.String != "" {
		f, _, err := t.Blob(blob.String)
		if err != nil {
			return "", fmt.Errorf("read the recorded body of %d bytes: %w", size, err)
		}
		defer f.Close()
		if body, err = io.ReadAll(io.LimitReader(f, int64(size))); err != nil {
			return "", fmt.Errorf("read the recorded body of %d bytes: %w", size, err)
		}
		whole = fmt.Sprintf("%x", sha256.Sum256(body)) == blob.String
	}
	if !whole || len(body) != size {
		return "", fmt.Errorf("the traffic store does not hold all %d bytes of the body as they were recorded", size)
	}
	if strings.Contains(head.String, "\n"+unavailableMarker) {
		return "", errors.New("the headers and body of the original request were not recorded")
	}
	_, headers := parseStoredRequestHead(head.String)
	if n, err := strconv.ParseInt(strings.TrimSpace(findHeaderValue(headers, "Content-Length")), 10, 64); err == nil && n != int64(size) {
		return "", fmt.Errorf("the record has a body of %d bytes, but its Content-Length is %d", size, n)
	}
	return head.String + "\n" + string(body), nil
}

// ReplayRequest is the edited request to send.
type ReplayRequest struct {
	Method     string
	URL        string
	Headers    []ReplayHeader
	Body       []byte
	ApplyRules bool
}

// ReplayResult is the response as received by the client side of the proxy.
type ReplayResult struct {
	Status int
	// ExchangeID is the exchange the proxy recorded for the replay, "" when it
	// recorded none: it refused the request, the request failed, a body was too
	// large to record, the host is one of Anthropic's, or the write failed.
	ExchangeID string
	// RecordPending is set when an event stream was not recorded yet or, with an
	// ExchangeID, not all of its events.
	RecordPending bool
	// Headers are the response headers, keys sorted, every value kept.
	Headers    []ReplayHeader
	Raw        string // status line, headers and (possibly truncated) body
	DurationMS int64
	Truncated  bool // the body exceeded maxReplayResponse and was cut
}

// replayDropped are the headers the client must not send as given: hop-by-hop
// fields and framing that net/http recomputes (Content-Length,
// Transfer-Encoding). Headers named in Connection are dropped too. Upgrade is
// rejected rather than dropped, see Replay.
var replayDropped = map[string]bool{
	"Content-Length":      true,
	"Transfer-Encoding":   true,
	"Connection":          true,
	"Proxy-Connection":    true,
	"Proxy-Authorization": true,
	"Keep-Alive":          true,
	"Te":                  true,
	"Trailer":             true,
	"Expect":              true,
	http.CanonicalHeaderKey(replayNonceHeader): true,
}

// RecordedOrigin returns "http" or "https" and the host with any port from the
// URL exchange id was recorded with, each "" when the record has no usable one.
func (t *Traffic) RecordedOrigin(id string) (scheme, host string, err error) {
	var recorded string
	if err := t.db.QueryRow(`SELECT COALESCE(url, '') FROM exchanges WHERE id=?`, id).Scan(&recorded); err != nil {
		return "", "", err
	}
	scheme, rest, _ := strings.Cut(recorded, "://")
	switch strings.ToLower(scheme) {
	case "http", "ws":
		scheme = "http"
	case "https", "wss":
		scheme = "https"
	default:
		return "", "", nil
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return scheme, rest[strings.LastIndexByte(rest, '@')+1:], nil
}

func replayInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrReplayInvalid, fmt.Sprintf(format, args...))
}

// validHeaderName reports whether name is an RFC 9110 field name (a token).
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// Replay sends req through the recording proxy and returns the response. The
// proxy's sink records the exchange; Replay never calls record() itself.
//
// Redirects are not followed, no cookie jar is kept, and compression is not
// negotiated: the edited headers go out as given, without an Accept-Encoding
// added by the transport.
func (t *Traffic) Replay(ctx context.Context, req ReplayRequest) (ReplayResult, error) {
	method := strings.TrimSpace(req.Method)
	if method == "" || strings.EqualFold(method, http.MethodConnect) {
		return ReplayResult{}, replayInvalid("method must be set and cannot be CONNECT")
	}
	if !validHeaderName(method) {
		return ReplayResult{}, replayInvalid("method %q is not a valid token", method)
	}
	target, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return ReplayResult{}, replayInvalid("url: %v", err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return ReplayResult{}, replayInvalid("url must be absolute http or https")
	}
	if target.Host == "" || target.Hostname() == "" {
		return ReplayResult{}, replayInvalid("url has no host")
	}
	if target.User != nil {
		return ReplayResult{}, replayInvalid("url must not carry user info; send an Authorization header instead")
	}
	if len(req.Body) > maxReplayBody {
		return ReplayResult{}, fmt.Errorf("%w: body is %d bytes, over the %d-byte limit", ErrReplayTooLarge, len(req.Body), maxReplayBody)
	}
	if len(req.Headers) > maxReplayHeaders {
		return ReplayResult{}, replayInvalid("%d headers, over the limit of %d", len(req.Headers), maxReplayHeaders)
	}

	// Headers named in Connection are hop-by-hop too (RFC 9110 §7.6.1).
	connectionNamed := map[string]bool{}
	for _, h := range req.Headers {
		if http.CanonicalHeaderKey(strings.TrimSpace(h.Name)) != "Connection" {
			continue
		}
		for _, token := range strings.Split(h.Value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				connectionNamed[http.CanonicalHeaderKey(token)] = true
			}
		}
	}

	header := http.Header{}
	host := ""
	for _, h := range req.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) {
			return ReplayResult{}, replayInvalid("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return ReplayResult{}, replayInvalid("header %s contains a line break", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case canonical == "Upgrade":
			// A protocol upgrade (WebSocket, h2c) cannot be replayed as one request.
			return ReplayResult{}, replayInvalid("Upgrade requests cannot be replayed")
		case canonical == "Host":
			// Over https a Host other than the URL's is refused: the CONNECT
			// tunnel stays on the URL host, but go-mitmproxy records the exchange
			// under the inner Host (attacker.ServeHTTP sets URL.Host from
			// req.Host), so the recorded URL is not the host contacted.
			host = strings.TrimSpace(h.Value)
			if strings.EqualFold(host, target.Host) {
				continue
			}
			if target.Scheme == "https" {
				return ReplayResult{}, replayInvalid("Host %q differs from the URL host %q; over https the replay would be recorded under another host than the one contacted, so edit the URL instead", host, target.Host)
			}
			if host == "" || !httpguts.ValidHostHeader(host) { // net/http would send another
				return ReplayResult{}, replayInvalid("Host %q is not a valid Host header", host)
			}
		case replayDropped[canonical], connectionNamed[canonical]:
			// recomputed by net/http, or hop-by-hop
		default:
			header.Add(canonical, h.Value)
		}
	}
	if _, ok := header["User-Agent"]; !ok {
		// An empty value keeps net/http from adding its default User-Agent: a
		// header the operator removed stays removed.
		header["User-Agent"] = []string{""}
	}

	client, closeIdle, err := t.replayClient()
	if err != nil {
		return ReplayResult{}, err
	}
	defer closeIdle()

	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return ReplayResult{}, replayInvalid("%v", err)
	}
	httpReq.Header = header
	if host != "" {
		httpReq.Host = host
		if !strings.EqualFold(host, target.Host) {
			// net/http otherwise names Host to the proxy as the destination.
			addr, err := httpguts.PunycodeHostPort(httpReq.URL.Host)
			if err != nil {
				return ReplayResult{}, replayInvalid("%v", err)
			}
			httpReq.URL.Opaque = "//" + addr + cmp.Or(httpReq.URL.EscapedPath(), "/")
		}
	}

	flight := newReplayFlight(req.ApplyRules)
	nonce, err := registerReplayNonce(flight)
	if err != nil {
		return ReplayResult{}, err
	}
	defer deleteReplayNonce(nonce)
	httpReq.Header.Set(replayNonceHeader, nonce)

	// The proxy can have recorded an answer that the client then fails on.
	failed := func(step string, err error) error {
		if id, _ := flight.exchange(ctx, false); id != "" {
			step += "recorded as exchange " + id + ": "
		}
		// errors.Is(err, context.DeadlineExceeded) stays true through *url.Error.
		return fmt.Errorf("replay %s %s: %s%w", method, target.Redacted(), step, err)
	}
	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return ReplayResult{}, failed("", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse+1))
	if err != nil {
		return ReplayResult{}, failed("reading response: ", err)
	}
	res := ReplayResult{Status: resp.StatusCode, DurationMS: time.Since(start).Milliseconds()}
	res.ExchangeID, res.RecordPending = flight.exchange(ctx, len(data) <= maxReplayResponse)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res.Headers = make([]ReplayHeader, 0, len(keys))
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			res.Headers = append(res.Headers, ReplayHeader{Name: k, Value: v})
		}
	}
	if len(data) > maxReplayResponse {
		data = data[:maxReplayResponse]
		res.Truncated = true
	}
	res.Raw = fmt.Sprintf("%s %s\n%s\n%s", resp.Proto, resp.Status, headerLines(resp.Header), data)
	return res, nil
}

// replayClient builds a one-shot client that goes through the local proxy and
// trusts its CA.
func (t *Traffic) replayClient() (*http.Client, func(), error) {
	proxyURL, err := url.Parse(t.InternalProxyAddr(TagReplay))
	if err != nil {
		return nil, nil, fmt.Errorf("proxy address: %w", err)
	}
	if proxyURL.Hostname() == "0.0.0.0" {
		proxyURL.Host = "127.0.0.1:" + proxyURL.Port()
	}
	pem, err := os.ReadFile(t.CACertPath())
	if err != nil {
		return nil, nil, fmt.Errorf("proxy CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, nil, fmt.Errorf("proxy CA: no certificate in %s", t.CACertPath())
	}
	transport := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		TLSClientConfig:    &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableCompression: true,
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, transport.CloseIdleConnections, nil
}
