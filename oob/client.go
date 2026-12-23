// Package oob is ARTEX's client of an interactsh server, the out-of-band
// interaction endpoint for blind vulnerability classes. It never listens
// itself: it registers a correlation id with the server, hands out subdomains
// under it, and fetches the callbacks they receive when asked. The server, not
// ARTEX, answers DNS, HTTP and the other protocols on the public internet.
package oob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// interactsh matches a callback by a 33-character label: the client's
// 20-character correlation id followed by a 13-character nonce.
const (
	correlationIDLength = 20
	nonceLength         = 13
	SubdomainLength     = correlationIDLength + nonceLength
)

const (
	// zbase32's alphabet. interactsh (since v1.4.0) drops any correlation
	// label containing 0, 2, l or v, so a plain base36 nonce would rarely
	// match; zbase32 excludes exactly those characters.
	nonceAlphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"

	maxErrorBody = 512

	// requestTimeout bounds a request with a short reply, and startupTimeout
	// the registration serve waits for before it starts without one.
	requestTimeout = 30 * time.Second
	startupTimeout = 10 * time.Second
)

// pollStall is how long a poll may go without receiving anything. It is not a
// limit on the whole poll: the server drops what it is sending, so cutting off
// a long reply that is still arriving would lose it. A variable for tests.
var pollStall = time.Minute

var errPollStalled = errors.New("the interactsh server stopped sending")

// errUnanswered is a request that was sent and got no answer, so what the
// server did with it is not known.
var errUnanswered = errors.New("no answer")

// ErrReplyLost is what Poll returns when the server got the request but its
// reply did not arrive whole or could not be opened. The server drops callbacks
// as it answers, so any in that reply are gone.
var ErrReplyLost = errors.New("the interactsh server's reply did not arrive whole, so callbacks in it are lost")

// ErrNotRegistered is what Poll returns when the server refuses the
// client's correlation id or secret, as after the server restarts and forgets
// its registrations.
var ErrNotRegistered = errors.New("the interactsh server does not know this client's correlation id")

// ErrTokenRefused is what the client returns when the server rejects the
// token (ARTEX_OOB_TOKEN). It is a configuration error, so it is fatal at
// startup, unlike an unreachable server.
var ErrTokenRefused = errors.New("interactsh server refused the token (ARTEX_OOB_TOKEN)")

// Config says which interactsh server to use. Domain is the domain callbacks
// are sent to, when it differs from ServerURL's host, as when serve reaches
// the server by an internal name. SessionPath keeps the client's registration
// between runs, so a callback that arrives while serve is stopped is fetched by
// the next one; empty keeps it in memory.
type Config struct {
	ServerURL   string
	Domain      string
	Token       string
	SessionPath string
}

// session is the registration the server knows the client by. Registered says
// the server has accepted it at least once, so that a server which no longer
// knows it is seen to have lost it, and LostAt when that last happened. Doubt is
// set while it may have happened unnoticed: the server refused a poll, or never
// answered a request to register again. The Unstored and Reply fields are the
// other losses; see tools.OOBLosses.
type session struct {
	ServerURL     string    `json:"server_url"`
	CorrelationID string    `json:"correlation_id"`
	SecretKey     string    `json:"secret_key"`
	PrivateKey    string    `json:"private_key"`
	Registered    bool      `json:"registered,omitempty"`
	LostAt        time.Time `json:"lost_at,omitzero"`
	Doubt         bool      `json:"doubt,omitempty"`
	Unstored      int       `json:"unstored,omitempty"`
	UnstoredAt    time.Time `json:"unstored_at,omitzero"`
	RepliesLost   int       `json:"replies_lost,omitempty"`
	ReplyLostAt   time.Time `json:"reply_lost_at,omitzero"`
}

func (s session) losses() tools.OOBLosses {
	return tools.OOBLosses{
		RegistrationLostAt: s.LostAt,
		Unstored:           s.Unstored, UnstoredAt: s.UnstoredAt,
		RepliesLost: s.RepliesLost, ReplyLostAt: s.ReplyLostAt,
	}
}

// Client is registered with one interactsh server. It is safe for concurrent
// use.
type Client struct {
	server        *url.URL
	domain        string
	token         string
	http          *http.Client
	key           *rsa.PrivateKey
	correlationID string
	secret        string
	sessionPath   string

	mu      sync.Mutex // guards the fields below
	session session
	unsaved bool // the last save failed, so the file may lack a doubt
}

// New registers a client with the server in cfg, resuming the session in
// cfg.SessionPath when it was made for the same server.
func New(ctx context.Context, cfg Config) (*Client, error) {
	server, err := url.Parse(strings.TrimSpace(cfg.ServerURL))
	if err != nil {
		// url.Error quotes the URL, which may carry a password.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("interactsh server URL: %w", err)
	}
	if (server.Scheme != "http" && server.Scheme != "https") || server.Host == "" {
		return nil, fmt.Errorf("interactsh server URL %q: want http:// or https:// and a host", server.Redacted())
	}
	server.Path = strings.TrimRight(server.Path, "/")
	server.RawQuery, server.Fragment = "", ""
	domain := strings.Trim(strings.ToLower(strings.TrimSpace(cfg.Domain)), ".")
	if domain == "" {
		domain = strings.ToLower(server.Hostname())
	}
	if err := checkDomain(domain); err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The environment's proxy is usually ARTEX's own recording proxy, which would
	// store the secret key and the token as target traffic.
	transport.Proxy = nil
	// On a reused connection net/http quietly repeats a GET that got no answer.
	// The server has dropped the callbacks by then, so the repeat finds none.
	transport.DisableKeepAlives = true
	// A redirect would resend the secret key, and the registration, to
	// wherever the response pointed. There is no Timeout, which would also
	// cut off a long poll reply; each request sets its own limit.
	httpClient := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c := &Client{server: server, domain: domain, token: cfg.Token, http: httpClient, sessionPath: cfg.SessionPath}

	sess, err := loadOrCreateSession(cfg.SessionPath, server.String())
	if err != nil {
		return nil, err
	}
	if err := c.useSession(sess); err != nil {
		if cfg.SessionPath != "" {
			return nil, fmt.Errorf("%w; delete %s to start a new session", err, cfg.SessionPath)
		}
		return nil, err
	}
	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	if err := c.Register(startCtx); err != nil {
		// A refused token is a configuration error, so fail fast. An
		// unreachable server must not hold up serve: NewSubdomain's caller and
		// the next fetch register first. The error is redacted (no token, no
		// secret) by do and statusError.
		if errors.Is(err, ErrTokenRefused) {
			return nil, err
		}
		slog.Warn("could not register with the interactsh server at startup; oob_url and oob_interactions try again", "server", server.Redacted(), "err", err)
	}
	return c, nil
}

// checkDomain refuses a domain no correlation label can be put in front of, so
// a server reached by address without ARTEX_OOB_DOMAIN does not hand out names
// that never resolve.
func checkDomain(domain string) error {
	if net.ParseIP(domain) != nil {
		return fmt.Errorf("the out-of-band domain %q is an IP address, and no subdomain of one resolves; set ARTEX_OOB_DOMAIN to the domain the interactsh server serves", domain)
	}
	bad := len(domain)+SubdomainLength+1 > 253
	for label := range strings.SplitSeq(domain, ".") {
		bad = bad || label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != ""
	}
	if bad {
		return fmt.Errorf("the out-of-band domain %q is not a domain name; set ARTEX_OOB_DOMAIN to the domain the interactsh server serves", domain)
	}
	return nil
}

// statusError is a reply other than 200 from the server.
type statusError struct {
	op     string
	status int
	text   string
	body   string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("interactsh %s: %s: %s", e.op, e.text, e.body)
}

// Domain is the domain callbacks are sent to.
func (c *Client) Domain() string { return c.domain }

// ServerHost is the interactsh server's host, without any port, for checking
// it against the known public servers.
func (c *Client) ServerHost() string { return c.server.Hostname() }

// NewSubdomain returns a fresh 33-character correlation label. A name under
// it, such as label.Domain(), reaches the server, which keeps the callback for
// this client only while it is registered: see Register.
func (c *Client) NewSubdomain() (string, error) {
	nonce, err := randomString(nonceAlphabet, nonceLength)
	if err != nil {
		return "", err
	}
	return c.correlationID + nonce, nil
}

// PollResult is what one poll brought. Unread counts the callbacks the server
// handed over that are not in Items, because they are too large or too many to
// keep or cannot be opened.
type PollResult struct {
	Items  []tools.OOBInteraction
	Unread int
}

// Poll fetches and opens the callbacks the server has queued for this client,
// which the server then drops. It gives up when the server sends nothing for
// pollStall.
func (c *Client) Poll(ctx context.Context) (PollResult, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(pollStall, func() { cancel(errPollStalled) })
	defer stall.Stop()

	q := url.Values{"id": {c.correlationID}, "secret": {c.secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("poll")+"?"+q.Encode(), nil)
	if err != nil {
		return PollResult{}, err
	}
	resp, err := c.do(req)
	if err != nil {
		if errors.Is(err, errUnanswered) {
			return PollResult{}, fmt.Errorf("%w: %w", ErrReplyLost, stalled(ctx, err))
		}
		return PollResult{}, stalled(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest {
		c.setDoubt()
		return PollResult{}, fmt.Errorf("%w: %s", ErrNotRegistered, c.errorBody(resp.Body))
	}
	if resp.StatusCode != http.StatusOK {
		err := error(&statusError{op: "poll", status: resp.StatusCode, text: resp.Status, body: c.errorBody(resp.Body)})
		if resp.StatusCode >= http.StatusInternalServerError {
			// A proxy in front that gave up on a server which had answered.
			err = fmt.Errorf("%w: %w", ErrReplyLost, err)
		}
		return PollResult{}, err
	}
	reply, err := decodePoll(&progressReader{r: resp.Body, progress: func() { stall.Reset(pollStall) }})
	if err != nil {
		return PollResult{}, fmt.Errorf("%w: %w", ErrReplyLost, stalled(ctx, err))
	}
	out := PollResult{Unread: reply.skipped}
	if reply.skipped > 0 {
		slog.Warn("skipped interactsh callbacks too large or too many to keep; the rest were kept", "skipped", reply.skipped)
	}
	if len(reply.items) == 0 {
		return out, nil
	}
	key, err := c.decryptKey(reply.aesKey)
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrReplyLost, err)
	}
	out.Items = make([]tools.OOBInteraction, 0, len(reply.items))
	for i, item := range reply.items {
		reply.items[i] = "" // the sealed copy is garbage once opened
		plain, err := decryptItem(key, item)
		if err != nil {
			slog.Warn("skipping an interactsh callback that could not be decrypted", "err", err)
			out.Unread++
			continue
		}
		var w wireInteraction
		if err := json.Unmarshal(plain, &w); err != nil {
			slog.Warn("skipping an interactsh callback that is not valid JSON", "err", err)
			out.Unread++
			continue
		}
		out.Items = append(out.Items, toInteraction(w, c.domain))
	}
	return out, nil
}

// stalled names the stall as the reason when that is what canceled ctx.
func stalled(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), errPollStalled) {
		return fmt.Errorf("%w for %s", errPollStalled, pollStall)
	}
	return err
}

// progressReader calls progress whenever a read brings something.
type progressReader struct {
	r        io.Reader
	progress func()
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.progress()
	}
	return n, err
}

// Register makes sure the server knows this client, and is safe to repeat: the
// server refuses a correlation id it already holds, which is how it says it
// still has this one. A server that takes the id anew after having held it has
// lost its state; see Losses.
func (c *Client) Register(ctx context.Context) error {
	c.mu.Lock()
	_, _ = c.refresh()
	known := c.session.Registered
	c.mu.Unlock()

	err := c.register(ctx)
	var se *statusError
	refused := errors.As(err, &se)
	held := refused && se.status == http.StatusBadRequest && strings.Contains(se.body, "already exists")
	if err != nil && !held {
		if errors.Is(err, errUnanswered) || (refused && se.status >= http.StatusInternalServerError) {
			c.setDoubt()
		}
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	ours, _ := c.refresh()
	lost := known && (!held || c.session.Doubt)
	c.session.Doubt = false
	if !lost && c.session.Registered {
		return nil
	}
	c.session.Registered = true
	if lost {
		c.session.LostAt = time.Now()
		slog.Warn("the interactsh server lost this client's registration, or may have; it is registered again, but callbacks sent before now may be lost", "server", c.server.Redacted())
	}
	if ours {
		c.save()
	}
	return nil
}

// save notes the registration's state in the session file. c.mu must be held,
// and refresh must have said the file is this session's.
func (c *Client) save() {
	err := writeSession(c.sessionPath, c.session, true)
	c.unsaved = err != nil
	if err != nil {
		slog.Warn("could not note the interactsh registration or lost callbacks in the session file", "err", err)
	}
}

func (c *Client) setDoubt() {
	c.mu.Lock()
	defer c.mu.Unlock()
	ours, _ := c.refresh()
	if !c.session.Registered || c.session.Doubt {
		return // nothing to lose yet, or already noted
	}
	c.session.Doubt = true
	if ours {
		c.save()
	}
}

// refresh takes over what another serve on this data directory noted in the
// session file since. ours says whether the file holds this session, and behind
// whether it lacks a loss noted here: two serves that write it at the same moment
// can overwrite each other. c.mu must be held.
func (c *Client) refresh() (ours, behind bool) {
	if c.sessionPath == "" {
		return false, false
	}
	var s session
	raw, err := os.ReadFile(c.sessionPath)
	if err != nil || json.Unmarshal(raw, &s) != nil || s.CorrelationID != c.correlationID {
		return false, false
	}
	c.session.Registered = c.session.Registered || s.Registered
	c.session.Doubt = s.Doubt || (c.unsaved && c.session.Doubt)
	c.session.LostAt = later(c.session.LostAt, s.LostAt)
	c.session.Unstored = max(c.session.Unstored, s.Unstored)
	c.session.UnstoredAt = later(c.session.UnstoredAt, s.UnstoredAt)
	c.session.RepliesLost = max(c.session.RepliesLost, s.RepliesLost)
	c.session.ReplyLostAt = later(c.session.ReplyLostAt, s.ReplyLostAt)
	return true, s.LostAt.Before(c.session.LostAt) ||
		s.Unstored < c.session.Unstored || s.UnstoredAt.Before(c.session.UnstoredAt) ||
		s.RepliesLost < c.session.RepliesLost || s.ReplyLostAt.Before(c.session.ReplyLostAt)
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Losses is what may be lost of the callbacks sent to this client's names, as
// noted by this client or another run on the same session file.
func (c *Client) Losses() tools.OOBLosses {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ours, behind := c.refresh(); ours && behind {
		c.save()
	}
	return c.session.losses()
}

// NoteLosses adds callbacks that could not be kept and replies that did not
// arrive whole to Losses, as of now.
func (c *Client) NoteLosses(unstored, replies int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ours, _ := c.refresh()
	if unstored > 0 {
		c.session.Unstored += unstored
		c.session.UnstoredAt = time.Now()
	}
	if replies > 0 {
		c.session.RepliesLost += replies
		c.session.ReplyLostAt = time.Now()
	}
	if ours {
		c.save()
	}
}

// Close deregisters an in-memory session. A session kept in SessionPath stays
// registered, so callbacks keep queueing on the server until the next run
// fetches them.
func (c *Client) Close(ctx context.Context) error {
	if c.sessionPath != "" {
		return nil
	}
	return c.post(ctx, "deregister", map[string]string{"correlation-id": c.correlationID, "secret-key": c.secret})
}

func (c *Client) register(ctx context.Context) error {
	der, err := x509.MarshalPKIXPublicKey(&c.key.PublicKey)
	if err != nil {
		return err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})
	return c.post(ctx, "register", map[string]string{
		"public-key":     base64.StdEncoding.EncodeToString(pub),
		"secret-key":     c.secret,
		"correlation-id": c.correlationID,
	})
}

func (c *Client) post(ctx context.Context, path string, payload any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &statusError{op: path, status: resp.StatusCode, text: resp.Status, body: c.errorBody(resp.Body)}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
	return nil
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) { sent.Store(info.Err == nil) },
	}))
	resp, err := c.http.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			// The poll URL carries the secret key.
			err = fmt.Errorf("interactsh %s %s: %w", req.Method, c.server.Redacted(), uerr.Err)
		}
		if sent.Load() {
			err = fmt.Errorf("%w: %w", errUnanswered, err)
		}
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		defer resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", ErrTokenRefused, resp.Status)
	}
	return resp, nil
}

func (c *Client) endpoint(path string) string {
	u := *c.server
	u.Path += "/" + path
	return u.String()
}

func (c *Client) useSession(s session) error {
	block, _ := pem.Decode([]byte(s.PrivateKey))
	if block == nil {
		return errors.New("interactsh session: private key is not PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("interactsh session: %w", err)
	}
	if !validCorrelationID(s.CorrelationID) {
		return fmt.Errorf("interactsh session: correlation id %q is not an xid", s.CorrelationID)
	}
	if s.SecretKey == "" {
		return errors.New("interactsh session: secret key is empty")
	}
	c.key, c.correlationID, c.secret, c.session = key, s.CorrelationID, s.SecretKey, s
	return nil
}

func (c *Client) decryptKey(encoded string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("interactsh poll: aes_key: %w", err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, c.key, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("interactsh poll: aes_key: %w", err)
	}
	if _, err := aes.NewCipher(key); err != nil {
		return nil, fmt.Errorf("interactsh poll: aes_key: %w", err)
	}
	return key, nil
}

// decryptItem opens one callback: AES in CTR mode, the IV first. CTR is
// interactsh's wire format since v1.3.0 (it used CFB before), not a choice
// made here. The server makes the key when the client registers, and seals it
// to the client's RSA key in every reply.
func decryptItem(key []byte, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) < aes.BlockSize {
		return nil, errors.New("ciphertext shorter than one block")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv, data := raw[:aes.BlockSize], raw[aes.BlockSize:]
	cipher.NewCTR(block, iv).XORKeyStream(data, data)
	return data, nil
}

// errSessionUnreadable is a session file that is not valid JSON.
var errSessionUnreadable = errors.New("interactsh session file is unreadable")

// loadOrCreateSession reads the session at path when it was made for server,
// and otherwise makes a new one and, when path is set, writes it there
// owner-only.
func loadOrCreateSession(path, server string) (s session, err error) {
	replace := false
	if path != "" {
		raw, err := os.ReadFile(path)
		switch {
		case err == nil:
			if err := json.Unmarshal(raw, &s); err != nil {
				return s, fmt.Errorf("%w %s: %w; delete it to start a new session", errSessionUnreadable, path, err)
			}
			if s.ServerURL == server {
				return s, nil
			}
			replace = true
		case !errors.Is(err, os.ErrNotExist):
			return s, fmt.Errorf("interactsh session: %w", err)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return s, err
	}
	id, err := newCorrelationID()
	if err != nil {
		return s, err
	}
	s = session{
		ServerURL:     server,
		CorrelationID: id,
		SecretKey:     uuid.NewString(),
		PrivateKey:    string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
	}
	if path == "" {
		return s, nil
	}
	if err := writeSession(path, s, replace); err != nil {
		if !replace && errors.Is(err, os.ErrExist) {
			// Another serve on this data directory wrote one first: share it,
			// so callbacks to the names both hand out are fetched by whichever runs. On a
			// filesystem without hard links it writes the file in place, so
			// give it a moment to finish before reading it as broken.
			for range 20 {
				s, err = loadOrCreateSession(path, server)
				if !errors.Is(err, errSessionUnreadable) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			return s, err
		}
		return s, err
	}
	return s, nil
}

// writeSession writes s to path owner-only. Unless replace is set it never
// overwrites a file already there, and returns an error wrapping os.ErrExist.
func writeSession(path string, s session, replace bool) error {
	raw, err := json.MarshalIndent(s, "", "  ") //nolint:gosec // the session file is the key's owner-only home
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("interactsh session: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".oob-session-*")
	if err != nil {
		return fmt.Errorf("interactsh session: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("interactsh session: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("interactsh session: %w", err)
	}
	if replace {
		err = os.Rename(tmp.Name(), path)
	} else if err = os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		// A filesystem without hard links: create the file exclusively
		// instead. A concurrent reader may see it part-written, and
		// loadOrCreateSession waits for that.
		err = writeExclusive(path, raw)
	}
	if err != nil {
		return fmt.Errorf("interactsh session: %w", err)
	}
	return nil
}

func writeExclusive(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// correlationIDEncoding is how interactsh spells an xid: base32hex,
// lowercase, unpadded.
var correlationIDEncoding = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

// newCorrelationID returns 12 random bytes spelled as an xid, whose last
// character's spare bits are zero, which interactsh checks. A random string
// of the same alphabet would fail that check most of the time.
func newCorrelationID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return correlationIDEncoding.EncodeToString(b), nil
}

func validCorrelationID(s string) bool {
	if len(s) != correlationIDLength {
		return false
	}
	b, err := correlationIDEncoding.DecodeString(s)
	return err == nil && len(b) == 12 && correlationIDEncoding.EncodeToString(b) == s
}

// validSubdomain reports whether s could be a label NewSubdomain returned, for
// this client or another.
func validSubdomain(s string) bool {
	return len(s) == SubdomainLength && validCorrelationID(s[:correlationIDLength]) &&
		strings.Trim(s[correlationIDLength:], nonceAlphabet) == ""
}

func randomString(alphabet string, n int) (string, error) {
	max := big.NewInt(int64(len(alphabet)))
	b := make([]byte, n)
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[v.Int64()]
	}
	return string(b), nil
}

// errorBody is the start of a reply the server refused with, without the
// secret key or the auth token, which a proxy in front of the server may echo
// back (the token travels in the Authorization header).
func (c *Client) errorBody(r io.Reader) string {
	extra := max(len(c.secret), len(c.token))
	raw, _ := io.ReadAll(io.LimitReader(r, int64(maxErrorBody+extra)))
	text := strings.ReplaceAll(string(raw), c.secret, "[secret]")
	if c.token != "" {
		text = strings.ReplaceAll(text, c.token, "[token]")
	}
	if len(raw) == maxErrorBody+extra {
		// The end may hold the start of an echo that was cut off.
		text = text[:max(len(text)-extra, 0)]
	}
	return strings.TrimSpace(strings.ToValidUTF8(text[:min(len(text), maxErrorBody)], "?"))
}
