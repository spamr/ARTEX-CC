// Package nvd looks up the known vulnerabilities of a software version in the
// National Vulnerability Database. It sends NVD a product and version, or a CVE
// id, and nothing about the target or the engagement.
package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultURL = "https://services.nvd.nist.gov/rest/json/"

	// NVD allows this many requests in any 30 seconds, and refuses more.
	requestsWithoutKey = 5
	requestsWithKey    = 50

	requestTimeout = 45 * time.Second
	cacheFor       = time.Hour
	cacheEntries   = 256
	cacheCVEs      = 30000 // about 50 MB
	maxBody        = 128 << 20
)

// Client asks NVD's API, no faster than NVD allows, and remembers the answers
// for an hour. It is safe for concurrent use.
type Client struct {
	url    string
	apiKey string
	http   *http.Client

	pageSize   int // CVEs to ask for at once
	perWindow  int
	window     time.Duration
	retryDelay time.Duration

	// turn holds one lookup at a time without an API key. Lookups that share so
	// few requests would all run out of time.
	turn    chan struct{}
	maxWait time.Duration // for a turn

	mu    sync.Mutex // guards the fields below
	sent  []time.Time
	cache map[string]cached
	busy  map[string]chan struct{} // closed when the fetch for its key ends
}

type cached struct {
	at    time.Time
	value any
	cves  int // how many the value holds
}

// New returns a client that authenticates with apiKey, or uses NVD without one
// when it is empty. It sends nothing until the first lookup.
func New(apiKey string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The environment's proxy is usually ARTEX's own recording proxy, which would
	// store these requests as target traffic.
	transport.Proxy = nil
	c := &Client{
		url:    defaultURL,
		apiKey: strings.TrimSpace(apiKey),
		http: &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			// A redirect would take the API key to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		pageSize:  2000, // the most NVD returns
		perWindow: requestsWithoutKey,
		// Over NVD's 30 seconds, since it counts from when a request arrives.
		window:     33 * time.Second,
		retryDelay: 2 * time.Second,
		turn:       make(chan struct{}, 1),
		maxWait:    lookupTimeout,
		cache:      map[string]cached{},
		busy:       map[string]chan struct{}{},
	}
	if c.apiKey != "" {
		c.perWindow = requestsWithKey
	}
	return c
}

// waitTurn returns once another request keeps within NVD's rate limit.
func (c *Client) waitTurn(ctx context.Context) error {
	for {
		c.mu.Lock()
		now := time.Now()
		for len(c.sent) > 0 && now.Sub(c.sent[0]) >= c.window {
			c.sent = c.sent[1:]
		}
		if len(c.sent) < c.perWindow {
			c.sent = append(c.sent, now)
			c.mu.Unlock()
			return nil
		}
		free := c.sent[0].Add(c.window)
		c.mu.Unlock()
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(free) {
			return c.rateError("too many lookups are waiting")
		}
		if err := sleep(ctx, time.Until(free)); err != nil {
			return err
		}
	}
}

func (c *Client) rateError(what string) error {
	hint := "try again in 30 seconds"
	if c.apiKey == "" {
		hint += ", or have the operator set ARTEX_NVD_API_KEY, a free key that allows 50"
	}
	return fmt.Errorf("%w: NVD allows %d requests per 30 seconds and %s; %s", errRefused, c.perWindow, what, hint)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// errTransient marks a failure that a second try may not have.
var errTransient = errors.New("NVD did not answer")

// errRefused marks a request over NVD's rate limit, which others behind the same
// address use up too.
var errRefused = errors.New("rate limit")

// get asks NVD's path with params, and flags, which are parameters without a
// value, and decodes the reply into out.
func (c *Client) get(ctx context.Context, path string, params url.Values, flags []string, out any) error {
	target := c.url + path + "?" + strings.Join(append([]string{params.Encode()}, flags...), "&")
	if err := c.waitTurn(ctx); err != nil {
		return err
	}
	err := c.try(ctx, target, out)
	switch {
	case errors.Is(err, errRefused):
		c.pause()
	case errors.Is(err, errTransient):
		if sleep(ctx, c.retryDelay) != nil {
			return err
		}
	default:
		return err
	}
	if c.waitTurn(ctx) != nil {
		return err
	}
	return c.try(ctx, target, out)
}

// pause lets no request go for a whole window.
func (c *Client) pause() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = slices.Repeat([]time.Time{time.Now()}, c.perWindow)
}

func (c *Client) try(ctx context.Context, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "artex-cc")
	if c.apiKey != "" {
		req.Header.Set("apiKey", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // without the long URL
		}
		return fmt.Errorf("%w: %w", errTransient, err)
	}
	defer resp.Body.Close()
	// NVD explains a refusal in this header and leaves the body empty.
	message := resp.Header.Get("message")
	switch {
	case resp.StatusCode == http.StatusOK:
	case strings.Contains(strings.ToLower(message), "apikey"):
		return fmt.Errorf("NVD refused the API key (ARTEX_NVD_API_KEY): %s", message)
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return c.rateError("refused this one (" + resp.Status + "), perhaps because others share this address")
	case resp.StatusCode >= http.StatusInternalServerError:
		return fmt.Errorf("%w: %s %s", errTransient, resp.Status, message)
	default:
		return fmt.Errorf("NVD refused the request: %s %s", resp.Status, message)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
		return fmt.Errorf("%w in full: %w", errTransient, err)
	}
	return nil
}

// takeTurn returns once no other lookup runs. The caller must call done after its
// own.
func (c *Client) takeTurn(ctx context.Context) (done func(), err error) {
	if c.apiKey != "" {
		return func() {}, nil
	}
	t := time.NewTimer(c.maxWait)
	defer t.Stop()
	select {
	case c.turn <- struct{}{}:
		return func() { <-c.turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, c.rateError("too many lookups are waiting")
	}
}

// onlyKept is the key of a context whose lookup must not ask NVD: remember then
// fails with errNotKept for what it does not have.
type onlyKept struct{}

var errNotKept = errors.New("not looked up yet")

// inTurn runs ask when it is its turn, or at once when all it needs is kept.
func inTurn[T any](ctx context.Context, c *Client, ask func(context.Context) (T, error)) (T, error) {
	v, err := ask(context.WithValue(ctx, onlyKept{}, true))
	if !errors.Is(err, errNotKept) {
		return v, err
	}
	done, err := c.takeTurn(ctx)
	if err != nil {
		return v, err
	}
	defer done()
	return ask(ctx)
}

// remember returns the value kept for key, or gets it with fetch and keeps it.
// Callers that want the same key wait for the first one, since NVD allows so few
// requests. Failures are not kept.
func remember[T any](ctx context.Context, c *Client, key string, fetch func() (T, error)) (T, error) {
	var none T
	for {
		c.mu.Lock()
		if hit, ok := c.cache[key]; ok && time.Since(hit.at) < cacheFor {
			c.mu.Unlock()
			return hit.value.(T), nil
		}
		if ctx.Value(onlyKept{}) != nil {
			c.mu.Unlock()
			return none, errNotKept
		}
		ended, fetching := c.busy[key]
		if !fetching {
			c.busy[key] = make(chan struct{})
			c.mu.Unlock()
			break
		}
		c.mu.Unlock()
		select {
		case <-ended:
		case <-ctx.Done():
			return none, ctx.Err()
		}
	}
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		close(c.busy[key])
		delete(c.busy, key)
	}()
	v, err := fetch()
	if err != nil {
		return none, err
	}
	c.keep(key, v)
	return v, nil
}

func (c *Client) keep(key string, v any) {
	entry := cached{at: time.Now(), value: v}
	if h, ok := v.(interface{ holds() int }); ok {
		entry.cves = h.holds()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, key)
	total := entry.cves
	for _, e := range c.cache {
		total += e.cves
	}
	for len(c.cache) > 0 && (len(c.cache) >= cacheEntries || total > cacheCVEs) {
		oldest := ""
		for k, e := range c.cache {
			if oldest == "" || e.at.Before(c.cache[oldest].at) {
				oldest = k
			}
		}
		total -= c.cache[oldest].cves
		delete(c.cache, oldest)
	}
	c.cache[key] = entry
}
