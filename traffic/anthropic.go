package traffic

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/jsonl"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// DefaultAnthropicHosts are the hosts of the anthropic stream before
// ANTHROPIC_BASE_URL and ARTEX_ANTHROPIC_HOSTS add to them. Claude Code sends
// its credential to more than api.anthropic.com (OAuth on claude.ai and
// platform.claude.com, connectors on mcp-proxy.anthropic.com), so the whole
// domains are covered.
var DefaultAnthropicHosts = []string{"*.anthropic.com", "claude.ai", "*.claude.ai", "*.claude.com"}

var defaultAnthropicMatcher = newHostMatcher(DefaultAnthropicHosts)

// AnthropicHosts is the anthropic stream's host list from the environment:
// the defaults, the host of ANTHROPIC_BASE_URL, and the comma-separated
// entries of ARTEX_ANTHROPIC_HOSTS. An entry is a host, host:port, or *.domain
// for every subdomain of domain.
func AnthropicHosts(getenv func(string) string) []string {
	hosts := append([]string(nil), DefaultAnthropicHosts...)
	if u, err := url.Parse(strings.TrimSpace(getenv("ANTHROPIC_BASE_URL"))); err == nil && u.Host != "" {
		hosts = append(hosts, u.Host)
	}
	for h := range strings.SplitSeq(getenv("ARTEX_ANTHROPIC_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

type hostMatcher struct {
	hosts    map[string]bool // host, or host:port
	suffixes []string        // ".domain"
}

func newHostMatcher(entries []string) hostMatcher {
	m := hostMatcher{hosts: map[string]bool{}}
	for _, e := range entries {
		e = hostname.ASCII(strings.TrimSpace(e))
		switch {
		case e == "":
		case strings.HasPrefix(e, "*."):
			m.suffixes = append(m.suffixes, e[1:])
		default:
			if h, p, err := net.SplitHostPort(e); err == nil {
				m.hosts[net.JoinHostPort(hostname.ASCII(h), p)] = true
				continue
			}
			m.hosts[strings.Trim(e, "[]")] = true
		}
	}
	return m
}

func (m hostMatcher) match(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := hostname.ASCII(u.Hostname())
	if host == "" {
		return false
	}
	if m.hosts[host] || m.hosts[net.JoinHostPort(host, strconv.Itoa(portOf(u)))] {
		return true
	}
	// An address is no name under a domain, though its zone can end in one, and
	// neither is text that is not one name.
	if _, err := netip.ParseAddr(host); err == nil || !hostname.Plain(host) {
		return false
	}
	for _, s := range m.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// AnthropicConfig sets up the anthropic stream.
type AnthropicConfig struct {
	Hosts []string
	// Dir is the anthropic store, one JSON lines file per UTC day. It must lie
	// outside the traffic directory, where traffic_clear and the traffic_*
	// tools reach. Empty keeps no store; the audit events are still written.
	Dir string
	// Key keys artex.prompt.hmac; nil leaves the field out.
	Key []byte
	// Bodies keeps request and response bodies in the store. Off, the store
	// holds metadata and masked headers only.
	Bodies bool
	// Roots verify the Anthropic hosts' upstream certificates; nil uses the
	// system roots.
	Roots *x509.CertPool
}

type anthropicStream struct {
	match hostMatcher
	// configured matches the hosts ANTHROPIC_BASE_URL and
	// ARTEX_ANTHROPIC_HOSTS name, beyond the defaults.
	configured hostMatcher
	dir        string
	key        []byte
	bodies     bool
	roots      *x509.CertPool
	mu         sync.Mutex
}

// SetAnthropic routes the Anthropic hosts to their own stream. Until it is
// called the default hosts are still kept out of the target store, but
// nothing of them is written.
func (t *Traffic) SetAnthropic(c AnthropicConfig) error {
	var configured []string
	for _, h := range c.Hosts {
		if !slices.Contains(DefaultAnthropicHosts, h) {
			configured = append(configured, h)
		}
	}
	a := &anthropicStream{match: newHostMatcher(c.Hosts), configured: newHostMatcher(configured), key: c.Key, bodies: c.Bodies, roots: c.Roots}
	if c.Dir != "" {
		dir, err := filepath.Abs(c.Dir)
		if err != nil {
			return err
		}
		if root, err := filepath.Abs(t.dir); err == nil && pathWithin(root, dir) {
			return fmt.Errorf("anthropic store %s is inside the traffic directory", dir)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		a.dir = dir
	}
	t.anthropic.Store(a)
	return nil
}

// anthropicOwns reports whether f belongs to the anthropic stream, which the
// target store, rewrite rules, hooks and pacing never see. A CONNECT is
// matched on the authority the client sent, since admitConnect may have
// pointed its URL at the address it checked. A request inside a tunnel is
// the stream's when either its own host or the tunnel's CONNECT target is
// Anthropic: the request is sent to the CONNECT target, whatever its Host
// header names.
func (t *Traffic) anthropicOwns(f *mproxy.Flow) bool {
	if t == nil || f == nil || f.Request == nil {
		return false
	}
	u := f.Request.URL
	if raw := f.Request.Raw(); f.Request.Method == http.MethodConnect && raw != nil && raw.Host != "" {
		u = &url.URL{Host: raw.Host}
	}
	if t.anthropicMatch(u) {
		return true
	}
	if f.Request.Method == http.MethodConnect || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return false
	}
	if v, ok := t.conns.Load(f.ConnContext.ClientConn); ok {
		if c := v.(*connAttr); c.connect != "" {
			return t.anthropicMatch(&url.URL{Host: c.connect})
		}
	}
	return false
}

func (t *Traffic) anthropicMatch(u *url.URL) bool {
	if a := t.anthropic.Load(); a != nil {
		return a.match.match(u)
	}
	return defaultAnthropicMatcher.match(u)
}

// anthropicConfigured reports whether host:port is an Anthropic host that
// ANTHROPIC_BASE_URL or ARTEX_ANTHROPIC_HOSTS names, such as a gateway, which
// the proxy reaches even at a link-local address.
func (t *Traffic) anthropicConfigured(host string, port int) bool {
	a := t.anthropic.Load()
	return a != nil && a.configured.match(&url.URL{Host: net.JoinHostPort(host, strconv.Itoa(port))})
}

const maskedValue = "[masked]"

var authSchemes = map[string]bool{"bearer": true, "basic": true, "digest": true, "negotiate": true, "token": true, "aws4-hmac-sha256": true}

// credentialHeader reports whether a header carries a credential, which the
// anthropic stream masks before anything is written.
func credentialHeader(name string) bool {
	n := strings.ToLower(name)
	return credentialWord(n) || strings.HasSuffix(n, "token") || strings.HasSuffix(n, "-key")
}

// credentialWord reports whether a name in lower case has a word that is about
// credentials wherever it stands, unlike token and key.
func credentialWord(n string) bool {
	for _, s := range []string{"auth", "api-key", "apikey", "secret", "password", "credential", "cookie", "signature"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// maskHeaders copies h with every credential header value masked. An
// Authorization scheme such as Bearer is kept, since it tells an API key from
// an OAuth token without revealing either.
func maskHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		if !credentialHeader(k) {
			out[k] = append([]string(nil), vs...)
			continue
		}
		masked := make([]string, len(vs))
		for i, v := range vs {
			masked[i] = maskedValue
			if scheme, _, ok := strings.Cut(strings.TrimSpace(v), " "); ok && authSchemes[strings.ToLower(scheme)] {
				masked[i] = scheme + " " + maskedValue
			}
		}
		out[k] = masked
	}
	return out
}

type anthropicUsage struct {
	InputTokens              *int64 `json:"input_tokens"`
	OutputTokens             *int64 `json:"output_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
}

// merge takes every count u reports; message_delta counts are cumulative.
func (u *anthropicUsage) merge(o *anthropicUsage) {
	if o == nil {
		return
	}
	for _, p := range [][2]**int64{
		{&u.InputTokens, &o.InputTokens}, {&u.OutputTokens, &o.OutputTokens},
		{&u.CacheCreationInputTokens, &o.CacheCreationInputTokens}, {&u.CacheReadInputTokens, &o.CacheReadInputTokens},
	} {
		if *p[1] != nil {
			*p[0] = *p[1]
		}
	}
}

type anthropicMessage struct {
	ID          string          `json:"id"`
	Model       string          `json:"model"`
	StopReason  string          `json:"stop_reason"`
	StopDetails json.RawMessage `json:"stop_details"`
	Usage       *anthropicUsage `json:"usage"`
}

type anthropicError struct {
	Type string `json:"type"`
}

// modelResult is what an Anthropic exchange reports, from the response body
// or its event stream.
type modelResult struct {
	id, model, stopReason string
	refusalCategory       string
	usage                 anthropicUsage
	errorType             string
	firstToken            time.Time
}

func (r *modelResult) stop(reason string, details json.RawMessage) {
	if reason == "" {
		return
	}
	r.stopReason, r.refusalCategory = reason, ""
	if reason != "refusal" {
		return
	}
	var d struct {
		Category string `json:"category"`
	}
	if json.Unmarshal(details, &d) == nil {
		r.refusalCategory = d.Category
	}
}

func (r *modelResult) message(m anthropicMessage) {
	if m.ID != "" {
		r.id = m.ID
	}
	if m.Model != "" {
		r.model = m.Model
	}
	r.stop(m.StopReason, m.StopDetails)
	r.usage.merge(m.Usage)
}

func parseMessageBody(body []byte) modelResult {
	var r modelResult
	var m struct {
		anthropicMessage
		Error *anthropicError `json:"error"`
	}
	if json.Unmarshal(body, &m) == nil {
		r.message(m.anthropicMessage)
		if m.Error != nil {
			r.errorType = m.Error.Type
		}
	}
	return r
}

// sseEvent applies one event of a streamed Messages response.
func (r *modelResult) sseEvent(event, data string, at time.Time) {
	var e struct {
		Type    string           `json:"type"`
		Message anthropicMessage `json:"message"`
		Delta   struct {
			StopReason  string          `json:"stop_reason"`
			StopDetails json.RawMessage `json:"stop_details"`
		} `json:"delta"`
		Usage *anthropicUsage `json:"usage"`
		Error *anthropicError `json:"error"`
	}
	if json.Unmarshal([]byte(data), &e) != nil {
		return
	}
	if e.Type == "" {
		e.Type = event
	}
	switch e.Type {
	case "message_start":
		r.message(e.Message)
	case "content_block_delta":
		if r.firstToken.IsZero() {
			r.firstToken = at
		}
	case "message_delta":
		r.stop(e.Delta.StopReason, e.Delta.StopDetails)
		r.usage.merge(e.Usage)
	case "error":
		if e.Error != nil {
			r.errorType = e.Error.Type
		}
	}
}

// anthropicExchange is one exchange of the anthropic stream as it is written.
type anthropicExchange struct {
	start      time.Time
	method     string
	url        *url.URL
	host       string // where it was sent, which url does not say when a tunnel's request names another Host
	port       int
	reqHeader  http.Header
	reqBody    []byte
	status     int
	respHeader http.Header
	respBody   []byte
	respCut    bool // respBody is only the start of the response
	respSize   int
	transport  error
	attr       Attribution
	result     modelResult
}

func (t *Traffic) requestExchange(f *mproxy.Flow) anthropicExchange {
	x := anthropicExchange{start: f.StartTime, method: f.Request.Method, url: f.Request.URL, reqHeader: f.Request.Header, reqBody: f.Request.Body, attr: t.attributionOf(f)}
	x.host, x.port, _ = t.destination(f)
	return x
}

// recordAnthropic records an exchange the Response hook saw whole.
func (t *Traffic) recordAnthropic(f *mproxy.Flow) {
	x := t.requestExchange(f)
	x.status, x.respHeader = f.Response.StatusCode, f.Response.Header
	x.respBody, x.respSize = f.Response.Body, len(f.Response.Body)
	if dec, ok := decodeBody(x.respHeader, x.respBody, maxIndexBody); ok {
		x.respBody = dec
	}
	x.result = parseMessageBody(x.respBody)
	t.writeAnthropic(x)
}

// tapAnthropicSSE passes a streamed exchange through and records it once its
// stream ends. What the audit event needs is read from each event as it
// arrives; only the text of the events is kept, and only when bodies are.
func (t *Traffic) tapAnthropicSSE(f *mproxy.Flow, in io.Reader) io.Reader {
	x := t.requestExchange(f)
	x.status, x.respHeader = f.Response.StatusCode, f.Response.Header
	parser := newSSEParser(maxStreamBytes, t.anthropicBodies())
	add := func(events []sseEvent) {
		for _, e := range events {
			x.respSize += e.size
			x.result.sseEvent(e.event, string(e.data), e.at)
		}
	}
	tap := newSSETap(&t.recorders)
	tap.body = in
	ok := t.goRecord(f, tap, nil, func() {
		read := false
		tap.record(f.Done(), t.recorders.ending, func(p []byte) {
			read = true
			add(parser.feed(p))
		})
		if !tap.ended.Load() || !read {
			return
		}
		add(parser.finish())
		x.respBody, x.respCut = parser.raw, parser.rawCut
		t.writeAnthropic(x)
	}, func() {})
	if !ok {
		return in
	}
	return tap
}

// failAnthropic records an exchange that never got a response.
func (t *Traffic) failAnthropic(f *mproxy.Flow, err error) {
	if f.Request == nil {
		return
	}
	x := t.requestExchange(f)
	x.transport = err
	x.respSize = -1
	t.writeAnthropic(x)
}

func (t *Traffic) anthropicBodies() bool {
	a := t.anthropic.Load()
	return a != nil && a.bodies
}

func (t *Traffic) writeAnthropic(x anthropicExchange) {
	a := t.anthropic.Load()
	if a == nil {
		return
	}
	now := time.Now()
	id := audit.NewULID(now)
	ev := a.event(id, x, now)
	attributionAttrs(ev.Attrs, x.attr)
	if a.dir != "" {
		if err := a.store(id, x, ev, now); err != nil {
			slog.Error("failed to record anthropic exchange", "host", x.url.Hostname(), "err", err)
		}
	}
	t.emitAuditTo(audit.StreamAnthropic, ev)
}

// event is the artex.model_request of x: metadata only, the prompt as a keyed
// hash, no header but the user agent.
func (a *anthropicStream) event(id string, x anthropicExchange, now time.Time) audit.Event {
	attrs := map[string]any{
		"artex.exchange_id":      id,
		"gen_ai.provider.name":   "anthropic",
		"http.request.method":    x.method,
		"http.request.body.size": len(x.reqBody),
		"artex.duration_ns":      now.Sub(x.start).Nanoseconds(),
	}
	body := x.method
	if u := x.url; u != nil {
		full := redactedURL(u)
		body += " " + full
		attrs["url.full"] = full
		attrs["url.scheme"] = u.Scheme
		attrs["url.template"] = redactedPath(u.EscapedPath())
		serverAttrs(attrs, x.host, x.port)
		if x.method == http.MethodPost && strings.HasSuffix(u.Path, "/v1/messages") {
			attrs["gen_ai.operation.name"] = "chat"
		}
	}
	var req struct {
		Model    string          `json:"model"`
		System   json.RawMessage `json:"system"`
		Messages json.RawMessage `json:"messages"`
	}
	if json.Unmarshal(x.reqBody, &req) == nil {
		if req.Model != "" {
			attrs["gen_ai.request.model"] = req.Model
		}
		if a.key != nil && (len(req.Messages) > 0 || len(req.System) > 0) {
			prompt := append(append(append([]byte(nil), req.System...), 0), req.Messages...)
			attrs["artex.prompt.hmac"] = audit.HMAC(a.key, prompt)
		}
	}
	if ua := x.reqHeader.Get("User-Agent"); ua != "" {
		attrs["user_agent.original"] = ua
	}
	var ev audit.Event
	if tp := x.reqHeader.Get("Traceparent"); tp != "" {
		ev.TraceID, ev.SpanID, _ = parseTraceparent(tp)
	}
	sev := audit.SeverityInfo
	if x.transport != nil {
		attrs["error.type"] = connectErrorType(x.transport)
		body += " failed"
		sev = audit.SeverityWarn
	} else {
		attrs["http.response.status_code"] = x.status
		attrs["http.response.body.size"] = x.respSize
		body += " " + strconv.Itoa(x.status)
		if rid := x.respHeader.Get("Request-Id"); rid != "" {
			attrs["artex.anthropic.request_id"] = rid
		}
	}
	r := x.result
	switch {
	case r.errorType != "":
		attrs["error.type"] = r.errorType
		sev = audit.SeverityWarn
	case x.transport == nil && x.status >= 400:
		attrs["error.type"] = strconv.Itoa(x.status)
		sev = audit.SeverityWarn
	}
	if r.model != "" {
		attrs["gen_ai.response.model"] = r.model
		body += " " + r.model
	} else if m, ok := attrs["gen_ai.request.model"].(string); ok {
		body += " " + m
	}
	if r.id != "" {
		attrs["gen_ai.response.id"] = r.id
	}
	if r.stopReason != "" {
		attrs["gen_ai.response.finish_reasons"] = []string{r.stopReason}
	}
	if r.refusalCategory != "" {
		attrs["artex.anthropic.refusal_category"] = r.refusalCategory
	}
	if u := r.usage; u.InputTokens != nil || u.CacheReadInputTokens != nil || u.CacheCreationInputTokens != nil {
		var in int64
		for _, n := range []*int64{u.InputTokens, u.CacheReadInputTokens, u.CacheCreationInputTokens} {
			if n != nil {
				in += *n
			}
		}
		attrs["gen_ai.usage.input_tokens"] = in
	}
	for k, n := range map[string]*int64{
		"gen_ai.usage.output_tokens":               r.usage.OutputTokens,
		"gen_ai.usage.cache_read.input_tokens":     r.usage.CacheReadInputTokens,
		"gen_ai.usage.cache_creation.input_tokens": r.usage.CacheCreationInputTokens,
	} {
		if n != nil {
			attrs[k] = *n
		}
	}
	if !r.firstToken.IsZero() {
		attrs["artex.time_to_first_token_ns"] = r.firstToken.Sub(x.start).Nanoseconds()
	}
	ev.Time, ev.Severity, ev.Name, ev.Body, ev.Attrs = now, sev, audit.EventModelRequest, body, attrs
	return ev
}

// storedAnthropic is one line of the anthropic store.
type storedAnthropic struct {
	ID              string         `json:"id"`
	Time            time.Time      `json:"time"`
	TraceID         string         `json:"trace_id,omitempty"`
	SpanID          string         `json:"span_id,omitempty"`
	Attrs           map[string]any `json:"attrs"`
	RequestHeaders  http.Header    `json:"request_headers"`
	ResponseHeaders http.Header    `json:"response_headers,omitempty"`
	RequestBody     string         `json:"request_body,omitempty"`
	ResponseBody    string         `json:"response_body,omitempty"`
	// ResponseBodyTruncated marks a ResponseBody cut at maxStreamBytes.
	ResponseBodyTruncated bool `json:"response_body_truncated,omitempty"`
}

// oauthTokenEndpoint reports whether u is an Anthropic OAuth token endpoint,
// whose request and response bodies carry the authorization code, access token
// and refresh token. Those bodies are never written, even with bodies on.
func oauthTokenEndpoint(u *url.URL) bool {
	return u != nil && strings.HasSuffix(u.Path, "/oauth/token")
}

// store appends x to the day's file. Credential headers are masked here, so
// the credential never reaches disk; bodies only when configured.
func (a *anthropicStream) store(id string, x anthropicExchange, ev audit.Event, now time.Time) error {
	rec := storedAnthropic{
		ID: id, Time: now.UTC(), TraceID: ev.TraceID, SpanID: ev.SpanID, Attrs: ev.Attrs,
		RequestHeaders: maskHeaders(x.reqHeader),
	}
	if x.respHeader != nil {
		rec.ResponseHeaders = maskHeaders(x.respHeader)
	}
	if a.bodies && !oauthTokenEndpoint(x.url) {
		rec.RequestBody, rec.ResponseBody = string(x.reqBody), string(x.respBody)
		rec.ResponseBodyTruncated = x.respCut
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := jsonl.OpenAppend(filepath.Join(a.dir, now.UTC().Format(time.DateOnly)+".jsonl"), 0o600)
	if err != nil {
		return err
	}
	_, err = jsonl.Append(f, append(line, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// parseTraceparent splits a W3C traceparent into its trace and parent ids.
func parseTraceparent(v string) (traceID, spanID string, ok bool) {
	p := strings.Split(strings.TrimSpace(v), "-")
	if len(p) < 4 || len(p[0]) != 2 || p[0] == "ff" || len(p[1]) != 32 || len(p[2]) != 16 {
		return "", "", false
	}
	for _, s := range p[:3] {
		if strings.Trim(s, "0123456789abcdef") != "" {
			return "", "", false
		}
	}
	if strings.Trim(p[1], "0") == "" || strings.Trim(p[2], "0") == "" {
		return "", "", false
	}
	return p[1], p[2], true
}
