package traffic

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// AuditEmitter writes events to the audit streams; *audit.Log satisfies it.
type AuditEmitter interface {
	Emit(stream audit.Stream, ev audit.Event) error
	Alert(stream audit.Stream, a audit.Alert) error
}

type auditRef struct{ e AuditEmitter }

// TunnelReasonRawBytes is artex.tunnel.reason for a tunnel the proxy copies as
// it is, since it starts with neither TLS nor a valid HTTP/1 request header.
const TunnelReasonRawBytes = "raw_bytes"

// SetAudit sends an artex.http event to the target stream for every exchange
// the proxy records, and an artex.tunnel event for every CONNECT it copies
// unrecorded. Nil stops them.
func (t *Traffic) SetAudit(e AuditEmitter) {
	if e == nil {
		t.auditor.Store(nil)
		return
	}
	t.auditor.Store(&auditRef{e})
}

func (t *Traffic) emitAudit(ev audit.Event) { t.emitAuditTo(audit.StreamTarget, ev) }

func (t *Traffic) emitAuditTo(stream audit.Stream, ev audit.Event) {
	ref := t.auditor.Load()
	if ref == nil {
		return
	}
	if err := ref.e.Emit(stream, ev); err != nil && !errors.Is(err, audit.ErrClosed) {
		slog.Warn("audit emit failed", "event", ev.Name, "err", err)
	}
}

// exchangeEvent is what an artex.http event reports of a recorded exchange.
// A size below zero is unknown and left out.
type exchangeEvent struct {
	id       string
	method   string
	url      *url.URL
	header   http.Header
	host     string // the client's Host header, "" when unknown
	reqSize  int
	status   int
	respSize int
	start    time.Time
	attr     Attribution
	egress   egressVerdict
}

// emitHTTP reports a recorded exchange. url.full is the logged form of the
// URL (redactedURL): path tokens templated, query values redacted, no
// userinfo, so the event carries no secret the exchange row does.
func (t *Traffic) emitHTTP(x exchangeEvent) {
	if t.auditor.Load() == nil {
		return
	}
	attrs := map[string]any{
		"artex.exchange_id":         x.id,
		"http.request.method":       x.method,
		"http.response.status_code": x.status,
	}
	body := x.method
	if u := x.url; u != nil {
		attrs["url.template"] = redactedPath(u.EscapedPath())
		if u.Host != "" {
			full := redactedURL(u)
			body += " " + full
			attrs["url.full"] = full
			attrs["url.scheme"] = u.Scheme
			if x.host != "" && !sameHostHeader(x.host, u) {
				attrs["artex.http.host_header"] = audit.CutHost(x.host)
			}
			if x.egress.host != "" {
				serverAttrs(attrs, x.egress.host, x.egress.port)
			} else {
				serverAttrs(attrs, u.Hostname(), portOf(u))
			}
		}
	}
	body += " " + strconv.Itoa(x.status)
	if x.reqSize >= 0 {
		attrs["http.request.body.size"] = x.reqSize
	}
	if x.respSize >= 0 {
		attrs["http.response.body.size"] = x.respSize
	}
	if ua := x.header.Get("User-Agent"); ua != "" {
		attrs["user_agent.original"] = ua
	}
	if x.status >= 400 {
		attrs["error.type"] = strconv.Itoa(x.status)
	}
	if !x.start.IsZero() {
		attrs["artex.duration_ns"] = time.Since(x.start).Nanoseconds()
	}
	attributionAttrs(attrs, x.attr)
	x.egress.addAttrs(attrs)
	t.emitAudit(audit.Event{Severity: audit.SeverityInfo, Name: audit.EventHTTP, Body: body, Attrs: attrs})
}

// sameHostHeader reports whether host is the Host header a client derives
// from u, with or without the port that u's scheme implies.
func sameHostHeader(host string, u *url.URL) bool {
	port := ":443"
	if u.Scheme == "http" || u.Scheme == "ws" {
		port = ":80"
	}
	return strings.EqualFold(strings.TrimSuffix(host, port), strings.TrimSuffix(u.Host, port))
}

// emitStreamStart reports a WebSocket or SSE exchange once it is recorded,
// with the status recordStreamStart stored and no response size, which grows
// for as long as the stream lasts.
func (t *Traffic) emitStreamStart(id string, rq requestView, rs responseView, kind string, start time.Time) {
	if t.auditor.Load() == nil {
		return
	}
	x := exchangeEvent{id: id, method: rq.method, header: rq.header, host: rq.rawHost, reqSize: len(rq.body), status: http.StatusSwitchingProtocols, respSize: -1, start: start, attr: rq.attr, egress: rq.egress}
	if kind == "sse" {
		x.status = rs.status
	}
	if rq.unavailable {
		x.reqSize = -1
	}
	if rq.url != nil {
		method, display, _ := streamDisplayURL(rq.method, rq.url, kind)
		x.method = method
		x.url, _ = url.Parse(display)
	}
	t.emitHTTP(x)
}

// tunnel is a CONNECT being copied unrecorded, reported when it ends.
type tunnel struct {
	host      string
	port      int
	start     time.Time
	attr      Attribution
	anthropic bool
	egress    egressVerdict
}

// openTunnel notes a CONNECT copied as raw bytes; its event is written when the
// client connection closes.
func (t *Traffic) openTunnel(f *mproxy.Flow) {
	if t.auditor.Load() == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	host := f.Request.URL.Hostname()
	if raw := f.Request.Raw(); raw != nil {
		host = hostOnly(raw.Host)
	}
	tn := &tunnel{host: host, port: portOf(f.Request.URL), start: f.StartTime, attr: t.attributionOf(f), anthropic: t.anthropicOwns(f)}
	if !tn.anthropic {
		tn.egress = t.egressVerdict(tn.host, tn.port)
	}
	t.tunnels.Store(f.ConnContext.ClientConn, tn)
}

func (t *Traffic) closeTunnel(cc *mproxy.ClientConn) {
	v, ok := t.tunnels.LoadAndDelete(cc)
	if !ok {
		return
	}
	tn := v.(*tunnel)
	attrs := map[string]any{
		"artex.tunnel.reason": TunnelReasonRawBytes,
		"artex.duration_ns":   time.Since(tn.start).Nanoseconds(),
	}
	serverAttrs(attrs, tn.host, tn.port)
	attributionAttrs(attrs, tn.attr)
	body := "tunneled " + net.JoinHostPort(tn.host, strconv.Itoa(tn.port)) + " unrecorded"
	stream := audit.StreamTarget
	if tn.anthropic {
		stream = audit.StreamAnthropic
	}
	tn.egress.addAttrs(attrs)
	t.emitAuditTo(stream, audit.Event{Severity: audit.SeverityInfo, Name: audit.EventTunnel, Body: body, Attrs: attrs})
}

// emitTCP reports a TCP stream the SOCKS5 listener relayed and recorded
// under id, or one whose dial failed with err. An Anthropic host's, which
// is not recorded, goes to the anthropic stream.
func (t *Traffic) emitTCP(rec RawTCPCapture, id string, anthropic bool, scope egressVerdict, err error) {
	if t.auditor.Load() == nil {
		return
	}
	attrs := map[string]any{"artex.duration_ns": rec.EndedAt.Sub(rec.StartedAt).Nanoseconds()}
	serverAttrs(attrs, rec.Host, rec.Port)
	attributionAttrs(attrs, rec.Attribution)
	target := net.JoinHostPort(rec.Host, strconv.Itoa(rec.Port))
	body := "tcp " + target
	sev := audit.SeverityInfo
	if err != nil {
		attrs["error.type"] = connectErrorType(err)
		body += " failed"
		sev = audit.SeverityWarn
	} else {
		attrs["artex.tcp.bytes_sent"] = rec.C2SBytes
		attrs["artex.tcp.bytes_received"] = rec.S2CBytes
		body += ", " + strconv.FormatInt(rec.C2SBytes, 10) + " bytes sent, " + strconv.FormatInt(rec.S2CBytes, 10) + " received"
	}
	if id != "" {
		attrs["artex.tcp.stream_id"] = id
	}
	if rec.Truncated {
		attrs["artex.tcp.truncated"] = true
	}
	scope.addAttrs(attrs)
	stream := audit.StreamTarget
	if anthropic {
		stream = audit.StreamAnthropic
	}
	t.emitAuditTo(stream, audit.Event{Severity: sev, Name: audit.EventTCP, Body: body, Attrs: attrs})
}

func serverAttrs(attrs map[string]any, host string, port int) {
	attrs["server.address"] = host
	if port > 0 {
		attrs["server.port"] = port
	}
	if d := audit.RegisteredDomain(host); d != "" {
		attrs["artex.registered_domain"] = d
	}
}

// portOf is u's port, else the default of its scheme, else 0.
func portOf(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	}
	return 0
}

func connectErrorType(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return "dns_error"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "connect_error"
	}
}
