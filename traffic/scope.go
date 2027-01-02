package traffic

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// EgressPolicy is what the recording proxy does with a request to a host
// outside the engagement scope (ARTEX_EGRESS_POLICY).
type EgressPolicy string

const (
	// EgressAlert lets the request through and raises a scope.out alert.
	EgressAlert EgressPolicy = "alert"
	// EgressBlock answers 403 and raises the alert.
	EgressBlock EgressPolicy = "block"
	// EgressObserve lets the request through and only marks its record.
	EgressObserve EgressPolicy = "observe"
)

// ParseEgressPolicy reads ARTEX_EGRESS_POLICY; empty is EgressAlert.
func ParseEgressPolicy(s string) (EgressPolicy, error) {
	switch p := EgressPolicy(strings.ToLower(strings.TrimSpace(s))); p {
	case "":
		return EgressAlert, nil
	case EgressAlert, EgressBlock, EgressObserve:
		return p, nil
	}
	return "", fmt.Errorf("ARTEX_EGRESS_POLICY must be alert, block or observe, not %q", s)
}

const allowSyntax = "host, host:port, *.domain, IP address or CIDR"

// EgressAllowList reads ARTEX_EGRESS_ALLOW: host, host:port, *.domain, IP
// address or CIDR entries separated by commas or white space, where #
// starts a comment, or, when the value is a single path, the entries in
// that file. Unicode names come back in their ASCII form.
func EgressAllowList(v string) ([]string, error) {
	return parseEntries("ARTEX_EGRESS_ALLOW", allowSyntax, v, allowEntry)
}

// parseEntries is the entries of v, the value of the variable name, or of the
// file v is the path of, as parse normalizes them. syntax names the forms
// parse takes, for the error.
func parseEntries(name, syntax, v string, parse func(string) (string, bool)) ([]string, error) {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, `/\`) && !strings.ContainsAny(v, ", \t\n#") && !isPrefix(v) {
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is neither a %s nor a readable file: %w", name, v, syntax, err)
		}
		v = string(b)
	}
	return splitEntries(name, syntax, v, parse)
}

func splitEntries(name, syntax, v string, parse func(string) (string, bool)) ([]string, error) {
	var entries []string
	for _, line := range strings.Split(v, "\n") {
		line, _, _ = strings.Cut(line, "#")
		for _, e := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			n, ok := parse(e)
			if !ok {
				return nil, fmt.Errorf("%s: %q is not a %s", name, e, syntax)
			}
			entries = append(entries, n)
		}
	}
	return entries, nil
}

func isPrefix(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// allowEntry is e checked and normalized as an allow-list entry.
func allowEntry(e string) (string, bool) {
	if p, err := netip.ParsePrefix(e); err == nil {
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(strings.Trim(e, "[]")); err == nil {
		return a.String(), true
	}
	host, port, err := net.SplitHostPort(e)
	if err != nil {
		host, port = e, ""
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strings.HasPrefix(host, "*.") {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(host, port), true
	}
	wild := strings.HasPrefix(host, "*.")
	name := hostname.ASCII(strings.TrimPrefix(host, "*."))
	if name == "" || strings.ContainsAny(name, "*/:[]") || strings.ContainsFunc(name, func(r rune) bool { return r > unicode.MaxASCII }) {
		return "", false
	}
	if wild {
		return "*." + name, true
	}
	if port != "" {
		return net.JoinHostPort(name, port), true
	}
	return name, true
}

// ScopeCheck is what the engagement scope makes of a host.
type ScopeCheck struct {
	InScope bool
	// Rule is the scope rule that matched, if any.
	Rule string
	// Near is a scope rule that shares the registered domain of a host that
	// is out of scope, if any.
	Near string
	// Engagement is the id of the engagement the scope is of, 0 for none.
	Engagement int64
	// Open is set when the engagement has no host scope at all, which puts
	// every host in scope except under EgressBlock, where it puts none in.
	Open bool
	// Stale is set when the scope is not the active engagement's, as while a
	// switch to another one is read: nothing is checked, except under
	// EgressBlock, where nothing is in scope.
	Stale bool
}

// ScopeFunc checks host, a name or IP address without a port, against the
// engagement scope.
type ScopeFunc func(host string) ScopeCheck

type egressConfig struct {
	policy EgressPolicy
	allow  hostSet
}

// hostSet is a set of host, host:port, *.domain, IP address and CIDR entries.
type hostSet struct {
	names hostMatcher
	nets  []netip.Prefix
}

func newHostSet(entries []string) hostSet {
	var s hostSet
	var names []string
	for _, e := range entries {
		if n, err := netip.ParsePrefix(e); err == nil {
			s.nets = append(s.nets, n)
		} else {
			names = append(names, e)
		}
	}
	s.names = newHostMatcher(names)
	return s
}

func (s hostSet) has(host string, port int) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		for _, n := range s.nets {
			if n.Contains(a.Unmap()) {
				return true
			}
		}
	}
	return s.names.match(&url.URL{Host: net.JoinHostPort(host, strconv.Itoa(port))})
}

// SetEgressPolicy sets what the proxy does with a request to a host outside
// the scope, and the hosts, as EgressAllowList returns them, it never flags.
// Until it is called the policy is EgressAlert, with no hosts allowed.
func (t *Traffic) SetEgressPolicy(p EgressPolicy, allow []string) {
	t.egressPolicy.Store(&egressConfig{policy: p, allow: newHostSet(allow)})
}

// SetScope sets the scope the proxy checks each destination against,
// replaced whole when the scope changes. Without one, nothing is checked,
// except under EgressBlock, which then blocks every host it does not allow,
// as it does when the scope is Open or Stale.
func (t *Traffic) SetScope(fn ScopeFunc) {
	if fn == nil {
		t.scope.Store(nil)
		return
	}
	t.scope.Store(&fn)
}

// artex.destination_class and artex.policy_action values.
const (
	destTarget = "target"
	destInfra  = "infra"
	destOther  = "other"

	actionObserve = "observe"
	actionFlag    = "flag"
	actionBlock   = "block"
)

// egressBlockedMessage is the body of a response the egress policy blocks,
// the same for every host, so it tells the client nothing of the scope.
const egressBlockedMessage = "blocked by egress policy: host not in scope"

var scopeOutRule = audit.Rule{Name: "scope.out", Description: "Request to a host outside the scope", Category: "scope"}

type egressVerdict struct {
	// host and port are where the request was sent, when gateRequest set
	// them; its record reports them as server.address and server.port.
	host    string
	port    int
	checked bool
	inScope bool
	rule    string
	near    string
	class   string
	// engagement is the id of the engagement whose scope was checked.
	engagement int64
	action     string
}

// egressVerdict is what the scope and the egress policy make of a request to
// host:port; unchecked when no scope is set and the policy does not block.
func (t *Traffic) egressVerdict(host string, port int) egressVerdict {
	cfg := t.egressPolicy.Load()
	if cfg == nil {
		cfg = &egressConfig{policy: EgressAlert}
	}
	if host == "" {
		if cfg.policy == EgressBlock {
			return egressVerdict{checked: true, class: destOther, action: actionBlock}
		}
		return egressVerdict{}
	}
	sc := ScopeCheck{Stale: true}
	if fn := t.scope.Load(); fn != nil {
		sc = (*fn)(host)
	}
	if sc.Stale && cfg.policy != EgressBlock {
		return egressVerdict{}
	}
	if (sc.Stale || sc.Open) && cfg.policy == EgressBlock {
		sc = ScopeCheck{}
	}
	v := egressVerdict{checked: true, inScope: sc.InScope, rule: sc.Rule, near: sc.Near, engagement: sc.Engagement, class: destTarget, action: actionObserve}
	if sc.InScope {
		return v
	}
	if cfg.allow.has(host, port) {
		v.class = destInfra
		return v
	}
	v.class = destOther
	switch cfg.policy {
	case EgressAlert:
		v.action = actionFlag
	case EgressBlock:
		v.action = actionBlock
	}
	return v
}

func (v egressVerdict) addAttrs(attrs map[string]any) {
	if !v.checked {
		return
	}
	attrs["artex.in_scope"] = v.inScope
	attrs["artex.destination_class"] = v.class
	attrs["artex.policy_action"] = v.action
	if v.rule != "" {
		attrs["artex.scope_rule"] = v.rule
	}
}

// checkEgress applies the egress policy to a CONNECT, HTTP or SOCKS5, for
// host:port that attr sent, raising scope.out for a destination the policy
// flags or blocks, domain.new for a domain the engagement had not reached and
// dest.exfil for a listed one, and returns its verdict.
func (t *Traffic) checkEgress(host string, port int, attr Attribution) egressVerdict {
	v := t.egressVerdict(host, port)
	if v.action == actionFlag || v.action == actionBlock {
		t.alertScope(host, port, v, attr)
	}
	t.checkNewDomain(host, port, v, attr)
	t.checkExfil(host, port, "", false, v, attr)
	return v
}

// egressKey carries a request's egressVerdict in its context to its record.
type egressKey struct{}

// gateRequest applies the egress policy to a request other than a CONNECT,
// on the host it is sent to, answers it with 403 when the policy blocks it
// and reports whether it did. A flag for the CONNECT target of the tunnel the
// request is in, which admitConnect alerted on, is not raised again. A
// request sent to an Anthropic host is not checked.
func (t *Traffic) gateRequest(f *mproxy.Flow) bool {
	host, port, connect := t.destination(f)
	if t.anthropicMatch(&url.URL{Host: net.JoinHostPort(host, strconv.Itoa(port))}) {
		return false
	}
	v := t.egressVerdict(host, port)
	v.host, v.port = host, port
	if raw := f.Request.Raw(); raw != nil {
		*raw = *raw.WithContext(context.WithValue(raw.Context(), egressKey{}, v))
	}
	tunneled := v.action != actionBlock && sameAuthority(connect, host, port)
	attr := t.attributionOf(f)
	if v.action == actionBlock || (v.action == actionFlag && !tunneled) {
		t.alertScope(host, port, v, attr)
	}
	t.checkNewDomain(host, port, v, attr)
	t.checkExfil(host, port, f.Request.URL.Path, tunneled, v, attr)
	if v.action != actionBlock {
		return false
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte(egressBlockedMessage + "\n"),
	}
	return true
}

// destination is the host and port f's request is sent to, and the CONNECT
// authority of the tunnel it is in, "" when it is in none. Inside an
// intercepted tunnel that is the CONNECT target, whatever the Host header
// or :authority names, except for three requests go-mitmproxy sends
// elsewhere: a WebSocket upgrade, dialed afresh to its Host header's host
// (port 443 unless it names one); and an absolute http:// URL inside a TLS
// tunnel and a plain-HTTP request naming another host, which otherUpstream
// sends over a separate client.
func (t *Traffic) destination(f *mproxy.Flow) (host string, port int, connect string) {
	u := f.Request.URL
	connect = t.tunnelConnect(f)
	if connect == "" {
		return u.Hostname(), portOf(u), ""
	}
	if wsUpgrade(f.Request.Header) {
		ws := &url.URL{Scheme: "wss", Host: u.Host}
		if raw := f.Request.Raw(); raw != nil && raw.Host != "" {
			ws.Host = raw.Host
		}
		return ws.Hostname(), portOf(ws), connect
	}
	if otherUpstream(f) {
		return u.Hostname(), portOf(u), connect
	}
	h, p, err := net.SplitHostPort(connect)
	if err != nil {
		return u.Hostname(), portOf(u), connect
	}
	n, _ := strconv.Atoi(p)
	return h, n, connect
}

// wsUpgrade reports whether h asks for a WebSocket upgrade as go-mitmproxy
// tells one, which it hands to its own WebSocket dialer.
func wsUpgrade(h http.Header) bool {
	return strings.EqualFold(h.Get("Connection"), "Upgrade") && strings.EqualFold(h.Get("Upgrade"), "websocket")
}

// egressOf is the verdict gateRequest kept for f's request.
func egressOf(f *mproxy.Flow) egressVerdict {
	if f == nil || f.Request == nil {
		return egressVerdict{}
	}
	if raw := f.Request.Raw(); raw != nil {
		v, _ := raw.Context().Value(egressKey{}).(egressVerdict)
		return v
	}
	return egressVerdict{}
}

// tunnelConnect is the CONNECT authority of the tunnel f is in, "" when it
// is in none.
func (t *Traffic) tunnelConnect(f *mproxy.Flow) string {
	if f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return ""
	}
	if v, ok := t.conns.Load(f.ConnContext.ClientConn); ok && v.(*connAttr).tunnel {
		return v.(*connAttr).connect
	}
	return ""
}

func sameAuthority(hostport, host string, port int) bool {
	h, p, err := net.SplitHostPort(hostport)
	if n, perr := strconv.Atoi(p); err != nil || perr != nil || n != port {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(host, "."))
}

// alertScope raises scope.out for a request to host:port, as a notice under a
// dedup key of its own when the host is a near miss, so that neither a near
// miss nor an unrelated host counts as a repeat of the other.
func (t *Traffic) alertScope(host string, port int, v egressVerdict, attr Attribution) {
	reason := audit.CutHost(host) + " is outside the scope"
	if host == "" {
		reason = "a destination with no host is outside the scope"
	}
	if v.action == actionBlock {
		reason += ", blocked"
	}
	a := audit.Alert{Rule: scopeOutRule, Severity: audit.AlertWarning, Reason: reason}
	if why := t.nearMiss(host, v, attr); why != "" {
		a.Severity, a.Variant = audit.AlertNotice, "near "+v.action
		a.Reason += "; " + why
	}
	t.alertDestination(a, host, port, v, attr)
}

// alertDestination writes a, about traffic to host:port, to the target stream
// with the destination, v and the client's attribution. The audit log
// deduplicates it per identity, a.Variant, or without one the policy action,
// and registered domain, or for a host without one, its hostGroup, so a busy
// host raises one record an hour with a count and the distinct hosts it stands
// for.
// It reports whether the audit log took the alert.
func (t *Traffic) alertDestination(a audit.Alert, host string, port int, v egressVerdict, attr Attribution) bool {
	ref := t.auditor.Load()
	if ref == nil {
		return false
	}
	if a.Attrs == nil {
		a.Attrs = map[string]any{}
	}
	v.addAttrs(a.Attrs)
	serverAttrs(a.Attrs, host, port)
	a.Attrs["server.address"] = audit.CutHost(host)
	attributionAttrs(a.Attrs, attr)
	a.Domain, a.Variant, a.Host = audit.RegisteredDomain(host), cmp.Or(a.Variant, v.action), canonicalHost(host)
	if a.Domain == "" && host != "" {
		a.Variant, a.CoarseVariant = a.Variant+"\x00"+hostGroup(host), a.Variant
	}
	if attr.TagValid != nil && *attr.TagValid {
		a.Identity = attr.Identity
	}
	err := ref.e.Alert(audit.StreamTarget, a)
	if err != nil && !errors.Is(err, audit.ErrClosed) {
		slog.Warn("could not write an audit alert", "rule", a.Rule.Name, "host", host, "err", err)
	}
	return err == nil
}

// canonicalHost is host as destination alerts count it among the distinct
// hosts of their key: lowercase, without a trailing dot, and an IP address in
// its canonical form.
func canonicalHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String()
	}
	return host
}

// hostGroup is what destination alerts for host, which has no registered
// domain, are deduplicated on: its /24, or /64 for IPv6, so a sweep raises
// one alert per subnet rather than per address, or a single-label name
// itself, which names one machine as a registered domain does.
func hostGroup(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	a = a.Unmap().WithZone("")
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}
