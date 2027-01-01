package traffic

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Refusals are destinations the recording proxy does not relay to. Chat
// agents' commands, confined by their firewall to the proxy, DNS and the
// scope, must not reach through the proxy what the firewall keeps from them.
type Refusals struct {
	// Database is the host:port of each database server ARTEX uses, refused
	// on every address its host resolves to.
	Database []string
	// OwnPorts are this server's listen ports, refused on loopback and the
	// host's own addresses, also when the scope names them: the server's own
	// tools dial from this host and need no login where it is off.
	OwnPorts []int
	// InScope reports whether an address is in an IP or CIDR scope rule, the
	// only way a link-local or cloud metadata address is let through. Nil
	// lets none through.
	InScope func(context.Context, netip.Addr) bool
}

// Reasons a destination is refused, artex.egress.reason in the alert.
const (
	RefusedDatabase    = "database"
	RefusedOwnListener = "own_listener"
	RefusedLinkLocal   = "link_local"
)

var refusedText = map[string]string{
	RefusedDatabase:    "it is the database ARTEX uses",
	RefusedOwnListener: "it is one of this ARTEX server's own listeners",
	RefusedLinkLocal:   "it is a link-local or cloud metadata address and no IP or CIDR scope rule names it",
}

// cloudMetadata are the addresses outside the link-local ranges at which clouds
// serve instance metadata and credentials to their own machines.
var cloudMetadata = map[netip.Addr]bool{
	netip.MustParseAddr("fd00:ec2::254"):      true, // AWS
	netip.MustParseAddr("fd00:ec2::23"):       true, // AWS, EKS Pod Identity
	netip.MustParseAddr("fd20:ce::254"):       true, // Google Cloud
	netip.MustParseAddr("168.63.129.16"):      true, // Azure, WireServer
	netip.MustParseAddr("100.100.100.200"):    true, // Alibaba Cloud
	netip.MustParseAddr("192.0.0.192"):        true, // Oracle Cloud, Compute Classic
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"): true, // Oracle Cloud
	netip.MustParseAddr("fd00:a9fe:a9fe::1"):  true, // Akamai (Linode)
	netip.MustParseAddr("fd00:42::42"):        true, // Scaleway
	netip.MustParseAddr("100.80.80.80"):       true, // UCloud
}

// LinkLocalOrMetadata reports whether a, without a zone, is a link-local
// address or one at which a cloud serves instance metadata.
func LinkLocalOrMetadata(a netip.Addr) bool {
	return a.IsLinkLocalUnicast() || cloudMetadata[a]
}

var (
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	// ipv4Ends hold the IPv4 address in the last 32 bits: NAT64,
	// IPv4-compatible and IPv4-translated.
	ipv4Ends = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("::/96"), netip.MustParsePrefix("::ffff:0:0:0/96")}
)

// EmbeddedIPv4 returns the IPv4 addresses that a gateway or relay may connect
// to for the IPv6 address a. A NAT64 gateway for the local-use prefix reads the
// address in one of four places, depending on how it is set up (RFC 6052, 2.2).
func EmbeddedIPv4(a netip.Addr) (v4 []netip.Addr) {
	if !a.Is6() || a.IsLoopback() {
		return nil
	}
	var at [][4]int
	switch {
	case nat64Local.Contains(a):
		at = [][4]int{{6, 7, 9, 10}, {7, 9, 10, 11}, {9, 10, 11, 12}, {12, 13, 14, 15}}
	case sixToFour.Contains(a):
		at = [][4]int{{2, 3, 4, 5}}
	case slices.ContainsFunc(ipv4Ends, func(p netip.Prefix) bool { return p.Contains(a) }):
		at = [][4]int{{12, 13, 14, 15}}
	}
	b := a.As16()
	for _, i := range at {
		if e := netip.AddrFrom4([4]byte{b[i[0]], b[i[1]], b[i[2]], b[i[3]]}); !e.IsUnspecified() {
			v4 = append(v4, e)
		}
	}
	return v4
}

// refusalLookupTimeout bounds a name lookup the refusal check makes.
const refusalLookupTimeout = 5 * time.Second

var (
	lookupNetIP    = net.DefaultResolver.LookupNetIP
	interfaceAddrs = net.InterfaceAddrs
)

// SetRefusals sets the destinations the proxy refuses; nil refuses none.
func (t *Traffic) SetRefusals(r *Refusals) { t.refusals.Store(r) }

// refusal is why the proxy refuses host:port, empty when it does not, and the
// address that decided it. err is a failed lookup of a name.
func (t *Traffic) refusal(ctx context.Context, host string, port int) (why string, addr netip.Addr, err error) {
	r := t.refusals.Load()
	if r == nil {
		return "", netip.Addr{}, nil
	}
	addrs, err := resolveHost(ctx, host)
	if err != nil {
		return "", netip.Addr{}, err
	}
	gateway := t.anthropicConfigured(host, port)
	for _, a := range addrs {
		if why := r.refused(ctx, a, port, gateway); why != "" {
			return why, a, nil
		}
	}
	return "", netip.Addr{}, nil
}

// refused is why r refuses a:port, or an IPv4 address in a, empty when it does
// not. gateway lets a link-local address through for an Anthropic host the
// operator named.
func (r *Refusals) refused(ctx context.Context, a netip.Addr, port int, gateway bool) string {
	a = a.Unmap().WithZone("")
	for _, v4 := range EmbeddedIPv4(a) {
		if why := r.refused(ctx, v4, port, gateway); why != "" {
			return why
		}
	}
	if LinkLocalOrMetadata(a) && !gateway && (r.InScope == nil || !r.InScope(ctx, a)) {
		return RefusedLinkLocal
	}
	for _, db := range r.Database {
		host, p, err := net.SplitHostPort(db)
		if err != nil || p != strconv.Itoa(port) {
			continue
		}
		if addrs, _ := resolveHost(ctx, host); slices.ContainsFunc(addrs, func(db netip.Addr) bool { return sameServer(a, db) }) {
			return RefusedDatabase
		}
	}
	if slices.Contains(r.OwnPorts, port) && (a.IsLoopback() || OwnAddress(a)) {
		return RefusedOwnListener
	}
	return ""
}

// sameServer reports whether a connection to a reaches a server at db, on the
// same port. The unspecified address reaches the host itself, on loopback.
func sameServer(a, db netip.Addr) bool {
	switch {
	case a.IsUnspecified():
		return db.IsLoopback() || OwnAddress(db)
	case db.IsUnspecified():
		return a.IsLoopback() || OwnAddress(a)
	}
	return a == db
}

// RefusedError is a connection refused because of where it leads.
type RefusedError struct {
	Addr   netip.AddrPort
	Reason string
}

func (e *RefusedError) Error() string {
	return "refused to connect to " + e.Addr.String() + ": " + refusedText[e.Reason]
}

// Control is a net.Dialer ControlContext that refuses a connection to an
// address r refuses, checked on the address actually being connected to.
func (r *Refusals) Control(ctx context.Context, _, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("refusal check: %w", err)
	}
	if why := r.refused(ctx, ap.Addr(), int(ap.Port()), false); why != "" {
		return &RefusedError{Addr: ap, Reason: why}
	}
	return nil
}

// dialChecked dials addr for go-mitmproxy's separate client, refusing a
// refused address at connect time and raising the alert with the
// attribution Requestheaders put in the request's context.
func (t *Traffic) dialChecked(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		r := t.refusals.Load()
		if r == nil {
			return nil
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("refusal check: %w", err)
		}
		host := hostOnly(addr)
		if why := r.refused(ctx, ap.Addr(), int(ap.Port()), t.anthropicConfigured(host, int(ap.Port()))); why != "" {
			attr, _ := ctx.Value(attributionKey{}).(Attribution)
			t.alertRefused(host, int(ap.Port()), ap.Addr().Unmap(), why, attr)
			return &RefusedError{Addr: ap, Reason: why}
		}
		return nil
	}}
	return d.DialContext(ctx, network, addr)
}

// ProbeControl is Control with the refusals in force now, for the probes the
// server's tools make without the proxy. It alerts on a refusal, as the proxy
// does.
func (t *Traffic) ProbeControl(ctx context.Context, network, address string, c syscall.RawConn) error {
	r := t.refusals.Load()
	if r == nil {
		return nil
	}
	err := r.Control(ctx, network, address, c)
	var refused *RefusedError
	if errors.As(err, &refused) {
		addr := refused.Addr.Addr().Unmap()
		t.alertRefusedBy("enrichment probe", addr.String(), int(refused.Addr.Port()), addr, refused.Reason, Attribution{})
	}
	return err
}

// attributionKey carries a request's Attribution in its context to
// dialChecked.
type attributionKey struct{}

// carryAttribution puts f's attribution in its request's context, from
// which go-mitmproxy derives the context the separate client dials with.
func (t *Traffic) carryAttribution(f *mproxy.Flow) {
	if raw := f.Request.Raw(); raw != nil {
		*raw = *raw.WithContext(context.WithValue(raw.Context(), attributionKey{}, t.attributionOf(f)))
	}
}

// guardSeparateClient makes go-mitmproxy's separate client dial through
// dialChecked. That client sends the requests otherUpstream picks and those a
// rewrite sent elsewhere; it dials by name and fires no ServerConnected, so
// nothing else checks where it connects. The library exposes no dialer, so
// this reaches its unexported attacker.client, tied to the pinned
// go-mitmproxy: TestSeparateClientGuarded is the upgrade guard.
func (t *Traffic) guardSeparateClient(p *mproxy.Proxy) error {
	a := reflect.ValueOf(p).Elem().FieldByName("attacker")
	if !a.IsValid() || a.Kind() != reflect.Pointer || a.IsNil() {
		return errors.New("go-mitmproxy has no attacker to guard")
	}
	f := a.Elem().FieldByName("client")
	if !f.IsValid() || f.Type() != reflect.TypeOf((*http.Client)(nil)) || !f.CanAddr() {
		return errors.New("go-mitmproxy's attacker has no client to guard")
	}
	c := *(**http.Client)(unsafe.Pointer(f.UnsafeAddr())) //nolint:gosec // see the doc comment
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.DialContext != nil || tr.DialTLSContext != nil {
		return errors.New("go-mitmproxy's separate client has an unexpected transport")
	}
	tr.DialContext = t.dialChecked
	c.Transport = upstreamTransport{tr}
	return nil
}

// resolveHost is the addresses host names.
func resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap().WithZone("")}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, refusalLookupTimeout)
	defer cancel()
	addrs, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for i, a := range addrs {
		addrs[i] = a.Unmap().WithZone("")
	}
	return addrs, nil
}

// OwnAddress reports whether a is one of this host's addresses other than
// loopback, or the unspecified address, which reaches the host itself.
func OwnAddress(a netip.Addr) bool {
	if a.IsUnspecified() {
		return true
	}
	if a.IsLoopback() {
		return false
	}
	ifAddrs, err := interfaceAddrs()
	if err != nil {
		return false
	}
	for _, ia := range ifAddrs {
		if n, ok := ia.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// refusedMessage is what a refused client is told.
func refusedMessage(host string, port int, why string) string {
	return fmt.Sprintf("ARTEX recording proxy refused %s: %s.", net.JoinHostPort(host, strconv.Itoa(port)), refusedText[why])
}

// unresolvedMessage is what a client is told when the refusal check cannot
// resolve its destination.
func unresolvedMessage(host string, err error) string {
	return fmt.Sprintf("ARTEX recording proxy could not resolve %s: %v.", host, err)
}

// refuseRequest answers f with 403 when its destination is refused, or 502
// when it cannot be resolved, and reports whether it did.
func (t *Traffic) refuseRequest(f *mproxy.Flow) bool {
	u := f.Request.URL
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	host, port := u.Hostname(), portOf(u)
	why, addr, err := t.refusal(ctx, host, port)
	var status int
	var msg string
	switch {
	case err != nil:
		slog.Warn("recording proxy could not resolve a destination", "host", host, "err", err)
		status, msg = http.StatusBadGateway, unresolvedMessage(host, err)
	case why != "":
		t.alertRefused(host, port, addr, why, t.attributionOf(f))
		status, msg = http.StatusForbidden, refusedMessage(host, port, why)
	default:
		return false
	}
	f.Response = &mproxy.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte(msg + "\n"),
	}
	return true
}

// checkServerConn closes a connection the proxy just made to a refused
// address, which a name can resolve to between the check before the dial
// and the dial itself.
func (t *Traffic) checkServerConn(cc *mproxy.ConnContext) {
	r := t.refusals.Load()
	if r == nil || cc.ServerConn == nil || cc.ServerConn.Conn == nil {
		return
	}
	ap, err := netip.ParseAddrPort(cc.ServerConn.Conn.RemoteAddr().String())
	if err != nil {
		return
	}
	host := hostOnly(cc.ServerConn.Address)
	if why := r.refused(context.Background(), ap.Addr(), int(ap.Port()), t.anthropicConfigured(host, int(ap.Port()))); why != "" {
		_ = cc.ServerConn.Conn.Close()
		attr := Attribution{}
		if cc.ClientConn != nil {
			if v, ok := t.conns.Load(cc.ClientConn); ok {
				attr = v.(*connAttr).Attribution
			} else {
				attr.ClientAddr = clientIP(cc.ClientConn)
			}
		}
		t.alertRefused(host, int(ap.Port()), ap.Addr().Unmap(), why, attr)
	}
}

// refusedAlertEvery is how often egress.proxy_refused repeats for the same
// reason, address and attribution; refusedAlertKeys bounds the keys held.
const (
	refusedAlertEvery = time.Minute
	refusedAlertKeys  = 4096
)

// refusalLimiter holds, per reason, address and attribution, when the last
// refusal alert was written and how many refusals it has held back since.
type refusalLimiter struct {
	mu   sync.Mutex
	last map[refusalKey]*refusalCount
}

type refusalKey struct {
	why, addr, identity, client string
	trust                       string
}

type refusalCount struct {
	at   time.Time
	held int
}

// allow reports whether a refusal with key k is written now, and how many
// refusals it stands for: itself and those held back since the last one.
func (l *refusalLimiter) allow(k refusalKey, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c, ok := l.last[k]; ok && now.Sub(c.at) < refusedAlertEvery {
		c.held++
		return false, 0
	}
	if l.last == nil || len(l.last) >= refusedAlertKeys {
		for key, c := range l.last {
			if now.Sub(c.at) >= refusedAlertEvery {
				delete(l.last, key)
			}
		}
		if l.last == nil || len(l.last) >= refusedAlertKeys {
			l.last = map[refusalKey]*refusalCount{}
		}
	}
	n := 1
	if c, ok := l.last[k]; ok {
		n += c.held
	}
	l.last[k] = &refusalCount{at: now}
	return true, n
}

// alertRefused is alertRefusedBy for the recording proxy.
func (t *Traffic) alertRefused(host string, port int, addr netip.Addr, why string, attr Attribution) {
	t.alertRefusedBy("recording proxy", host, port, addr, why, attr)
}

// alertRefusedBy writes an egress.proxy_refused alert to the agent stream,
// with the client's attribution, at most once per refusedAlertEvery for the
// same reason, address and attribution; the next one counts the refusals
// held back in artex.egress.occurrences.
func (t *Traffic) alertRefusedBy(by, host string, port int, addr netip.Addr, why string, attr Attribution) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	trust := "none"
	if attr.TagValid != nil && *attr.TagValid {
		trust = "claimed"
	}
	ok, n := t.refusedAlerts.allow(refusalKey{why: why, addr: addr.String(), identity: attr.Identity, client: attr.ClientAddr, trust: trust}, time.Now())
	if !ok {
		return
	}
	slog.Warn(by+" refused an internal destination", "target", target, "address", addr, "reason", why, "identity", attr.Identity, "client", attr.ClientAddr, "occurrences", n)
	ref := t.auditor.Load()
	if ref == nil {
		return
	}
	attrs := map[string]any{
		"artex.egress.reason":      why,
		"artex.egress.action":      "refused",
		"artex.egress.occurrences": n,
	}
	attributionAttrs(attrs, attr)
	serverAttrs(attrs, host, port)
	if addr.IsValid() {
		attrs["artex.egress.address"] = addr.String()
	}
	a := audit.Alert{
		Rule:     audit.Rule{Name: "egress.proxy_refused", Description: "Recording proxy refused a destination internal to ARTEX", Category: "egress"},
		Severity: audit.AlertHigh,
		Reason:   by + " refused " + target + ": " + refusedText[why],
		NoDedup:  true,
		Attrs:    attrs,
	}
	if err := ref.e.Alert(audit.StreamAgent, a); err != nil {
		slog.Warn("could not record a proxy refusal in the audit log", "target", target, "err", err)
	}
}
