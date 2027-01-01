package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

var errNoLookup = errors.New("no lookup")

// InIPScope reports whether a is in a rule that names addresses: an IP or
// CIDR rule, or a domain rule whose value is an address.
func InIPScope(rules []tools.ScopeRule, a netip.Addr) bool {
	ipScope, _ := scopeTargets(context.Background(), rules, func(context.Context, string) ([]netip.Addr, error) { return nil, errNoLookup })
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(ipScope, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Reasons a domain rule's address is kept from executors, as
// artex.egress.reason in the alert.
const (
	InternalLoopback   = "loopback"
	InternalLinkLocal  = "link_local"
	InternalDatabase   = "database"
	InternalMulticast  = "multicast"
	InternalOwnAddress = "own_address"
)

var internalText = map[string]string{
	InternalLoopback:   "a loopback address",
	InternalLinkLocal:  "a link-local or cloud metadata address",
	InternalDatabase:   "the database ARTEX uses",
	InternalMulticast:  "an unspecified or multicast address",
	InternalOwnAddress: "one of this host's own addresses",
}

var interfaceAddrs = net.InterfaceAddrs

// InternalDrop is an address a domain rule's name resolved to that is not
// allowed directly, because it is internal to ARTEX's host and no IP or CIDR
// rule names it.
type InternalDrop struct {
	Kind, Value, Name string
	Addr              netip.Addr
	Reason            string
}

type internalFilter struct {
	dbHosts  []string
	alert    func(InternalDrop)
	reported map[string]map[netip.Addr]bool
}

// SetInternal keeps every address internal to this host out of what domain
// rules allow directly, unless an IP or CIDR rule names it: loopback,
// link-local, cloud metadata, unspecified and multicast addresses, the
// host's own addresses, and the addresses of dbHosts, the database's hosts. The
// networks the host is on stay allowed, since a lab's targets often share
// the subnet of the VPN interface that reaches them. alert hears of
// each such address once while its name stays in the scope, up to
// maxDNSMoveReports per name.
func (s *ScopeEgress) SetInternal(dbHosts []string, alert func(InternalDrop)) {
	s.internal = &internalFilter{dbHosts: dbHosts, alert: alert}
}

// internalReason classifies addresses for one refresh: why each is
// internal, empty when it is not.
func (f *internalFilter) internalReason(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error)) func(netip.Addr) string {
	var db []netip.Addr
	for _, h := range f.dbHosts {
		if a, err := netip.ParseAddr(h); err == nil {
			db = append(db, a.Unmap().WithZone(""))
		} else if addrs, err := lookup(ctx, h); err == nil {
			for _, a := range addrs {
				db = append(db, a.Unmap().WithZone(""))
			}
		}
	}
	var own []netip.Addr
	if ifAddrs, err := interfaceAddrs(); err == nil {
		for _, ia := range ifAddrs {
			if p, err := netip.ParsePrefix(ia.String()); err == nil {
				own = append(own, p.Addr().Unmap().WithZone(""))
			}
		}
	}
	reason := func(a netip.Addr) string {
		switch {
		case a.IsLoopback():
			return InternalLoopback
		case traffic.LinkLocalOrMetadata(a):
			return InternalLinkLocal
		case a.IsUnspecified(), a.IsMulticast():
			return InternalMulticast
		case slices.Contains(db, a):
			return InternalDatabase
		case slices.Contains(own, a):
			return InternalOwnAddress
		}
		return ""
	}
	return func(a netip.Addr) string {
		for _, v4 := range traffic.EmbeddedIPv4(a) {
			if why := reason(v4); why != "" {
				return why
			}
		}
		return reason(a)
	}
}

// drop takes the internal addresses out of domains, unless ipScope holds
// them, and reports each one not reported yet.
func (f *internalFilter) drop(ctx context.Context, ipScope []netip.Prefix, domains []domainResolution, lookup func(context.Context, string) ([]netip.Addr, error)) []domainResolution {
	reason := f.internalReason(ctx, lookup)
	reported := map[string]map[netip.Addr]bool{}
	out := make([]domainResolution, len(domains))
	for i, d := range domains {
		kept := d
		kept.addrs = nil
		seen := f.reported[d.name]
		for _, a := range d.addrs {
			why := reason(a)
			if why == "" || slices.ContainsFunc(ipScope, func(p netip.Prefix) bool { return p.Contains(a) }) {
				kept.addrs = append(kept.addrs, a)
				continue
			}
			if seen == nil {
				seen = map[netip.Addr]bool{}
			}
			if !seen[a] && len(seen) < maxDNSMoveReports {
				seen[a] = true
				if f.alert != nil {
					f.alert(InternalDrop{Kind: d.kind, Value: d.value, Name: d.name, Addr: a, Reason: why})
				}
			}
		}
		if seen != nil {
			reported[d.name] = seen
		}
		out[i] = kept
	}
	f.reported = reported
	return out
}

// EgressInternalAlert reports an InternalDrop as an
// egress.scope_internal_address alert on the agent audit stream, and logs it.
func EgressInternalAlert(auditor tools.AuditEmitter) func(InternalDrop) {
	return func(d InternalDrop) {
		slog.Warn("an in-scope domain resolved to an address internal to this host; it is not allowed directly", "rule", d.Value, "name", d.Name, "address", d.Addr, "reason", d.Reason)
		if auditor == nil {
			return
		}
		body := fmt.Sprintf("in-scope %s resolves to %s, %s; not allowed directly unless an IP or CIDR rule names it", d.Name, d.Addr, internalText[d.Reason])
		a := audit.Alert{
			Rule:     audit.Rule{Name: "egress.scope_internal_address", Description: "In-scope domain resolved to an address internal to the ARTEX host", Category: "scope"},
			Severity: audit.AlertWarning,
			Reason:   body,
			Domain:   audit.RegisteredDomain(d.Name),
			NoDedup:  true,
			Attrs: map[string]any{
				"artex.scope_rule_kind": d.Kind,
				"artex.scope_rule":      d.Value,
				"server.address":        d.Name,
				"artex.egress.address":  d.Addr.String(),
				"artex.egress.reason":   d.Reason,
				"artex.egress.action":   "dropped",
			},
		}
		if err := auditor.Alert(audit.StreamAgent, a); err != nil {
			slog.Warn("could not record an internal egress address in the audit log", "name", d.Name, "err", err)
		}
	}
}
