package audit

import (
	"net"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

// RegisteredDomain is host's eTLD+1, "" for an IP address or a host that has
// none. store.RootDomain derives the same, but store imports traffic, which
// writes this on every record.
func RegisteredDomain(host string) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return d
}

// maxHost is the longest host name DNS allows.
const maxHost = 253

// CutHost is host as alerts show it: a name longer than DNS allows keeps its
// end, with the registered domain, after a "…".
func CutHost(host string) string {
	if len(host) <= maxHost {
		return host
	}
	at := len(host) - maxHost + len("…")
	for at < len(host) && !utf8.RuneStart(host[at]) {
		at++
	}
	return "…" + host[at:]
}
