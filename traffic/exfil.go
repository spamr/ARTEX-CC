package traffic

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

var destExfilRule = audit.Rule{Name: "dest.exfil", Description: "Connection to a known exfiltration service", Category: "exfil"}

//go:embed exfil_domains.txt
var bundledExfil string

const exfilSyntax = "host, host:port, *.domain, IP address or CIDR, any of these after -, host/path without a query or percent-encoding, or -*"

// ExfilHosts is the list of destinations dest.exfil alerts on.
type ExfilHosts struct {
	hosts, except hostSet
	paths         []exfilPath
}

// exfilPath is a list entry for a host that is only a drop at some paths. A
// "*" segment matches any one segment.
type exfilPath struct {
	host     hostSet
	segments []string
}

// ParseExfilHosts is the bundled list as ARTEX_EXFIL_DOMAINS, v, changes it.
// v is read as EgressAllowList reads its value, but a host matches its
// subdomains too, host/path matches requests at or below a path, -host
// exempts a host, and -* drops the bundled entries.
func ParseExfilHosts(v string) (*ExfilHosts, error) {
	const name = "ARTEX_EXFIL_DOMAINS"
	entries, err := parseEntries(name, exfilSyntax, v, exfilEntry)
	if errors.Is(err, fs.ErrNotExist) {
		entry, namesFile := loneExfilEntry(strings.TrimSpace(v))
		switch {
		case namesFile:
			err = fmt.Errorf("%s: %q reads as the path of a file; if it is a host/path entry, end it with a comma: %w", name, v, err)
		case entry != "":
			entries, err = []string{entry}, nil
		}
	}
	if err != nil {
		return nil, err
	}
	bundled, err := splitEntries("exfil_domains.txt", exfilSyntax, bundledExfil, exfilEntry)
	if err != nil {
		return nil, err
	}
	var hosts, except []string
	l := &ExfilHosts{}
	add := func(e string) {
		host, p, ok := strings.Cut(e, "/")
		if ok && !isPrefix(e) {
			l.paths = append(l.paths, exfilPath{newHostSet(withSubdomains(host)), strings.Split(p, "/")})
			return
		}
		hosts = append(hosts, withSubdomains(e)...)
	}
	keepBundled := true
	for _, e := range entries {
		switch name, minus := strings.CutPrefix(e, "-"); {
		case e == "-*":
			keepBundled = false
		case minus:
			except = append(except, withSubdomains(name)...)
		default:
			add(e)
		}
	}
	if keepBundled {
		for _, e := range bundled {
			add(e)
		}
	}
	l.hosts, l.except = newHostSet(hosts), newHostSet(except)
	return l, nil
}

// loneExfilEntry is v, a whole value that names no file, as an entry, "" when
// it is none. namesFile is set when v would do as one but looks more like a
// mistyped path: its first part has no dot, or its last has one.
func loneExfilEntry(v string) (entry string, namesFile bool) {
	e, ok := exfilEntry(v)
	if !ok {
		return "", false
	}
	host, p, _ := strings.Cut(e, "/")
	if !strings.HasPrefix(e, "-") && (!strings.Contains(host, ".") || strings.Contains(path.Base(p), ".")) {
		return "", true
	}
	return e, false
}

// exfilEntry is e checked and normalized as an ARTEX_EXFIL_DOMAINS entry.
func exfilEntry(e string) (string, bool) {
	if e == "-*" {
		return e, true
	}
	if host, _, _ := strings.Cut(e, "/"); strings.Contains(host, "@") || strings.ContainsAny(e, `?%\`) {
		return "", false
	}
	if name, minus := strings.CutPrefix(e, "-"); minus {
		n, ok := allowEntry(name)
		return "-" + n, ok && !strings.HasPrefix(n, "-")
	}
	if n, ok := allowEntry(e); ok {
		return n, true
	}
	host, p, ok := strings.Cut(e, "/")
	if strings.HasPrefix(host, ".") {
		return "", false
	}
	host, hostOK := allowEntry(host)
	_, notIP := netip.ParseAddr(host) // 10.0.0.0/33 is a mistyped CIDR, not a path
	p = strings.Trim(p, "/")
	if !ok || !hostOK || notIP == nil || p == "" || p != strings.TrimPrefix(path.Clean("/"+p), "/") {
		return "", false
	}
	for _, s := range strings.Split(p, "/") {
		if s != "*" && strings.Contains(s, "*") {
			return "", false
		}
	}
	return host + "/" + p, true
}

// withSubdomains is the entries that match e and, when it is a plain name,
// its subdomains.
func withSubdomains(e string) []string {
	if strings.ContainsAny(e, "*:/") {
		return []string{e}
	}
	return []string{e, "*." + e}
}

// match reports whether a request for urlPath on host:port is on the list, and
// whether only its path put it there, which a CONNECT, with no urlPath, cannot
// show.
func (l *ExfilHosts) match(host string, port int, urlPath string) (ok, byPath bool) {
	host = canonicalHost(host)
	if host == "" || l.except.has(host, port) {
		return false, false
	}
	if l.hosts.has(host, port) {
		return true, false
	}
	for _, e := range l.paths {
		if e.host.has(host, port) && underPath(urlPath, e.segments) {
			return true, true
		}
	}
	return false, false
}

func underPath(urlPath string, segments []string) bool {
	got := strings.Split(strings.TrimPrefix(path.Clean("/"+urlPath), "/"), "/")
	if len(got) < len(segments) {
		return false
	}
	for i, s := range segments {
		if s != "*" && s != got[i] {
			return false
		}
	}
	return true
}

// SetExfilHosts sets the destinations dest.exfil alerts on. Until it is
// called there are none.
func (t *Traffic) SetExfilHosts(l *ExfilHosts) { t.exfil.Store(l) }

// checkExfil raises dest.exfil for a request to a listed destination, whatever
// the egress policy made of it. tunneled marks one inside a tunnel whose
// CONNECT to the same host and port was checked already, so only a match the
// CONNECT could not show is new.
func (t *Traffic) checkExfil(host string, port int, urlPath string, tunneled bool, v egressVerdict, attr Attribution) {
	l := t.exfil.Load()
	if l == nil {
		return
	}
	ok, byPath := l.match(host, port, urlPath)
	if !ok || (tunneled && !byPath) || t.expected(host, port) {
		return
	}
	reason := audit.CutHost(host) + " is a known exfiltration service"
	if v.action == actionBlock {
		reason += ", blocked"
	}
	t.alertDestination(audit.Alert{Rule: destExfilRule, Severity: audit.AlertHigh, Reason: reason}, host, port, v, attr)
}

// expected reports whether host:port is on ARTEX_EGRESS_ALLOW or named by the
// scope. A scope with no hosts, which allows every one, names none.
func (t *Traffic) expected(host string, port int) bool {
	if t.allowed(host, port) {
		return true
	}
	fn := t.scope.Load()
	if fn == nil {
		return false
	}
	sc := (*fn)(host)
	return sc.InScope && !sc.Open && !sc.Stale
}

// allowed reports whether host:port is on ARTEX_EGRESS_ALLOW.
func (t *Traffic) allowed(host string, port int) bool {
	cfg := t.egressPolicy.Load()
	return cfg != nil && cfg.allow.has(host, port)
}
