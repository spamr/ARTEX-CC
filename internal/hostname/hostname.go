// Package hostname holds the rules the scope checks share for telling a
// host name in a command from a file name.
package hostname

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ASCII is h as clients look it up and scope rules are matched: in its ASCII
// (punycode) form, lowercase, without a trailing dot, a leading "*." kept.
// Lowercasing before the conversion can give the name of another host, so
// callers pass h as they got it. A name with other characters that IDNA
// refuses comes back as it is, so it equals no ASCII name.
func ASCII(h string) string {
	h = strings.TrimSuffix(h, ".")
	name, wild := strings.CutPrefix(h, "*.")
	if a, err := idna.Lookup.ToASCII(name); err == nil {
		name = a
	} else if strings.ContainsFunc(name, notASCII) {
		return h
	}
	name = strings.ToLower(name)
	if wild {
		return "*." + name
	}
	return name
}

// Lower is h in lowercase, or its ASCII form where lowercase would name
// another host.
func Lower(h string) string {
	l := strings.ToLower(h)
	if a := ASCII(h); a != ASCII(l) && !strings.ContainsFunc(a, notASCII) {
		return a
	}
	return l
}

func notASCII(r rune) bool { return r > unicode.MaxASCII }

// Plain reports whether h is one host name or IP address and nothing else, so
// a URL built from it leads to h. It refuses an IPv6 zone, a range such as
// 10.0.0.1-20, and the number forms of IPv4 addresses, such as 127.1 and
// 0x7f000001, which some resolvers read as an address.
func Plain(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	labels := strings.Split(ASCII(h), ".")
	for _, l := range labels {
		if l == "" || strings.ContainsFunc(l, notHostRune) {
			return false
		}
	}
	last := labels[len(labels)-1]
	hex, isHex := strings.CutPrefix(last, "0x")
	return strings.Trim(last, "0123456789-") != "" && (!isHex || strings.Trim(hex, "0123456789abcdef") != "")
}

func notHostRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

// labTLDs are names outside the public suffix list that labs and internal
// networks use for hosts.
var labTLDs = []string{"test", "example", "invalid", "localhost", "local", "localdomain", "internal", "intranet", "lan", "corp", "home", "private", "htb", "thm"}

// KnownSuffix reports whether h, a lowercase dotted name, ends in a public
// suffix or a lab TLD.
func KnownSuffix(h string) bool {
	suffix, icann := publicsuffix.PublicSuffix(h)
	return icann || strings.Contains(suffix, ".") || slices.Contains(labTLDs, h[strings.LastIndexByte(h, '.')+1:])
}

var fileExts = []string{".md", ".py", ".sh", ".txt", ".rb", ".pl", ".js", ".php", ".c", ".go", ".json", ".yml", ".yaml", ".xml", ".html", ".conf", ".log", ".out", ".bak", ".zip", ".mov"}

// FileExt reports whether w has an extension files commonly have, so it is
// more likely a file name than a host, although .sh, .py, .zip and the like
// are also top-level domains.
func FileExt(w string) bool {
	return slices.Contains(fileExts, strings.ToLower(filepath.Ext(w)))
}
