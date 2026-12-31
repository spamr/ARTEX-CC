package nvd

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// name is the part of a CPE name a lookup needs. Its fields are unescaped and
// lowercase. An empty version or update means any, and the version "-" none in
// particular.
type name struct {
	part, vendor, product, version, update string
}

// parseCPE reads a CPE name as nmap writes it (cpe:/a:vendor:product:version)
// or as NVD does (cpe:2.3:a:vendor:product:version:...).
func parseCPE(s string) (name, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	var fields []string
	if rest, ok := strings.CutPrefix(s, "cpe:/"); ok {
		for f := range strings.SplitSeq(rest, ":") {
			if u, err := url.PathUnescape(f); err == nil {
				f = u
			}
			fields = append(fields, f)
		}
	} else if rest, ok := strings.CutPrefix(s, "cpe:2.3:"); ok {
		fields = splitEscaped(rest)
	} else {
		return name{}, fmt.Errorf("%q is not a CPE name; want cpe:/a:vendor:product:version or cpe:2.3:a:vendor:product:version", s)
	}
	fields = append(fields, make([]string, 5)...)
	for i, f := range fields[:5] {
		if f == "*" || (f == "-" && i != 3) {
			fields[i] = ""
		}
	}
	// The version keeps its spaces, since setVersion splits it at one.
	n := name{part: fields[0], vendor: unspaced(fields[1]), product: unspaced(fields[2]), version: fields[3], update: unspaced(fields[4])}
	if n.part != "a" && n.part != "o" && n.part != "h" {
		return name{}, fmt.Errorf("CPE name %q: the part after cpe:/ or cpe:2.3: must be a, o or h", s)
	}
	if squash(n.vendor) == "" || squash(n.product) == "" {
		return name{}, fmt.Errorf("CPE name %q lacks a vendor or product", s)
	}
	return n, nil
}

// splitEscaped splits s at the colons that no backslash precedes, and drops the
// backslashes.
func splitEscaped(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(out, b.String())
}

// NVD refuses a request with any of these in a CPE name, escaped or not.
var refusedInCPE = regexp.MustCompile(`[^!-~]|[*?]`)

// unspaced is s as NVD's names have it, with an underscore for a space.
func unspaced(s string) string { return strings.Join(strings.Fields(s), "_") }

func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789._-", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// productCPE matches every version of n's product.
func (n name) productCPE() string {
	return "cpe:2.3:" + n.part + ":" + escape(n.vendor) + ":" + escape(n.product)
}

func (n name) versionCPE() string { return n.productCPE() + ":" + escape(n.version) }

// cpe is the whole name, as NVD's cpeName parameter wants it.
func (n name) cpe() string {
	update := "*"
	if n.update != "" {
		update = escape(n.update)
	}
	return n.versionCPE() + ":" + update + ":*:*:*:*:*:*"
}

func (n name) String() string { return n.vendor + ":" + n.product }

func (n name) sameProduct(o name) bool {
	return n.part == o.part && n.vendor == o.vendor && n.product == o.product
}

var (
	// A range or a list, which version detection reports when it cannot tell
	// more: "9.6.0 or later", "3.X - 4.X".
	versionRange = regexp.MustCompile(`(?i)\b(or|and) (later|earlier|newer|older|above|below|up)\b|\b(to|through|before|after)\b|\s-\s|^~|\+$|[<>*?,]|(^|\.)x\b|^\d+(\.\d+)+-\d+(\.\d+)+$`)
	// What only packages have in front: an epoch, "1:8.2p1-4", or the version that
	// Debian went back from, "2.4.0+really2.3.1-1".
	versionOfPackage = regexp.MustCompile(`^(\d+:)?(.*[+~]really)?`)
	// What a distribution adds behind: "-4ubuntu2.18", "-7+squeeze19", "-9.el8",
	// "-1-Debian", "-RedHat-9.11.4-26.P2.el7".
	versionPackage = regexp.MustCompile(`(-\d[^-]*([+~]|ubuntu|deb\d|\.(el|fc|amzn)\d)|(-\d[^-]*)?-(ubuntu|debian|redhat)|(-pl\d+)?-gentoo).*$`)
	// What a build adds: "5.7.33-log" is MySQL 5.7.33 with logging on. NVD's own
	// versions have none of these words.
	versionBuild = regexp.MustCompile(`([+~]|-(log|debug|fips|commercial|community|enterprise|cll|google|azure|rds)\b).*$`)
	// A prerelease among what is cut off: "~rc1-1+b1", "-fips-beta4".
	versionPrerelease = regexp.MustCompile(`(?:^|[^a-z])(rc|beta|alpha|pre)[.-]?(\d+)`)
	// A second word that makes it another version: "2012 R2", "8.0.0 RC1".
	versionQualifier = regexp.MustCompile(`^((?:rc|beta|alpha|pre|sp|update|patch|cu|u) ?\d+|r\d)\b`)
	// A version with something else behind it: "5.7.33-36", "26.1.1.Final".
	versionSuffix = regexp.MustCompile(`^(\d+(?:\.\d+)+(?:[a-z]|[-_]?p\d+)?)(?:[-_]|\.[a-z])`)
	// MariaDB announces itself as a MySQL first: "5.5.5-10.3.25-MariaDB-1", of
	// which nmap keeps "5.5.5-10.3.25".
	versionMariaDB = regexp.MustCompile(`^(?:5\.5\.5-(\d+(?:\.\d+)+)|(\d+(?:\.\d+)+)-mariadb)`)
	// NVD keeps a patch level or prerelease apart from the version: OpenSSH
	// 8.2p1 is 8.2 with update p1.
	versionUpdate = regexp.MustCompile(`^(\d+(?:\.\d+)*)[-_.]?((?:p|pre|rc|beta|alpha)\d+)$`)
	// Jetty's builds: "9.4.31.v20200723", which NVD has as update 20200723.
	versionDate  = regexp.MustCompile(`^(\d+(?:\.\d+)+)\.v(\d{8})$`)
	versionShort = regexp.MustCompile(`^\d+(\.\d+)?$`)
	// A product as an HTTP header has it: "nginx/1.18.0 (Ubuntu)".
	productHeader = regexp.MustCompile(`^([^/]+)/(v?\d.*)$`)
	distribution  = regexp.MustCompile(`(?i)ubuntu|debian|raspbian|red ?hat|centos|fedora|suse|alpine|freebsd|[+~-]deb\d|[.](el|fc|amzn)\d`)
)

// cutAt drops what follows s[:i], except for a prerelease in it: 8.3.0~rc1 is not
// 8.3.0 yet.
func cutAt(s string, i int) string {
	if m := versionPrerelease.FindStringSubmatch(s[i:]); m != nil && !versionUpdate.MatchString(s[:i]) {
		return s[:i] + m[1] + m[2]
	}
	return s[:i]
}

// setVersion takes one exact version as a scanner or a package manager reports
// it, such as "8.2p1 Ubuntu 4ubuntu0.5" or "1:8.2p1-4ubuntu0.5", and keeps the
// part its author gave it. packaged says that a distribution built it, and cut
// that something else was left out.
func (n *name) setVersion(s string) (packaged, cut bool, err error) {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	packaged = distribution.MatchString(s)
	if m := versionMariaDB.FindStringSubmatch(s); m != nil {
		s = m[1] + m[2]
	}
	if versionRange.MatchString(s) {
		return false, false, fmt.Errorf("version %q does not look like one exact version, which a lookup needs; give only the number its author gave it, such as 2.4.49", s)
	}
	qualifier := ""
	if first, rest, more := strings.Cut(s, " "); more {
		inner, about := strings.CutPrefix(rest, "(") // "2.4.49 (Unix)" loses nothing
		found := versionQualifier.FindString(inner)
		qualifier = strings.ReplaceAll(found, " ", "")
		cut = !about && found != inner
		s = strings.TrimRight(first, ";")
	}
	if at := versionOfPackage.FindStringIndex(s); at[1] > 0 {
		// What follows the last hyphen is the package's too.
		packaged = true
		s = s[at[1]:]
		if i := strings.LastIndexByte(s, '-'); i > 0 {
			s = cutAt(s, i)
		}
	}
	if at := versionPackage.FindStringIndex(s); at != nil {
		packaged = true
		s = cutAt(s, at[0])
	}
	if at := versionBuild.FindStringIndex(s); at != nil {
		cut = true
		s = cutAt(s, at[0])
	}
	if len(s) > 1 && s[0] == 'v' && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if !strings.ContainsAny(s, "0123456789") {
		return false, false, fmt.Errorf("version %q has no digits; a lookup needs one exact version, such as 2.4.49", s)
	}
	n.version, n.update = s, qualifier
	if m := versionUpdate.FindStringSubmatch(s); m != nil {
		n.version, n.update = m[1], m[2]
	}
	if m := versionDate.FindStringSubmatch(s); m != nil {
		n.version, n.update = m[1], m[2]
	}
	return packaged, cut && !packaged, nil
}

func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '+' && r != '#' && r <= 127
	})
}

// squash is s without case, spaces or most punctuation, to compare names that are
// spelled differently, such as "Node.js" and "nodejs", but not "C" and "C++".
func squash(s string) string { return strings.Join(words(s), "") }

// calls reports whether n's product is called s, with or without its vendor.
func (n name) calls(s string) bool {
	q := squash(s)
	return q == squash(n.product) || q == squash(n.vendor+n.product)
}

func containsAll(have, want []string) bool {
	set := map[string]bool{}
	for _, w := range have {
		set[w] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return len(want) > 0
}

// kinship is how a product that a CVE's author names relates to one NVD names.
type kinship int

const (
	unrelated kinship = iota
	related           // a longer name from the same vendor, such as "NGINX Plus" for nginx
	same
)

// soldAs says whether vendor and product, as a CVE's author wrote them, mean n's
// product. One that is called just like n's is accepted from any vendor, since
// authors and NVD often name different ones: curl's is "curl" to its author and
// haxx to NVD. The caller shows both, so that a wrong match can be seen.
func (n name) soldAs(vendor, product string) kinship {
	if n.vendor == "linux" && n.product == "linux_kernel" && squash(vendor) == "linux" && squash(product) == "linux" {
		return same // as the kernel's own CVEs have it
	}
	if n.calls(product) || squash(vendor) != "" && squash(vendor) == squash(n.product) && containsAll(words(n.product), words(product)) {
		return same
	}
	ours := squash(vendor) == squash(n.vendor) || containsAll(words(vendor), words(n.vendor))
	if ours && containsAll(words(product), words(n.product)) {
		return related
	}
	return unrelated
}
