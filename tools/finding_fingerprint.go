package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

var (
	urlPrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	// A qualifier that only cites a CWE, an OWASP Top 10 code or a severity
	// does not name a different weakness.
	referenceQualifier = regexp.MustCompile(`^(cwe\d+|(owasp)?a\d{1,2}(\d{4})?|critical|high|medium|low|info|informational)$`)
	// httpMethod is an RFC 9110 token, upper-cased as Normalized leaves it.
	httpMethod = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Z-]{1,32}$")
)

// FindingLocation is the endpoint a finding names in report_finding's own
// arguments. The fingerprint is built from these fields only, never from the
// finding's prose.
type FindingLocation struct {
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	Operation string `json:"operation,omitempty"`
}

// Normalized returns the location with the method in upper case, the
// parameter and operation in lower case, and the path reduced to its route:
// a full URL to its path, without query or fragment, with numeric, UUID
// and hex segments, long tokens that contain a digit and placeholders such
// as {userId} or :id as {id}, in lower case and without repeated leading or
// trailing slashes.
func (l FindingLocation) Normalized() FindingLocation {
	// The store writes a NUL byte as \x00, and the fingerprint has to match it.
	for _, p := range []*string{&l.Path, &l.Parameter, &l.Operation} {
		*p = strings.ReplaceAll(*p, "\x00", visibleNUL)
	}
	return FindingLocation{
		Method:    strings.ToUpper(strings.TrimSpace(l.Method)),
		Path:      normalizeFindingPath(l.Path),
		Parameter: strings.ToLower(strings.TrimSpace(l.Parameter)),
		Operation: strings.ToLower(strings.TrimSpace(l.Operation)),
	}
}

// String renders the location on one line, as in
// "GET /api/users/{id} (parameter id)", or "" when it is empty.
func (l FindingLocation) String() string {
	endpoint := strings.TrimSpace(l.Method + " " + l.Path)
	var details []string
	if l.Operation != "" {
		details = append(details, "operation "+l.Operation)
	}
	if l.Parameter != "" {
		details = append(details, "parameter "+l.Parameter)
	}
	detail := strings.Join(details, ", ")
	switch {
	case endpoint == "":
		return detail
	case detail == "":
		return endpoint
	}
	return endpoint + " (" + detail + ")"
}

func normalizeFindingPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if m := urlPrefix.FindString(p); m != "" {
		rest := p[len(m):]
		p = ""
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			p = rest[j:]
		}
	}
	p = "/" + strings.TrimLeft(p, "/")
	segs := strings.Split(traffic.TemplatePath(p), "/")
	for i, s := range segs {
		if (strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) ||
			(strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">")) ||
			(strings.HasPrefix(s, ":") && len(s) > 1) {
			segs[i] = "{id}"
		}
	}
	p = strings.ToLower(strings.Join(segs, "/"))
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		p = "/"
	}
	return p
}

// fingerprintVulnClass is NormalizeVulnClass that keeps a parenthesized
// qualifier, as in "Cross-Site Scripting (Stored)" (xss/stored), unless it
// only repeats the class, as in "Insecure Direct Object Reference (IDOR)", or
// only cites a reference or severity, as in "XSS (CWE-79)" or "XSS (High)".
func fingerprintVulnClass(s string) string {
	var inner strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth > 0:
			inner.WriteRune(r)
		}
	}
	outer, qualifier := NormalizeVulnClass(s), NormalizeVulnClass(inner.String())
	switch {
	case qualifier == "" || qualifier == outer || referenceQualifier.MatchString(qualifier):
		return outer
	case outer == "":
		return qualifier
	}
	return outer + "/" + qualifier
}

// FindingFingerprint is the key one live finding of an engagement may hold:
// a SHA-256 over the vulnclass (fingerprintVulnClass), the sorted asset ids
// and the normalized location. A finding without a vulnclass, asset ids,
// method or path has none.
func FindingFingerprint(vulnclass string, assetIDs []int64, loc FindingLocation) string {
	vc := fingerprintVulnClass(vulnclass)
	loc = loc.Normalized()
	if vc == "" || len(assetIDs) == 0 || loc.Method == "" || loc.Path == "" {
		return ""
	}
	ids := slices.Clone(assetIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	assets := make([]string, len(ids))
	for i, id := range ids {
		assets[i] = strconv.FormatInt(id, 10)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		"finding/v1", vc, strings.Join(assets, ","), loc.Method, loc.Path, loc.Parameter, loc.Operation,
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}
