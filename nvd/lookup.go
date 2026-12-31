package nvd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// lookupTimeout bounds a whole lookup, which without an API key may have to
	// wait a full 30 seconds for its turn.
	lookupTimeout = 2 * time.Minute

	maxCVEPages   = 5 // enough for the Linux kernel
	recentPages   = 2
	dictionaryMax = 10000
	// versionReleases is how many updates and editions of a version are read.
	versionReleases = 500
	maxCandidates   = 10
	maxNameLen      = 200
)

// Status says what a Result's lists mean. Only StatusMatched and StatusNone say
// anything about the version, and only they have counts.
type Status string

const (
	StatusMatched   Status = "matched"
	StatusNone      Status = "no_match_for_version"
	StatusUnlisted  Status = "version_not_listed"
	StatusNoCVEs    Status = "product_without_cves"
	StatusUnknown   Status = "product_not_found"
	StatusAmbiguous Status = "product_ambiguous"
)

// Query asks for one version of a product, named by CPE or by Product.
// Version overrides the one in CPE. Offset and Limit page both lists.
type Query struct {
	CPE, Product, Version string
	Offset, Limit         int
}

// Result is what NVD knows about one version. Total and Exploited count all of
// the version's CVEs. They are nil when NVD does not know the product, or does
// not list the version and links no CVE to it, so that neither reads as software
// without vulnerabilities. Candidates are CPE names of other products that may be
// the one that was meant.
type Result struct {
	Status      Status   `json:"status"`
	Matched     *Matched `json:"matched,omitempty"`
	Total       *int     `json:"total,omitempty"`
	Exploited   *int     `json:"known_exploited,omitempty"`
	CVEs        []CVE    `json:"cves,omitempty"`
	NotAnalyzed *Pending `json:"not_analyzed,omitempty"`
	Candidates  []string `json:"candidates,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// Matched is the product and version NVD was asked about.
type Matched struct {
	Product string `json:"product"`
	Version string `json:"version"`
	CPE     string `json:"cpe"`
}

// Pending are CVEs whose author names the product but which NVD has not linked to
// versions, so they are listed whatever the version. Those of the product itself
// come first, then those of others with its name in theirs. Since is set when
// older ones were not searched.
type Pending struct {
	Total int    `json:"total"`
	Since string `json:"searched_since,omitempty"`
	CVEs  []CVE  `json:"cves,omitempty"`

	anonymous int // CVEs that mention the name, whose author names no product
}

func (p Pending) holds() int { return len(p.CVEs) }

type page struct {
	Total           *int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE record `json:"cve"`
	} `json:"vulnerabilities"`
	Products []struct {
		CPE struct {
			Name       string `json:"cpeName"`
			Deprecated bool   `json:"deprecated"`
		} `json:"cpe"`
	} `json:"products"`

	missing int // products NVD counted but did not send
}

const productsPath = "cpes/2.0"

func (c *Client) page(ctx context.Context, path string, params url.Values, flags ...string) (*page, error) {
	var p page
	if err := c.get(ctx, path, params, flags, &p); err != nil {
		return nil, err
	}
	if p.Total == nil {
		return nil, errors.New("NVD's reply has no result count")
	}
	// A short reply would read as fewer vulnerabilities than there are.
	size, start := *p.Total, 0
	if s := params.Get("resultsPerPage"); s != "" {
		size, _ = strconv.Atoi(s)
		start, _ = strconv.Atoi(params.Get("startIndex"))
	}
	got := len(p.Vulnerabilities) + len(p.Products)
	want := max(min(*p.Total-start, size), 0)
	// NVD can count a few products that it never sends, however often it is asked.
	// Without them a product may go unnamed, but no CVE is lost.
	if path == productsPath && got < want && got >= want-want/10 {
		p.missing = want - got
		return &p, nil
	}
	if got != want || *p.Total < 0 {
		return nil, fmt.Errorf("NVD's reply is incomplete: it has %d results where %d were due", got, want)
	}
	return &p, nil
}

// search returns the parameters for one page of at most size results.
func search(by, value string, size, start int) url.Values {
	v := url.Values{by: {value}, "resultsPerPage": {strconv.Itoa(size)}}
	if start > 0 {
		v.Set("startIndex", strconv.Itoa(start))
	}
	return v
}

// renamed maps names that scanners report to the ones NVD uses now, where a
// search would find the same but use up most of the rate limit.
var renamed = map[string]string{
	"igor_sysoev:nginx": "f5:nginx", // nmap's
	"nginx:nginx":       "f5:nginx",
	"microsoft:iis":     "microsoft:internet_information_services",
}

// ErrInput is a query that names no product or version to look up.
var ErrInput = errors.New("invalid lookup")

// errPasted does not repeat what was given, as other errors do: it may hold a
// password.
var errPasted = fmt.Errorf("%w: there is a URL or a login in it, so nothing was sent; give only the software's name and version, or its cpe", ErrInput)

var (
	encodedSign = regexp.MustCompile(`(?i)%(?:25)*(40|3a|2f|5c)`)
)

// plain is s without the ways to write an @, colon or slash that hide a URL.
func plain(s string) string {
	s = encodedSign.ReplaceAllStringFunc(s, func(e string) string {
		return map[string]string{"40": "@", "3a": ":", "2f": "/", "5c": `\`}[strings.ToLower(e[len(e)-2:])]
	})
	return strings.ReplaceAll(strings.TrimSpace(s), `\`, "")
}

func pasted(s string) bool {
	s = plain(s)
	return strings.Contains(s, "//") || strings.Contains(s, "@")
}

// pastedInCPE allows the vendor and product to start with an @, as those of npm
// packages do.
func pastedInCPE(s string) bool {
	n, _ := parseCPE(s)
	scopes := 0
	for _, f := range []string{n.vendor, n.product} {
		if strings.HasPrefix(plain(f), "@") {
			scopes++
		}
	}
	s = plain(s)
	return strings.Contains(s, "//") || strings.Count(s, "@") > scopes
}

// Lookup returns the CVEs of one version of a product.
func (c *Client) Lookup(ctx context.Context, q Query) (*Result, error) {
	if pasted(q.Product) || pasted(q.Version) || pastedInCPE(q.CPE) {
		return nil, errPasted
	}
	return inTurn(ctx, c, func(ctx context.Context) (*Result, error) { return c.lookup(ctx, q) })
}

func (c *Client) lookup(ctx context.Context, q Query) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	var n name
	var err error
	if q.CPE != "" {
		if n, err = parseCPE(q.CPE); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInput, err)
		}
	} else if m := productHeader.FindStringSubmatch(strings.TrimSpace(q.Product)); m != nil {
		q.Product, q.Version = m[1], cmp.Or(q.Version, m[2])
	}
	if q.CPE != "" && q.Product != "" {
		return nil, fmt.Errorf("%w: give a cpe or a product, not both", ErrInput)
	}
	if q.CPE == "" && squash(q.Product) == "" {
		return nil, fmt.Errorf("%w: give a cpe, or a product and version", ErrInput)
	}
	if len(q.Product) > maxNameLen || len(q.CPE) > maxNameLen || len(q.Version) > maxNameLen {
		return nil, fmt.Errorf("%w: product, version and cpe can have at most %d bytes each", ErrInput, maxNameLen)
	}
	packaged, cut := false, false
	given := strings.TrimSpace(cmp.Or(q.Version, n.version))
	switch {
	case q.Version != "":
		packaged, cut, err = n.setVersion(q.Version)
	case n.version == "":
		err = errors.New("a version is needed: one exact version, such as 2.4.49")
	default:
		asGiven := n
		packaged, cut, err = n.setVersion(n.version)
		if asGiven.update != "" {
			n.update = asGiven.update
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	if refusedInCPE.MatchString(n.vendor + n.product + n.version + n.update) {
		return nil, fmt.Errorf("%w: NVD's names and versions have only ASCII characters, and no * or ?", ErrInput)
	}
	asWritten := unspaced(strings.ToLower(given))
	if q.CPE != "" && !refusedInCPE.MatchString(asWritten) {
		asGiven, _ := parseCPE(q.CPE)
		asGiven.version = asWritten
		if q.Version != "" {
			asGiven.update = ""
		}
		// NVD writes names as cpe:2.3, so one of those may be its own.
		if cut || n != asGiven && strings.Contains(strings.ToLower(q.CPE), "cpe:2.3:") {
			listed, err := c.updates(ctx, asGiven)
			if err != nil {
				return nil, err
			}
			if len(listed.names) > 0 {
				n, packaged, cut = asGiven, false, false
			}
		}
	}

	var r *Result
	if q.CPE == "" {
		r, err = c.lookupNamed(ctx, q, strings.ToLower(strings.TrimSpace(q.Product)), n, "")
	} else {
		r, err = c.lookupCPE(ctx, q, n)
	}
	if err == nil && cut && q.CPE == "" && r.Matched != nil && !refusedInCPE.MatchString(asWritten) {
		asGiven, _ := parseCPE(r.Matched.CPE)
		asGiven.version, asGiven.update = asWritten, ""
		listed, err := c.updates(ctx, asGiven)
		if err != nil {
			return nil, err
		}
		if len(listed.names) > 0 {
			return c.lookupVersion(ctx, q, asGiven, nil)
		}
	}
	if err == nil && packaged && r.Matched != nil {
		r.Warnings = append(r.Warnings, fmt.Sprintf("The version is a distribution's build of %s. Distributions fix bugs without changing that number, so some of these CVEs may be fixed in it: compare the build with the distribution's advisories.", r.Matched.Version))
	}
	if err == nil && cut {
		r.Warnings = append(r.Warnings, fmt.Sprintf("Version %q was looked up as %s, since the rest looks like what a build adds. Check that it is not a version of its own.", given, strings.TrimSpace(n.version+" "+n.update)))
	}
	return r, err
}

func (c *Client) lookupCPE(ctx context.Context, q Query, n name) (r *Result, err error) {
	if _, ok := renamed[n.String()]; ok {
		return c.lookupVersion(ctx, q, n, nil)
	}
	updates, err := c.updates(ctx, n)
	if err != nil {
		return nil, err
	}
	// Scanners and NVD disagree on vendors: nmap's mysql:mysql is oracle:mysql
	// since version 5.5, and the old name still has the CVEs of older ones.
	alike, others, gap, err := c.namesakes(ctx, n)
	if err != nil {
		return nil, err
	}
	if gap != "" {
		defer func() {
			if r != nil && !slices.Contains(r.Warnings, gap) {
				r.Warnings = append(r.Warnings, gap)
			}
		}()
	}
	if len(updates.names) > 0 {
		r, err := c.lookupVersion(ctx, q, n, nil)
		if err != nil {
			return nil, err
		}
		if r, err = c.suggest(ctx, r, n.product, n, slices.Concat(alike, others)); err != nil {
			return nil, err
		}
		if len(alike) > 0 {
			r.Candidates = candidates(alike)
			r.Warnings = append(r.Warnings, fmt.Sprintf("NVD has version %s of other products called %q too, with CVEs of their own. Look up the candidates as well.", n.version, n.product))
		}
		return r, nil
	}
	switch len(alike) {
	case 0:
	case 1:
		return c.lookupVersion(ctx, q, alike[0], nil, fmt.Sprintf("NVD's product list has no version %s of %s, but it has that version of %s, so that is what was looked up. Check that it is the same software.", n.version, n, alike[0]))
	default:
		return &Result{
			Status: StatusAmbiguous, Candidates: candidates(alike),
			Warnings: []string{fmt.Sprintf("NVD's product list has no version %s of %s, but it has that version of several other products of the same name.", n.version, n)},
		}, nil
	}
	total, err := c.productTotal(ctx, n)
	if err != nil {
		return nil, err
	}
	if total == 0 {
		return c.lookupNamed(ctx, q, n.product, n, fmt.Sprintf("NVD has no CVE for any version of %s.", n))
	}
	return c.lookupVersion(ctx, q, n, others)
}

// namesakes returns the other products that have n's version: alike are called
// like n's, and others only mention its name. gap is a warning when NVD did not
// send all products.
func (c *Client) namesakes(ctx context.Context, n name) (alike, others []name, gap string, err error) {
	found, err := c.dictionary(ctx, n.product+" "+n.version)
	if err != nil {
		return nil, nil, "", err
	}
	for _, o := range found.names {
		switch {
		case !found.has(o, n.version) || o.sameProduct(n):
		case o.calls(n.product):
			o.version, o.update = n.version, n.update
			alike = append(alike, o)
		default:
			o.version, o.update = n.version, n.update
			others = append(others, o)
		}
	}
	return alike, others, found.gap, nil
}

func candidates(names []name) []string {
	var out []string
	for _, n := range names[:min(len(names), maxCandidates)] {
		out = append(out, n.cpe())
	}
	return out
}

// lookupNamed looks up the version in want of the one product called called.
// before is a warning that says why the caller's own name was not used.
func (c *Client) lookupNamed(ctx context.Context, q Query, called string, want name, before string) (*Result, error) {
	f, err := c.findProduct(ctx, called, want)
	if err != nil {
		return nil, err
	}
	var warnings []string
	if before != "" {
		warnings = append(warnings, before)
	}
	if !f.complete {
		warnings = append(warnings, fmt.Sprintf("NVD lists too many products that mention %q to read them all, so another one may have that name. A cpe names one exactly.", called))
	}
	warnings = append(warnings, f.gaps...)
	exact := f.exact
	if have := f.having(exact); len(have) > 0 {
		exact = have
	}
	switch len(exact) {
	case 0:
		return &Result{Status: StatusUnknown, Warnings: warnings, Candidates: candidates(f.others)}, nil
	case 1:
	default:
		return &Result{Status: StatusAmbiguous, Warnings: warnings, Candidates: candidates(exact)}, nil
	}
	if before != "" {
		warnings = append(warnings, fmt.Sprintf("Used %s, which NVD calls %q too. Check that it is the same software.", exact[0], called))
	}
	r, err := c.lookupVersion(ctx, q, exact[0], f.having(f.others), warnings...)
	if err != nil {
		return nil, err
	}
	return c.suggest(ctx, r, called, exact[0], f.others)
}

// suggest adds candidates to a result for a product n that has no CVEs: list, and
// others that mention called, since the one with the CVEs may not list n's version.
func (c *Client) suggest(ctx context.Context, r *Result, called string, n name, list []name) (*Result, error) {
	if r.Status != StatusNoCVEs {
		return r, nil
	}
	found, err := c.dictionary(ctx, spaced(called))
	if err != nil {
		return nil, err
	}
	own := n
	for _, n := range found.names {
		n.version, n.update = own.version, own.update
		if len(list) < maxCandidates && !n.sameProduct(own) && !slices.Contains(list, n) {
			list = append(list, n)
		}
	}
	r.Candidates = candidates(list)
	return r, nil
}

// finding is what findProduct found. exact are the products called as asked, and
// others some that only mention it, those that have the wanted version first.
// It is not complete when a search found more than NVD returns at once.
type finding struct {
	exact, others []name
	versioned     map[name]bool // those that have the wanted version
	complete      bool
	gaps          []string // warnings about products NVD did not send
}

func (f finding) having(names []name) []name {
	var out []name
	for _, n := range names {
		if f.versioned[n] {
			out = append(out, n)
		}
	}
	return out
}

// spaced is a name as titles have it: "Microsoft-IIS" and "http_server" are found
// in none.
func spaced(s string) string { return strings.NewReplacer("-", " ", "_", " ").Replace(s) }

// findProduct searches NVD's product list for the products called called.
func (c *Client) findProduct(ctx context.Context, called string, want name) (finding, error) {
	f := finding{complete: true, versioned: map[name]bool{}}
	phrase := spaced(called)
	searches := []string{phrase + " " + want.version, phrase}
	seen := map[name]bool{}
	var rest []name // found without looking for the version
	first, _, more := strings.Cut(phrase, " ")
	if more {
		// "Apache httpd" is in no title, and "Apache 2.4.49" is.
		searches = append(searches, first+" "+want.version)
	}
	for _, words := range searches {
		found, err := c.dictionary(ctx, words)
		if err != nil {
			return f, err
		}
		f.complete = f.complete && found.complete
		if found.gap != "" {
			f.gaps = append(f.gaps, found.gap)
		}
		for _, n := range found.names {
			has := found.has(n, want.version)
			n.version, n.update = want.version, want.update
			if has {
				f.versioned[n] = true
			}
			switch {
			case seen[n]:
				continue
			case n.calls(called):
				f.exact = append(f.exact, n)
			case words == phrase:
				rest = append(rest, n)
				continue
			default:
				f.others = append(f.others, n)
			}
			seen[n] = true
		}
		if len(f.exact) > 0 {
			break
		}
	}
	for _, n := range rest {
		if !seen[n] {
			f.others = append(f.others, n)
		}
	}
	return f, nil
}

// products are what a search of NVD's product list found: the names without a
// version, and each release with one. It is not complete when there were more.
type products struct {
	names    []name
	releases map[name]bool
	complete bool
	gap      string // a warning when NVD did not send all it counted
}

func (p products) holds() int { return len(p.releases) }

func (p products) has(n name, version string) bool {
	n.version, n.update = version, ""
	return p.releases[n]
}

// dictionary returns the products whose title or name has all
// the words. Deprecated names are left out: no CVE uses them.
func (c *Client) dictionary(ctx context.Context, words string) (products, error) {
	return remember(ctx, c, "dictionary "+words, func() (products, error) {
		p, err := c.page(ctx, productsPath, search("keywordSearch", words, dictionaryMax, 0))
		if err != nil {
			return products{}, err
		}
		out := products{releases: map[name]bool{}, complete: *p.Total <= dictionaryMax}
		if p.missing > 0 {
			out.gap = fmt.Sprintf("NVD counts %d products for %q and left out %d of them, so another one may have that name. A cpe names one exactly.", *p.Total, words, p.missing)
		}
		seen := map[name]bool{}
		for _, e := range p.Products {
			n, err := parseCPE(e.CPE.Name)
			if err != nil || e.CPE.Deprecated {
				continue
			}
			n.update = ""
			out.releases[n] = true
			n.version = ""
			if !seen[n] {
				seen[n] = true
				out.names = append(out.names, n)
			}
		}
		return out, nil
	})
}

// productTotal is how many CVEs NVD has for any version of n's product.
func (c *Client) productTotal(ctx context.Context, n name) (int, error) {
	return remember(ctx, c, "product "+n.productCPE(), func() (int, error) {
		p, err := c.page(ctx, "cves/2.0", search("virtualMatchString", n.productCPE(), 1, 0), "noRejected")
		if err != nil {
			return 0, err
		}
		return *p.Total, nil
	})
}

// updates are the updates of a version that NVD's product list has, "" for none
// in particular. There are none when the list lacks the version, and more when
// not all of them were read.
type updates struct {
	names map[string]bool
	more  bool
}

func (u updates) lack(update string) bool {
	return len(u.names) == 0 || update != "" && !u.names[update] && !u.more
}

// updates returns those of n's version. A deprecated name does not count: its
// CVEs have moved to another.
func (c *Client) updates(ctx context.Context, n name) (updates, error) {
	return remember(ctx, c, "version "+n.versionCPE(), func() (updates, error) {
		p, err := c.page(ctx, productsPath, search("cpeMatchString", n.versionCPE(), versionReleases, 0))
		if err != nil {
			return updates{}, err
		}
		out := updates{map[string]bool{}, p.missing > 0 || *p.Total > len(p.Products)}
		for _, e := range p.Products {
			if o, err := parseCPE(e.CPE.Name); err == nil && !e.CPE.Deprecated {
				out.names[o.update] = true
			}
		}
		if len(out.names) == 0 && p.missing > 0 {
			return out, errors.New("NVD's reply is incomplete: it left out products that may have this version")
		}
		return out, nil
	})
}

type versionCVEs struct {
	total int
	cves  []CVE // worst first
}

func (v versionCVEs) holds() int { return len(v.cves) }

func (c *Client) versionCVEs(ctx context.Context, n name) (versionCVEs, error) {
	return remember(ctx, c, "cves "+n.cpe(), func() (versionCVEs, error) {
		var out versionCVEs
		for i := range maxCVEPages {
			p, err := c.versionPage(ctx, n, i*c.pageSize)
			if err != nil {
				return out, err
			}
			out.total = p.total
			out.cves = append(out.cves, p.cves...)
			if len(out.cves) >= out.total {
				break
			}
		}
		slices.SortFunc(out.cves, worstFirst)
		return out, nil
	})
}

// versionPage remembers each page by itself, so that a lookup of thousands of
// CVEs that fails near its end goes on from there the next time.
func (c *Client) versionPage(ctx context.Context, n name, start int) (versionCVEs, error) {
	fetch := func() (versionCVEs, error) {
		p, err := c.page(ctx, "cves/2.0", search("cpeName", n.cpe(), c.pageSize, start), "isVulnerable", "noRejected")
		if err != nil {
			return versionCVEs{}, err
		}
		out := versionCVEs{total: *p.Total}
		for _, v := range p.Vulnerabilities {
			cve := v.CVE.listed()
			cve.Affected, cve.OnlyWith = v.CVE.versionsOf(n)
			out.cves = append(out.cves, cve)
		}
		return out, nil
	}
	return remember(ctx, c, fmt.Sprintf("page %d %s", start, n.cpe()), fetch)
}

// pending finds the CVEs that name n's product and that NVD has not analyzed. It
// searches descriptions for the product's name, so one that is only described by
// a component's name is missed.
func (c *Client) pending(ctx context.Context, n name) (Pending, error) {
	return remember(ctx, c, "pending "+n.productCPE(), func() (Pending, error) {
		var out Pending
		called := strings.Join(words(n.product), " ")
		// NVD's search has spells of finding nothing at all, so it is asked again
		// and never believed: on 2026-12-31 "bind" had 2294 CVEs or 0.
		read := func(start int) (*page, error) {
			for range 2 {
				p, err := c.page(ctx, "cves/2.0", search("keywordSearch", called, c.pageSize, start), "noRejected")
				if err != nil || *p.Total > 0 {
					return p, err
				}
			}
			return nil, fmt.Errorf("NVD found no CVE that mentions %q, which its search also says when it fails; look it up again later to be sure", called)
		}
		p, err := read(0)
		if err != nil {
			return out, err
		}
		pages := []*page{p}
		if total := *p.Total; total > c.pageSize {
			// NVD lists the oldest first, and nearly all it has not analyzed
			// are from 2024 on, so read from the end.
			start := max(total-recentPages*c.pageSize, c.pageSize)
			skipped := start > c.pageSize
			if skipped {
				pages = nil
			}
			for ; start < total; start += c.pageSize {
				if p, err = read(start); err != nil {
					return out, err
				}
				pages = append(pages, p)
			}
			if skipped && len(pages[0].Vulnerabilities) > 0 {
				out.Since = day(pages[0].Vulnerabilities[0].CVE.Published)
			}
		}
		var near []CVE
		for _, p := range pages {
			for _, v := range p.Vulnerabilities {
				if v.CVE.analyzed() {
					continue
				}
				by, kin, anonymous := v.CVE.versionsBy(n.soldAs)
				if anonymous {
					out.anonymous++
				}
				if kin != unrelated {
					cve := v.CVE.listed()
					cve.Affected, cve.Status = by, v.CVE.VulnStatus
					if kin == same {
						out.CVEs = append(out.CVEs, cve)
					} else {
						near = append(near, cve)
					}
				}
			}
		}
		slices.SortFunc(out.CVEs, worstFirst)
		slices.SortFunc(near, worstFirst)
		out.CVEs = append(out.CVEs, near...)
		out.Total = len(out.CVEs)
		return out, nil
	})
}

// lookupVersion looks up the version n names, of a product NVD knows. others are
// products that mention its name and have that version: when n's has not, one of
// them may be meant. warnings come before its own.
func (c *Client) lookupVersion(ctx context.Context, q Query, n name, others []name, warnings ...string) (*Result, error) {
	if to, ok := renamed[n.String()]; ok {
		was := n.String()
		n.vendor, n.product, _ = strings.Cut(to, ":")
		warnings = append(warnings, fmt.Sprintf("NVD calls %s %s, so that is what was looked up.", was, n))
	}
	var (
		wg                             sync.WaitGroup
		found                          versionCVEs
		pending                        Pending
		listed                         updates
		foundErr, pendingErr, knownErr error
	)
	wg.Go(func() { found, foundErr = c.versionCVEs(ctx, n) })
	wg.Go(func() { listed, knownErr = c.updates(ctx, n) })
	wg.Go(func() { pending, pendingErr = c.pending(ctx, n) })
	wg.Wait()
	for _, err := range []error{foundErr, pendingErr, knownErr} {
		if errors.Is(err, errNotKept) {
			return nil, err
		}
	}
	if foundErr != nil {
		return nil, foundErr
	}
	if found.total == 0 && knownErr != nil {
		return nil, knownErr // it may be the wrong product
	}
	known := !listed.lack(n.update)
	if found.total == 0 && len(listed.names) == 0 && len(others) > 0 {
		// Someone's Apache plugin is called "Apache" as well.
		return &Result{
			Status: StatusAmbiguous, Candidates: candidates(append(slices.Clone(others), n)),
			Warnings: append(warnings, fmt.Sprintf("NVD's product list has no version %s of %s and links no CVE to it, but it has that version of the other candidates.", n.version, n)),
		}, nil
	}

	exploited := 0
	for _, v := range found.cves {
		if v.KnownExploited != "" {
			exploited++
		}
	}
	r := &Result{
		Status:  StatusMatched,
		Matched: &Matched{Product: n.String(), Version: strings.TrimSpace(n.version + " " + n.update), CPE: n.cpe()},
		Total:   &found.total, Exploited: &exploited,
		CVEs: list(found.cves, q), Warnings: warnings,
	}
	if found.total == 0 {
		r.Status = StatusNone
		total, err := c.productTotal(ctx, n)
		if err != nil {
			return nil, err
		}
		switch {
		case total == 0:
			r.Status = StatusNoCVEs
		case !known:
			r.Status = StatusUnlisted
		}
		if r.Status != StatusNone {
			r.Total, r.Exploited = nil, nil
		}
		if total > 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("NVD has %d CVEs for %s, but links none to this version.", total, n))
		}
	}
	if len(found.cves) < found.total {
		r.Warnings = append(r.Warnings, fmt.Sprintf("Only %d of the %d CVEs were read, so known_exploited and the order cover only those.", len(found.cves), found.total))
	}
	switch {
	case knownErr != nil:
		r.Warnings = append(r.Warnings, "Could not check that the product has this version: "+knownErr.Error())
	case known && r.Status == StatusNone && versionShort.MatchString(n.version):
		r.Warnings = append(r.Warnings, fmt.Sprintf("If %s is only part of the version you found, look up all of it: the CVEs of its releases are missing here.", n.version))
	case !known && len(listed.names) > 0:
		// CVEs name ranges of versions, so one that matched is no less right.
		if r.Status != StatusMatched {
			r.Warnings = append(r.Warnings, fmt.Sprintf("NVD's product list has version %s of %s, but no %s of it. Look up %[1]s too, since its CVEs may hold for this one.", n.version, n, n.update))
		}
	case !known:
		why := "It may be too new or a vendor's own build number, or it is the version of other software: scanners do pair a product with its web server's version."
		if versionShort.MatchString(n.version) {
			why = "It looks like only part of a version, and then the CVEs of its releases are missing."
		} else if m := versionSuffix.FindStringSubmatch(n.version); m != nil {
			why = fmt.Sprintf("NVD has versions without what a build adds, so CVEs may be missing: look up %s too.", m[1])
		}
		r.Warnings = append(r.Warnings, fmt.Sprintf("NVD's product list has no version %s of %s. %s Check it before using these results.", r.Matched.Version, n, why))
		if len(others) > 0 {
			r.Candidates = candidates(others)
			r.Warnings = append(r.Warnings, "The candidates mention that name and do have version "+n.version+". Look one up instead if it is the software you mean.")
		}
	}
	if pendingErr != nil {
		r.Warnings = append(r.Warnings, "Could not search the CVEs that NVD has not analyzed yet, so recent ones may be missing: "+pendingErr.Error())
	} else {
		if pending.anonymous > 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%d more CVEs that NVD has not analyzed mention %q without naming the product they affect, so not_analyzed leaves them out.", pending.anonymous, strings.Join(words(n.product), " ")))
		}
		pending.CVEs = list(pending.CVEs, q)
		if pending.Total > 0 || r.Total != nil {
			r.NotAnalyzed = &pending // but no zero in an answer without counts
		}
	}
	return r, nil
}

// list is the page of cves q asks for.
func list(cves []CVE, q Query) []CVE {
	start := min(max(q.Offset, 0), len(cves))
	return cves[start:min(start+max(q.Limit, 0), len(cves))]
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Get returns one CVE in full, or nil when NVD has none with that id.
func (c *Client) Get(ctx context.Context, id string) (*CVE, error) {
	if pasted(id) {
		return nil, errPasted
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	if !cveID.MatchString(id) {
		return nil, fmt.Errorf("%w: %q is not a CVE id, such as CVE-2021-41773", ErrInput, id)
	}
	return inTurn(ctx, c, func(ctx context.Context) (*CVE, error) { return c.fetchCVE(ctx, id) })
}

func (c *Client) fetchCVE(ctx context.Context, id string) (*CVE, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	return remember(ctx, c, id, func() (*CVE, error) {
		p, err := c.page(ctx, "cves/2.0", url.Values{"cveId": {id}})
		if err != nil || len(p.Vulnerabilities) == 0 {
			return nil, err
		}
		r := p.Vulnerabilities[0].CVE
		out := r.cve()
		out.Status = cmp.Or(r.VulnStatus, "unknown")
		out.Affected = r.versionsOfAll()
		for _, ref := range r.References[:min(len(r.References), maxReferences)] {
			out.References = append(out.References, Reference{URL: ref.URL, Tags: ref.Tags})
		}
		return &out, nil
	})
}

// versionsOfAll is every affected product with its versions, from NVD or, until
// it has analyzed the CVE, from its author.
func (r *record) versionsOfAll() []string {
	if !r.analyzed() {
		out, _, _ := r.versionsBy(func(string, string) kinship { return same })
		return out
	}
	var out []string
	for _, c := range r.Configurations {
		for _, node := range c.Nodes {
			for _, m := range node.Match {
				if p, err := parseCPE(m.Criteria); err == nil && m.Vulnerable {
					out = addNew(out, p.String()+": "+m.versions(p))
				}
			}
		}
	}
	return capList(out)
}
