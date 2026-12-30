package nvd

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// record is one CVE as NVD's API returns it, with the fields used here.
type record struct {
	ID         string `json:"id"`
	Published  string `json:"published"`
	VulnStatus string `json:"vulnStatus"`
	Tags       []struct {
		Tags []string `json:"tags"`
	} `json:"cveTags"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []metric `json:"cvssMetricV40"`
		V31 []metric `json:"cvssMetricV31"`
		V30 []metric `json:"cvssMetricV30"`
		V2  []metric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []configuration `json:"configurations"`
	Affected       []struct {
		Data []affected `json:"affectedData"`
	} `json:"affected"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
	ExploitAdd     string `json:"cisaExploitAdd"`
	RequiredAction string `json:"cisaRequiredAction"`
}

type metric struct {
	Type string `json:"type"`
	Data struct {
		Version  string  `json:"version"`
		Vector   string  `json:"vectorString"`
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	Severity string `json:"baseSeverity"` // where CVSS 2 has it
}

type configuration struct {
	Operator string `json:"operator"`
	Nodes    []struct {
		Match []match `json:"cpeMatch"`
	} `json:"nodes"`
}

type match struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
	StartIncl  string `json:"versionStartIncluding"`
	StartExcl  string `json:"versionStartExcluding"`
	EndIncl    string `json:"versionEndIncluding"`
	EndExcl    string `json:"versionEndExcluding"`
}

// affected is what the CVE's author, not NVD, says is affected.
type affected struct {
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	DefaultStatus string `json:"defaultStatus"`
	Versions      []struct {
		Version         string `json:"version"`
		Type            string `json:"versionType"`
		LessThan        string `json:"lessThan"`
		LessThanOrEqual string `json:"lessThanOrEqual"`
		Status          string `json:"status"`
	} `json:"versions"`
}

// CVE is one vulnerability in a Result. OnlyWith lists what else must be there
// for it to apply, such as Windows; when there are several, one of them is enough.
// Lists leave out References and RequiredAction, and cut a long Description.
type CVE struct {
	ID             string      `json:"id"`
	Published      string      `json:"published"`
	Severity       string      `json:"severity"`
	Score          float64     `json:"score,omitempty"`
	Vector         string      `json:"vector,omitempty"`
	KnownExploited string      `json:"known_exploited_since,omitempty"`
	RequiredAction string      `json:"required_action,omitempty"`
	Description    string      `json:"description"`
	Weaknesses     []string    `json:"weaknesses,omitempty"`
	Affected       []string    `json:"affected,omitempty"`
	OnlyWith       []string    `json:"only_with,omitempty"`
	Disputed       bool        `json:"disputed,omitempty"`
	Status         string      `json:"nvd_status,omitempty"`
	References     []Reference `json:"references,omitempty"`
}

// Reference is a page about a CVE. NVD tags some, such as "Exploit".
type Reference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

const (
	unscored = "not scored"

	maxListedDescription = 400
	maxAffected          = 12
	maxReferences        = 25
)

// vectorUnset matches the metrics a CVSS 4 vector lists only to say that they are
// not defined.
var vectorUnset = regexp.MustCompile(`/[A-Z]+:X`)

func (r *record) cve() CVE {
	out := CVE{
		ID: r.ID, Published: day(r.Published), Severity: unscored,
		KnownExploited: day(r.ExploitAdd), RequiredAction: r.RequiredAction,
	}
	for _, d := range r.Descriptions {
		if d.Lang == "en" {
			out.Description = d.Value
			break
		}
	}
	for _, t := range r.Tags {
		out.Disputed = out.Disputed || slices.Contains(t.Tags, "disputed")
	}
	for _, w := range r.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !slices.Contains(out.Weaknesses, d.Value) {
				out.Weaknesses = append(out.Weaknesses, d.Value)
			}
		}
	}
	for _, ms := range [][]metric{r.Metrics.V40, r.Metrics.V31, r.Metrics.V30, r.Metrics.V2} {
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		if i := slices.IndexFunc(ms, func(m metric) bool { return m.Type == "Primary" }); i >= 0 {
			m = ms[i]
		}
		out.Score, out.Vector = m.Data.Score, vectorUnset.ReplaceAllString(m.Data.Vector, "")
		out.Severity = strings.ToLower(cmp.Or(m.Data.Severity, m.Severity, unscored))
		break
	}
	return out
}

// listed is cve as lists show it.
func (r *record) listed() CVE {
	out := r.cve()
	out.RequiredAction = ""
	if d := out.Description; len(d) > maxListedDescription {
		cut := maxListedDescription
		for !utf8.RuneStart(d[cut]) {
			cut--
		}
		out.Description = d[:cut] + "..."
	}
	return out
}

func day(s string) string { return s[:min(len(s), len("2006-01-02"))] }

// analyzed reports whether NVD has linked the CVE to products. Until it has, a
// search by product and version cannot find it.
func (r *record) analyzed() bool { return len(r.Configurations) > 0 }

func addNew(list []string, s string) []string {
	if s == "" || slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

func capList(list []string) []string {
	if len(list) <= maxAffected {
		return list
	}
	return append(slices.Clone(list[:maxAffected]), fmt.Sprintf("and %d more", len(list)-maxAffected))
}

// versionsOf returns the versions of n that NVD calls affected, and what else
// must be there in every configuration that names n.
func (r *record) versionsOf(n name) (versions, onlyWith []string) {
	unconditional := false
	for _, c := range r.Configurations {
		var with []string
		named := false
		for _, node := range c.Nodes {
			here := false
			var others []string
			for _, m := range node.Match {
				if p, err := parseCPE(m.Criteria); err == nil && m.Vulnerable && p.sameProduct(n) {
					here = true
					versions = addNew(versions, m.versions(p))
				} else if err == nil {
					others = addNew(others, p.String())
				}
			}
			if here {
				named = true
			} else if len(others) > 0 {
				with = append(with, strings.Join(capList(others), " or "))
			}
		}
		if !named {
			continue
		}
		if c.Operator != "AND" || len(with) == 0 {
			unconditional = true
		}
		onlyWith = addNew(onlyWith, strings.Join(with, " and "))
	}
	if unconditional {
		onlyWith = nil
	}
	return capList(versions), capList(onlyWith)
}

func (m match) versions(p name) string {
	var parts []string
	for _, b := range [][2]string{{"from ", m.StartIncl}, {"after ", m.StartExcl}, {"through ", m.EndIncl}, {"before ", m.EndExcl}} {
		if b[1] != "" {
			parts = append(parts, b[0]+b[1])
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, " ")
	}
	switch p.version {
	case "":
		return "all versions"
	case "-":
		return "unspecified version"
	}
	return strings.TrimSpace(p.version + " " + p.update)
}

// versionsBy returns what the CVE's author says is affected of the products that
// is finds related, each with its product's name, and the closest kinship found.
// anonymous says that the author names no product at all.
func (r *record) versionsBy(is func(vendor, product string) kinship) (out []string, closest kinship, anonymous bool) {
	anonymous = true
	for _, a := range r.Affected {
		for _, d := range a.Data {
			if p := squash(d.Product); p != "" && p != "na" && p != "unknown" {
				anonymous = false
			}
			if k := is(d.Vendor, d.Product); k != unrelated {
				closest = max(closest, k)
				out = addNew(out, strings.TrimSpace(d.Vendor+" "+d.Product)+": "+d.versions())
			}
		}
	}
	return capList(out), closest, anonymous
}

func (a affected) versions() string {
	var in, except []string
	commits := false
	for _, v := range a.Versions {
		if v.Type == "git" {
			commits = true // the kernel's authors give both, and no scan reports one
			continue
		}
		s := v.Version
		if v.LessThan == "*" || v.LessThanOrEqual == "*" { // no end
			v.LessThan, v.LessThanOrEqual = "", ""
			if s = "from " + v.Version + " on"; v.Version == "" || v.Version == "0" {
				s = "all versions"
			}
		}
		switch from := v.Version; {
		case v.LessThan != "" && from != "" && from != "0":
			s = "from " + from + " before " + v.LessThan
		case v.LessThan != "":
			s = "before " + v.LessThan
		case v.LessThanOrEqual != "" && from != "" && from != "0":
			s = "from " + from + " through " + v.LessThanOrEqual
		case v.LessThanOrEqual != "":
			s = "through " + v.LessThanOrEqual
		}
		switch v.Status {
		case "affected":
			in = addNew(in, s)
		case "unaffected":
			except = addNew(except, s)
		}
	}
	switch {
	case a.DefaultStatus == "affected" && len(except) > 0:
		return "all versions except " + strings.Join(capList(except), "; ")
	case len(in) > 0:
		return strings.Join(capList(in), "; ")
	case commits:
		return "given as git commits"
	case a.DefaultStatus == "affected":
		return "all versions"
	}
	return "versions not given"
}

// worstFirst puts the exploited first, then the most severe, then the newest.
func worstFirst(a, b CVE) int {
	return cmp.Or(
		-cmp.Compare(min(len(a.KnownExploited), 1), min(len(b.KnownExploited), 1)),
		-cmp.Compare(a.Score, b.Score),
		-cmp.Compare(a.Published, b.Published),
		-cmp.Compare(a.ID, b.ID),
	)
}
