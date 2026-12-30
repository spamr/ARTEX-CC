package enrich

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
)

// Fact is one piece of reconnaissance intelligence tied to a parent asset.
type Fact struct {
	Parent string `json:"parent"`
	Text   string `json:"text"`
	Source string `json:"source"`
}

// Asset is a discovered asset produced by an enrichment probe.
type Asset struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Result is the combined output of an enrichment probe: facts and new assets.
type Result struct {
	Facts  []Fact  `json:"facts,omitempty"`
	Assets []Asset `json:"assets,omitempty"`
	// Note says that DNS has no records, which lookups failed, or what was left
	// out of an answer with too many records.
	Note string `json:"note,omitempty"`
}

// How much a result keeps of what a target sends. A tool returns the result as
// JSON inside JSON, where one byte can become seven.
const (
	maxHeaderBytes    = 96 << 10 // of one HTTP response
	maxValueLen       = 4096     // characters of one value
	maxListBytes      = 64 << 10 // of one list, as returned
	maxRecords        = 100      // DNS records of one type
	maxReverseLookups = 32       // for one domain
	maxReverseNames   = 10       // of one address of a domain
	maxCertNames      = 500
)

func cut(s string) string {
	n := 0
	for i := range s {
		if n == maxValueLen {
			return s[:i] + fmt.Sprintf("... [truncated, %d bytes total]", len(s))
		}
		n++
	}
	return s
}

// keep returns the first records, up to limit and maxListBytes, each cut to
// maxValueLen, and notes how many it left out.
func (r *Result) keep(what string, records []string, limit int) []string {
	var kept []string
	size := 0
	for _, s := range records {
		s = r.cut(s)
		size += returnedSize(s)
		if len(kept) == limit || size > maxListBytes {
			r.leftOut(what, len(records)-len(kept), len(records))
			break
		}
		kept = append(kept, s)
	}
	return kept
}

const incomplete = "incomplete, since there is more than a result holds; read the rest with a request of your own, " +
	"such as curl through the recording proxy and then traffic_get, or dig and openssl for DNS and certificates"

func (r *Result) cut(s string) string {
	short := cut(s)
	if short != s && r.Note == "" {
		r.Note = incomplete
	}
	return short
}

func (r *Result) leftOut(what string, n, total int) {
	if r.Note == "" || r.Note == incomplete {
		r.Note = incomplete + ". Left out: "
	} else {
		r.Note += "; "
	}
	r.Note += fmt.Sprintf("%d of %d %s", n, total, what)
}

func (r *Result) addNote(s string) {
	if r.Note != "" {
		r.Note += ". "
	}
	r.Note += s
}

func returnedSize(s string) int {
	b, _ := json.Marshal(s)
	b, _ = json.Marshal(string(b))
	return len(b)
}

// EnrichDomain collects DNS records and reverse lookups for a domain. It
// fails when it found nothing and a lookup failed. When only some failed, the
// result's note names them.
func EnrichDomain(ctx context.Context, domain string) (*Result, error) {
	return enrichDomain(ctx, net.DefaultResolver, domain)
}

func enrichDomain(ctx context.Context, resolver *net.Resolver, domain string) (*Result, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	domain = hostname.ASCII(domain)

	r := &Result{}
	failed := lookupRecords(ctx, resolver, domain, r)
	if len(failed) > 0 {
		if len(r.Facts) == 0 {
			return nil, fmt.Errorf("DNS lookups of %s failed, which does not mean that it has no records: %s", domain, strings.Join(failed, "; "))
		}
		r.addNote("incomplete, since these lookups failed; what they would have found is unknown, not absent: " + strings.Join(failed, "; "))
	} else if len(r.Facts) == 0 {
		r.Note = "no records: DNS has no A, AAAA, CNAME, MX, NS or TXT record for " + domain
	}
	return r, nil
}

// lookupFailed reports whether err is a failed lookup rather than the answer
// that there is no such record.
func lookupFailed(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return false
	}
	var addrErr *net.AddrError // an IP address of the other family
	if errors.As(err, &addrErr) {
		return false
	}
	return err != nil
}

// lookupRecords adds what the lookups find to r and returns the ones that
// failed. A lookup can return records along with an error.
func lookupRecords(ctx context.Context, resolver *net.Resolver, domain string, r *Result) (failed []string) {
	check := func(what string, err error) {
		if lookupFailed(err) {
			failed = append(failed, what+": "+err.Error())
		}
	}

	// Looked up apart, since a lookup of both hides the failure of one when
	// the other has an answer.
	var addrs []string
	for _, family := range []struct{ network, record string }{{"ip4", "A"}, {"ip6", "AAAA"}} {
		ips, err := resolver.LookupIP(ctx, family.network, domain)
		check(family.record, err)
		records := make([]string, len(ips))
		for i, ip := range ips {
			records[i] = ip.String()
		}
		addrs = append(addrs, records...)
		for _, addr := range r.keep(family.record+" records", records, maxRecords) {
			r.Facts = append(r.Facts, Fact{Parent: domain, Text: family.record + " " + addr, Source: "dns"})
			r.Assets = append(r.Assets, Asset{Type: "ip", Value: addr})
		}
	}

	cname, err := resolver.LookupCNAME(ctx, domain)
	check("CNAME", err)
	if cname = strings.TrimSuffix(cname, "."); cname != "" && !strings.EqualFold(cname, domain) {
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("CNAME %s", cname), Source: "dns"})
		r.Assets = append(r.Assets, Asset{Type: "subdomain", Value: cname})
	}

	mxs, err := resolver.LookupMX(ctx, domain)
	check("MX", err)
	records := make([]string, len(mxs))
	for i, mx := range mxs {
		records[i] = fmt.Sprintf("MX %s (pref %d)", strings.TrimSuffix(mx.Host, "."), mx.Pref)
	}
	for _, text := range r.keep("MX records", records, maxRecords) {
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: text, Source: "dns"})
	}

	nss, err := resolver.LookupNS(ctx, domain)
	check("NS", err)
	records = make([]string, len(nss))
	for i, ns := range nss {
		records[i] = "NS " + strings.TrimSuffix(ns.Host, ".")
	}
	for _, text := range r.keep("NS records", records, maxRecords) {
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: text, Source: "dns"})
	}

	txts, err := resolver.LookupTXT(ctx, domain)
	check("TXT", err)
	for _, txt := range r.keep("TXT records", txts, maxRecords) {
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("TXT %s", txt), Source: "dns"})
	}

	if n := len(addrs); n > maxReverseLookups {
		r.leftOut("reverse lookups", n-maxReverseLookups, n)
		addrs = addrs[:maxReverseLookups]
	}
	for _, addr := range addrs {
		names, err := resolver.LookupAddr(ctx, addr)
		check("reverse DNS of "+addr, err)
		for _, name := range r.keep("reverse names of "+addr, names, maxReverseNames) {
			name = strings.TrimSuffix(name, ".")
			r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("reverse-dns %s -> %s", addr, name), Source: "reverse-dns"})
		}
	}
	return failed
}

// EnrichIP collects reverse DNS records for an IP address, with failed lookups
// reported as by EnrichDomain.
func EnrichIP(ctx context.Context, ip string) (*Result, error) {
	return enrichIP(ctx, net.DefaultResolver, ip)
}

func enrichIP(ctx context.Context, resolver *net.Resolver, ip string) (*Result, error) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ip)
	}

	r := &Result{}
	names, err := resolver.LookupAddr(ctx, ip)
	for _, name := range r.keep("PTR records", names, maxRecords) {
		name = strings.TrimSuffix(name, ".")
		r.Facts = append(r.Facts, Fact{Parent: ip, Text: fmt.Sprintf("PTR %s", name), Source: "reverse-dns"})
		r.Assets = append(r.Assets, Asset{Type: "subdomain", Value: name})
	}
	switch {
	case lookupFailed(err) && len(names) == 0:
		return nil, fmt.Errorf("reverse DNS lookup of %s failed, which does not mean that it has no PTR record: %w", ip, err)
	case lookupFailed(err):
		r.addNote("incomplete: " + err.Error())
	case len(names) == 0:
		r.Note = "no records: DNS has no PTR record for " + ip
	}
	return r, nil
}

// EnrichService probes the HTTP(S) service on host, a name or an IP address
// without brackets, for technology fingerprints and TLS details. A redirect is
// followed only to a host inScope accepts; nil accepts every host.
func EnrichService(ctx context.Context, host string, port int, scheme string, inScope func(host string) (bool, string)) (*Result, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("host is required")
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("port must be 1-65535")
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" {
		if port == 443 || port == 8443 {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	r := &Result{}
	parent := net.JoinHostPort(host, strconv.Itoa(port))

	probeHTTP(ctx, host, port, scheme, parent, inScope, r)

	if scheme == "https" {
		probeTLS(ctx, host, port, parent, r)
	}

	return r, nil
}

// DialControl, when set, is the net.Dialer ControlContext every probe's
// connection goes through, so a probe, which runs in the server and not as
// an executor, cannot reach what is internal to it. Set it before probing.
var DialControl func(ctx context.Context, network, address string, c syscall.RawConn) error

var titleRE = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)

func probeHTTP(ctx context.Context, host string, port int, scheme, parent string, inScope func(string) (bool, string), r *Result) {
	url := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		url = strings.TrimSuffix(url, ":"+strconv.Itoa(port))
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:        5 * time.Second,
			ControlContext: DialControl,
		}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
	defer transport.CloseIdleConnections()
	var blocked string
	client := &http.Client{
		Transport: egress.Dynamic("enrich", transport),
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Each request holds the answer that led to it, with all its headers.
			req.Response = nil
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if inScope != nil {
				if ok, reason := inScope(req.URL.Hostname()); !ok {
					blocked = fmt.Sprintf("redirect to %s not followed: out of scope (%s)", r.cut(req.URL.String()), r.cut(reason))
					return http.ErrUseLastResponse
				}
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; enricher/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: "HTTP probe failed: " + r.probeError(err), Source: "http"})
		return
	}
	defer resp.Body.Close()

	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("status %d", resp.StatusCode), Source: "http"})

	if resp.Request.URL.String() != url {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: "redirect -> " + r.cut(resp.Request.URL.String()), Source: "http"})
	}
	if blocked != "" {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: blocked, Source: "http"})
	}

	fingerprint(resp.Header, parent, r)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if m := titleRE.FindSubmatch(body); len(m) > 1 {
		title := strings.TrimSpace(string(m[1]))
		if title != "" {
			r.Facts = append(r.Facts, Fact{Parent: parent, Text: "title: " + r.cut(title), Source: "http"})
		}
	}

	extractTechFromHTML(string(body), parent, r)
}

// probeError cuts the URL and the reason apart, so that a long URL does not
// hide the reason.
func (r *Result) probeError(err error) string {
	if strings.Contains(err.Error(), "response headers exceeded") {
		r.Note = incomplete
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("%s %q: %s", ue.Op, r.cut(ue.URL), r.cut(ue.Err.Error()))
	}
	return r.cut(err.Error())
}

var techHeaders = []string{
	"Server",
	"X-Powered-By",
	"X-AspNet-Version",
	"X-AspNetMvc-Version",
	"X-Generator",
	"X-Drupal-Cache",
	"X-Varnish",
	"Via",
}

func fingerprint(h http.Header, parent string, r *Result) {
	for _, name := range techHeaders {
		if v := h.Get(name); v != "" {
			r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("header %s: %s", name, r.cut(v)), Source: "http"})
		}
	}
}

var metaGeneratorRE = regexp.MustCompile(`(?i)<meta\s[^>]*name=["']generator["'][^>]*content=["']([^"']+)["']`)

func extractTechFromHTML(body, parent string, r *Result) {
	if m := metaGeneratorRE.FindStringSubmatch(body); len(m) > 1 {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: "generator: " + r.cut(strings.TrimSpace(m[1])), Source: "http"})
	}
}

func probeTLS(ctx context.Context, host string, port int, parent string, r *Result) {
	dialer := &tls.Dialer{
		Config: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		},
		NetDialer: &net.Dialer{Timeout: 5 * time.Second, ControlContext: DialControl},
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}

	cert := state.PeerCertificates[0]
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: "TLS CN=" + r.cut(cert.Subject.CommonName), Source: "tls"})
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: "TLS issuer=" + r.cut(cert.Issuer.CommonName), Source: "tls"})
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS expires=%s", cert.NotAfter.Format(time.DateOnly)), Source: "tls"})

	for _, san := range r.keep("certificate names", cert.DNSNames, maxCertNames) {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS SAN=%s", san), Source: "tls"})
		if !strings.Contains(san, "*") && len(san) <= 253 {
			r.Assets = append(r.Assets, Asset{Type: "subdomain", Value: san})
		}
	}
}
