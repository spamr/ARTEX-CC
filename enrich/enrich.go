package enrich

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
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
	// Note says that DNS has no records, or which lookups failed.
	Note string `json:"note,omitempty"`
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
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	r := &Result{}
	failed := lookupRecords(ctx, resolver, domain, r)
	if len(failed) > 0 {
		if len(r.Facts) == 0 {
			return nil, fmt.Errorf("DNS lookups of %s failed, which does not mean that it has no records: %s", domain, strings.Join(failed, "; "))
		}
		r.Note = "incomplete, since these lookups failed; what they would have found is unknown, not absent: " + strings.Join(failed, "; ")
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
		for _, ip := range ips {
			addrs = append(addrs, ip.String())
			r.Facts = append(r.Facts, Fact{Parent: domain, Text: family.record + " " + ip.String(), Source: "dns"})
			r.Assets = append(r.Assets, Asset{Type: "ip", Value: ip.String()})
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
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("MX %s (pref %d)", host, mx.Pref), Source: "dns"})
	}

	nss, err := resolver.LookupNS(ctx, domain)
	check("NS", err)
	for _, ns := range nss {
		host := strings.TrimSuffix(ns.Host, ".")
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("NS %s", host), Source: "dns"})
	}

	txts, err := resolver.LookupTXT(ctx, domain)
	check("TXT", err)
	for _, txt := range txts {
		r.Facts = append(r.Facts, Fact{Parent: domain, Text: fmt.Sprintf("TXT %s", txt), Source: "dns"})
	}

	for _, addr := range addrs {
		names, err := resolver.LookupAddr(ctx, addr)
		check("reverse DNS of "+addr, err)
		for _, name := range names {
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
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		r.Facts = append(r.Facts, Fact{Parent: ip, Text: fmt.Sprintf("PTR %s", name), Source: "reverse-dns"})
		r.Assets = append(r.Assets, Asset{Type: "subdomain", Value: name})
	}
	switch {
	case lookupFailed(err) && len(names) == 0:
		return nil, fmt.Errorf("reverse DNS lookup of %s failed, which does not mean that it has no PTR record: %w", ip, err)
	case lookupFailed(err):
		r.Note = "incomplete: " + err.Error()
	case len(names) == 0:
		r.Note = "no records: DNS has no PTR record for " + ip
	}
	return r, nil
}

// EnrichService probes an HTTP(S) service for technology fingerprints and TLS
// details. A redirect is followed only to a host inScope accepts; nil accepts
// every host.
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
	parent := fmt.Sprintf("%s:%d", host, port)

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
	addr := fmt.Sprintf("%s:%d", host, port)
	url := fmt.Sprintf("%s://%s", scheme, addr)
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		url = fmt.Sprintf("%s://%s", scheme, host)
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:        5 * time.Second,
			ControlContext: DialControl,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	var blocked string
	client := &http.Client{
		Transport: egress.Dynamic("enrich", transport),
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if inScope != nil {
				if ok, reason := inScope(req.URL.Hostname()); !ok {
					blocked = fmt.Sprintf("redirect to %s not followed: out of scope (%s)", req.URL, reason)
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
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("HTTP probe failed: %s", err), Source: "http"})
		return
	}
	defer resp.Body.Close()

	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("status %d", resp.StatusCode), Source: "http"})

	if resp.Request.URL.String() != url {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("redirect -> %s", resp.Request.URL), Source: "http"})
	}
	if blocked != "" {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: blocked, Source: "http"})
	}

	fingerprint(resp.Header, parent, r)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if m := titleRE.FindSubmatch(body); len(m) > 1 {
		title := strings.TrimSpace(string(m[1]))
		if title != "" {
			r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("title: %s", title), Source: "http"})
		}
	}

	extractTechFromHTML(string(body), parent, r)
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
			r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("header %s: %s", name, v), Source: "http"})
		}
	}
}

var metaGeneratorRE = regexp.MustCompile(`(?i)<meta\s[^>]*name=["']generator["'][^>]*content=["']([^"']+)["']`)

func extractTechFromHTML(body, parent string, r *Result) {
	if m := metaGeneratorRE.FindStringSubmatch(body); len(m) > 1 {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("generator: %s", strings.TrimSpace(m[1])), Source: "http"})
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

	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", host, port))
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
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS CN=%s", cert.Subject.CommonName), Source: "tls"})
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS issuer=%s", cert.Issuer.CommonName), Source: "tls"})
	r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS expires=%s", cert.NotAfter.Format(time.DateOnly)), Source: "tls"})

	for _, san := range cert.DNSNames {
		r.Facts = append(r.Facts, Fact{Parent: parent, Text: fmt.Sprintf("TLS SAN=%s", san), Source: "tls"})
		if !strings.Contains(san, "*") {
			r.Assets = append(r.Assets, Asset{Type: "subdomain", Value: san})
		}
	}
}
