package oob

import (
	"fmt"
	"net/url"
	"strings"
)

// publicServers are the interactsh instances ProjectDiscovery runs for
// anyone to use.
var publicServers = []string{
	"oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
	"interact.sh", "interactsh.com",
}

// IsPublicServer reports whether host is, or is under, a public interactsh
// instance. Callbacks to one, and the target data they carry, are seen by its
// operator, so serve uses one only with ARTEX_OOB_HOSTED_OK.
func IsPublicServer(host string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, p := range publicServers {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// CheckNotPublic returns an error when serverURL's host, or domain when set,
// is a shared public interactsh server. It parses serverURL but makes no
// network call, so the caller can refuse a public server before New registers
// with it. A serverURL that will not parse is left for New to report.
func CheckNotPublic(serverURL, domain string) error {
	var hosts []string
	trimmed := strings.TrimSpace(serverURL)
	if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
		hosts = append(hosts, u.Hostname())
	} else if u, err := url.Parse("//" + strings.TrimLeft(trimmed, "/")); err == nil && u.Host != "" {
		// A scheme-less serverURL such as "oast.pro" parses with an empty
		// Host; reparse it as an authority so a public host is still caught.
		hosts = append(hosts, u.Hostname())
	}
	hosts = append(hosts, domain)
	for _, h := range hosts {
		if h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "."); h != "" && IsPublicServer(h) {
			return fmt.Errorf("%s is a shared public interactsh server; callbacks there are visible to its operator and other users. Set ARTEX_OOB_HOSTED_OK=1 to use it anyway, or point ARTEX_OOB_URL at your own self-hosted server", h)
		}
	}
	return nil
}
