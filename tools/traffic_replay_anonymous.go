package tools

import (
	"net/http"
	"slices"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

const anonymousNote = "The whole Cookie header, and login and CSRF headers recognized by name, were removed; sent_as_recorded names the recorded headers and query parameters that were sent as they were, without values, leaving out common headers such as Accept, User-Agent and Content-Type. " +
	"Check that credentials_removed names the application's own login. A removed header or cookie can itself be the reason the target refuses, and a login in another header, the address or the body is not removed. modify_headers can put a removed header back. Compare the two exchanges with traffic_diff."

type anonymousReplay struct {
	removed  []string
	sent     []string
	recorded []traffic.ReplayHeader
	warning  string
}

// apply removes the recorded login from headers for anonymous, or returns why
// the replay is refused. modified names the modify_headers overrides, which win.
func (a *anonymousReplay) apply(headers *[]traffic.ReplayHeader, modified map[string]string) string {
	rest, removed, known, hasLogin := traffic.SplitLogin(*headers)
	if !hasLogin {
		return "anonymous has no login to leave out: no login header or cookie is on record, apart from CSRF tokens, empty values and placeholders; a login in another header, the address or the body is not recognized"
	}
	*headers, a.recorded = rest, slices.Clone(rest)
	cookieModified := modifiedHeader(modified, "Cookie", false)
	knownRemoved := false
	for _, name := range removed {
		if strings.HasPrefix(name, "Cookie ") {
			if cookieModified {
				continue
			}
		} else if modifiedHeader(modified, name, false) {
			continue
		}
		knownRemoved = knownRemoved || known[name]
		a.removed = append(a.removed, name)
	}
	slices.Sort(a.removed)
	a.removed = slices.Compact(a.removed)
	if !knownRemoved {
		a.warning = "nothing in credentials_removed is known as a login; unless modify_headers replaced it, the recorded request may have had none"
	}
	return ""
}

// finish names the recorded headers and query parameters that were really sent
// as recorded, after modify_headers and modify_url.
func (a *anonymousReplay) finish(recordedURL, reqURL string, modified map[string]string, final []traffic.ReplayHeader) {
	hop := map[string]bool{}
	for _, h := range final {
		if http.CanonicalHeaderKey(strings.TrimSpace(h.Name)) == "Connection" {
			for _, token := range strings.FieldsFunc(h.Value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				hop[http.CanonicalHeaderKey(token)] = true
			}
		}
	}
	sent := map[string]bool{}
	for _, h := range a.recorded {
		name := http.CanonicalHeaderKey(h.Name)
		if modifiedHeader(modified, name, true) || harmlessHeader(name) || hop[name] {
			continue
		}
		sent["header "+name] = true
	}
	recorded := traffic.QueryOf(strings.TrimSpace(recordedURL))
	after := traffic.QueryOf(strings.TrimSpace(reqURL))
	for name, values := range recorded {
		if slices.Equal(values, after[name]) {
			sent["query parameter "+name] = true
		}
	}
	for name := range sent {
		a.sent = append(a.sent, name)
	}
	slices.Sort(a.sent)
}

func (a *anonymousReplay) describe(out map[string]any, mask pageMask) {
	for key, names := range map[string][]string{"credentials_removed": a.removed, "sent_as_recorded": a.sent} {
		if len(names) == 0 {
			continue
		}
		shown := make([]string, len(names))
		for i, name := range names {
			shown[i] = mask.start(name, maxDiffName)
		}
		out[key] = shown
	}
	if a.warning != "" {
		out["warning"] = a.warning
	}
	out["credentials_note"] = anonymousNote
}

func modifiedHeader(modified map[string]string, name string, countEmpty bool) bool {
	for k, v := range modified {
		if sameHeader(k, name) && (countEmpty || v != "") {
			return true
		}
	}
	return false
}

func harmlessHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(lower, "accept") || strings.HasPrefix(lower, "sec-") ||
		slices.Contains([]string{"user-agent", "host", "content-type", "content-length", "connection", "cache-control", "pragma", "origin", "proxy-connection", "proxy-authorization", "keep-alive", "te", "trailer", "expect", "transfer-encoding"}, lower)
}
