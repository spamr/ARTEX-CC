package traffic

import (
	"net/http"
	"slices"
	"strings"
)

// SplitLogin parts header lines recognized by name as logins or CSRF tokens
// from the rest. It names what it removes, marks known logins with a value
// (not consent cookies), and reports whether any login with a value is there.
func SplitLogin(headers []ReplayHeader) (rest []ReplayHeader, removed []string, known map[string]bool, hasLogin bool) {
	known = map[string]bool{}
	for _, h := range headers {
		lower := strings.ToLower(strings.TrimSpace(h.Name))
		if replayDropped[http.CanonicalHeaderKey(lower)] || !loginName(lower) {
			rest = append(rest, h)
			continue
		}
		if lower != "cookie" {
			name := http.CanonicalHeaderKey(h.Name)
			removed = append(removed, name)
			if !antiForgery.MatchString(lower) && !placeholder(h.Value) {
				hasLogin = true
				known[name] = !strings.Contains(lower, "consent")
			}
			continue
		}
		for c := range strings.SplitSeq(h.Value, ";") {
			if strings.TrimSpace(c) == "" {
				continue
			}
			name, value := cutPair(strings.TrimSpace(c))
			removedName := "Cookie " + strings.TrimSpace(name)
			removed = append(removed, removedName)
			if antiForgery.MatchString(name) || placeholder(value) {
				continue
			}
			hasLogin = true
			if lower := strings.ToLower(strings.TrimSpace(name)); loginName(lower) {
				known[removedName] = !strings.Contains(lower, "consent")
			}
		}
	}
	return rest, removed, known, hasLogin
}

func placeholder(v string) bool {
	words := strings.Fields(strings.ToLower(strings.Trim(v, `" `)))
	return len(words) == 0 || len(words) == 1 && authSchemes[words[0]] ||
		slices.Contains([]string{"null", "undefined", "none", "false"}, words[len(words)-1])
}
