package traffic

import (
	"slices"
	"testing"
)

func TestSplitLogin(t *testing.T) {
	rh := func(name, value string) ReplayHeader { return ReplayHeader{Name: name, Value: value} }
	for _, c := range []struct {
		name                 string
		headers              []ReplayHeader
		rest, removed, known []string
		hasLogin             bool
	}{
		{"login header and cookie", []ReplayHeader{rh("Authorization", "Bearer a"), rh("X-Csrf-Token", "c"), rh("Cookie", "sid=1; theme=dark"), rh("X-User-Id", "1"), rh("X-Sessid", "s"), rh("Referer", "/?token=t")},
			[]string{"X-User-Id", "X-Sessid", "Referer"}, []string{"Authorization", "X-Csrf-Token", "Cookie sid", "Cookie theme"}, []string{"Authorization", "Cookie sid"}, true},
		{"tracking cookie", []ReplayHeader{rh("Cookie", "_ga=1")}, nil, []string{"Cookie _ga"}, nil, true},
		{"unknown cookie", []ReplayHeader{rh("Cookie", "acme=1")}, nil, []string{"Cookie acme"}, nil, true},
		{"cookie without name", []ReplayHeader{rh("Cookie", "SECRETVALUE")}, nil, []string{"Cookie (without a name)"}, nil, true},
		{"padded base64 cookie", []ReplayHeader{rh("Cookie", "QUJDRA==")}, nil, []string{"Cookie (without a name)"}, nil, true},
		{"known cookie", []ReplayHeader{rh("Cookie", "connect.sid=1")}, nil, []string{"Cookie connect.sid"}, []string{"Cookie connect.sid"}, true},
		{"known cookie case and spaces", []ReplayHeader{rh("Cookie", "  SID =1")}, nil, []string{"Cookie SID"}, []string{"Cookie SID"}, true},
		{"csrf and placeholders", []ReplayHeader{rh("Cookie", "csrftoken=abc; sid="), rh("Authorization", "Bearer undefined"), rh("X-Csrf-Token", "abc")},
			nil, []string{"Cookie csrftoken", "Cookie sid", "Authorization", "X-Csrf-Token"}, nil, false},
		{"bare scheme placeholder", []ReplayHeader{rh("Authorization", `"BEARER"`)}, nil, []string{"Authorization"}, nil, false},
		{"header login and tracking cookie", []ReplayHeader{rh("Authorization", "Bearer real"), rh("Cookie", "_ga=1")},
			nil, []string{"Authorization", "Cookie _ga"}, []string{"Authorization"}, true},
		{"empty known cookie", []ReplayHeader{rh("Cookie", "sid=; _ga=1")}, nil, []string{"Cookie sid", "Cookie _ga"}, nil, true},
		{"consent cookie", []ReplayHeader{rh("Cookie", "_ga=1; CookieConsent=yes")}, nil, []string{"Cookie _ga", "Cookie CookieConsent"}, nil, true},
		{"consent header and known cookie", []ReplayHeader{rh("Consent-Session", "1"), rh("Cookie", "sid=1")},
			nil, []string{"Consent-Session", "Cookie sid"}, []string{"Cookie sid"}, true},
		{"dropped header", []ReplayHeader{rh("Proxy-Authorization", "Basic a"), rh("Host", "h")},
			[]string{"Proxy-Authorization", "Host"}, nil, nil, false},
	} {
		rest, removed, known, has := SplitLogin(c.headers)
		var gotRest, gotKnown []string
		for _, h := range rest {
			gotRest = append(gotRest, h.Name)
		}
		for name, ok := range known {
			if ok {
				gotKnown = append(gotKnown, name)
			}
		}
		slices.Sort(gotKnown)
		if !slices.Equal(gotRest, c.rest) || !slices.Equal(removed, c.removed) || !slices.Equal(gotKnown, c.known) || has != c.hasLogin {
			t.Errorf("%s: rest %q removed %q known %q has %v, want %q %q %q %v", c.name, gotRest, removed, gotKnown, has, c.rest, c.removed, c.known, c.hasLogin)
		}
	}
}
