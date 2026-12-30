package audit

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRegisteredDomain(t *testing.T) {
	for host, want := range map[string]string{
		"App.Example.co.uk.": "example.co.uk",
		"api.example.test":   "example.test",
		"example.com":        "example.com",
		"co.uk":              "",
		"github.io":          "",
		"a.b.Mine.github.io": "mine.github.io",
		"10.0.0.1":           "",
		"::1":                "",
		"localhost":          "",
		"":                   "",
	} {
		if got := RegisteredDomain(host); got != want {
			t.Errorf("RegisteredDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestCutHost(t *testing.T) {
	longest := strings.Repeat("a", 249) + ".com"
	for host, want := range map[string]string{
		"":            "",
		"example.com": "example.com",
		longest:       longest,
		"b" + longest: "…" + longest[3:],
		strings.Repeat("a.", 9000) + "Example.com": "…" + strings.Repeat(".a", 119) + ".Example.com",
	} {
		if got := CutHost(host); got != want {
			t.Errorf("CutHost(%.20q, %d bytes) = %q, want %q", host, len(host), got, want)
		}
	}
	for n := range 4 {
		got := CutHost(strings.Repeat("é", 300) + strings.Repeat("a", n))
		if !utf8.ValidString(got) || len(got) > maxHost {
			t.Errorf("cut to %d bytes: %q", len(got), got)
		}
	}
}
