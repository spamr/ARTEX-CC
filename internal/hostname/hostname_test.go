package hostname

import "testing"

func TestKnownSuffix(t *testing.T) {
	for _, c := range []struct {
		h    string
		want bool
	}{
		{"example.com", true},
		{"evil.co.uk", true},
		{"dc01.corp.htb", true},
		{"box.thm", true},
		{"exploit.py", true},
		{"notes.txt", false},
		{"ysoserial.jar", false},
		{"settings.ini", false},
	} {
		if got := KnownSuffix(c.h); got != c.want {
			t.Errorf("KnownSuffix(%q) = %v, want %v", c.h, got, c.want)
		}
	}
}

func TestFileExt(t *testing.T) {
	for _, c := range []struct {
		w    string
		want bool
	}{
		{"exploit.py", true},
		{"RUN.SH", true},
		{"loot.zip", true},
		{"/tmp/notes.md", true},
		{"evil.com", false},
		{"in.htb", false},
		{"Makefile", false},
	} {
		if got := FileExt(c.w); got != c.want {
			t.Errorf("FileExt(%q) = %v, want %v", c.w, got, c.want)
		}
	}
}

func TestASCII(t *testing.T) {
	for h, want := range map[string]string{
		"App.Example.COM.":    "app.example.com",
		"My_App.example":      "my_app.example",
		"*.Bücher.example":    "*.xn--bcher-kva.example",
		"BÜCHER.example.":     "xn--bcher-kva.example",
		"Istanbul.example":    "istanbul.example",
		"İstanbul.example":    "xn--istanbul-o0e.example",
		"_a.İstanbul.example": "_a.İstanbul.example",
		"２０３.0.113.7":         "203.0.113.7",
		"2001:DB8::1":         "2001:db8::1",
		"":                    "",
		"*.":                  "*",
	} {
		if got := ASCII(h); got != want {
			t.Errorf("ASCII(%q) = %q, want %q", h, got, want)
		}
	}
}

func TestLower(t *testing.T) {
	for h, want := range map[string]string{
		"App.Example.COM.":     "app.example.com.",
		"BÜCHER.example":       "bücher.example",
		"İstanbul.example":     "xn--istanbul-o0e.example",
		"www.İstanbul.EXAMPLE": "www.xn--istanbul-o0e.example",
		"_Ü.example":           "_ü.example",
		"2001:DB8::1":          "2001:db8::1",
	} {
		if got := Lower(h); got != want {
			t.Errorf("Lower(%q) = %q, want %q", h, got, want)
		}
	}
}

func TestPlain(t *testing.T) {
	for _, c := range []struct {
		h    string
		want bool
	}{
		{"example.com", true},
		{"App.Example.COM.", true},
		{"my_app", true},
		{"xn--bcher-kva.example", true},
		{"bücher.example", true},
		{"İstanbul.example", true},
		{"_a.İstanbul.example", false},
		{"10.0.0.5", true},
		{"2001:db8::1", true},
		{"::ffff:10.0.0.5", true},
		{"", false},
		{".", false},
		{"example.com..", false},
		{".example.com", false},
		{"*.example.com", false},
		{"example.com:80", false},
		{"[::1]", false},
		{"::1%eth0", false},
		{"::1%.example.com", false},
		{"user@example.com", false},
		{"example.com:80@evil.test", false},
		{"evil.test/.example.com", false},
		{"evil.test?.example.com", false},
		{"evil.test#.example.com", false},
		{`evil.test\.example.com`, false},
		{"evil.test%2f.example.com", false},
		{"evil.test／.example.com", false},
		{"evil.test\t.example.com", false},
		{"evil.test\n.example.com", false},
		{"2130706433", false},
		{"0x7f000001", false},
		{"0x7f.0.0.0x1", false},
		{"0177.0.0.1", false},
		{"127.1", false},
		{"127.0.0.1.", false},
		{"１２７.0.0.1", false},
		{"10.0.0.1-10.0.0.9", false},
		{"10.0.0.1-20", false},
		{"srv.10-0-0-1.example.com", true},
		{"10.0.0.0/24", false},
	} {
		if got := Plain(c.h); got != c.want {
			t.Errorf("Plain(%q) = %v, want %v", c.h, got, c.want)
		}
	}
}
