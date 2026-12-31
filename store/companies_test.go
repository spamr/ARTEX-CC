package store

import (
	"strings"
	"testing"
)

func TestCompanyNKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"Example Corp", "example corp"},
		{"  Example   Corp  ", "example corp"},
		{"ACME", "acme"},
		{"", ""},
		{"  ", ""},
		{"Some  Multi   Space   Name", "some multi space name"},
	}
	for _, tt := range tests {
		got := companyNKey(tt.input)
		if got != tt.want {
			t.Errorf("companyNKey(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestClassifyScopeLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "domain"},
		{"sub.example.com", "domain"},
		{"10.10.10.1", "ip"},
		{"192.168.0.0/16", "cidr"},
		{"10.0.0.0/8", "cidr"},
		{"some keyword", "keyword"},
		{"singleword", "keyword"},
		{"::1", "ip"},
		{"10.0.0.5:443", "ip"},
		{"https://10.0.0.5:8443/login", "ip"},
		{"[2001:db8::1]:443", "ip"},
		{"https://example.com/app", "domain"},
		{"https://juiceshop:3000", "domain"},
		{"see https://example.com", "keyword"},
	}
	for _, tt := range tests {
		got := classifyScopeLine(tt.input)
		if got != tt.want {
			t.Errorf("classifyScopeLine(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestParseScopeLine(t *testing.T) {
	t.Parallel()

	t.Run("domain", func(t *testing.T) {
		r, err := ParseScopeLine("domain", "Example.COM.")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Domain != "example.com" {
			t.Errorf("Domain = %q, want %q", r.Domain, "example.com")
		}
		if r.Kind != "domain" {
			t.Errorf("Kind = %q, want %q", r.Kind, "domain")
		}
	})

	t.Run("domain wildcard", func(t *testing.T) {
		r, err := ParseScopeLine("domain", "*.Example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Domain != "*.example.com" {
			t.Errorf("Domain = %q, want %q", r.Domain, "*.example.com")
		}
		for _, host := range []string{"api.example.com", "a.b.example.com"} {
			if !matchesDomain(host, r.Domain) {
				t.Errorf("matchesDomain(%q, %q) = false, want true", host, r.Domain)
			}
		}
		for _, host := range []string{"example.com", "notexample.com"} {
			if matchesDomain(host, r.Domain) {
				t.Errorf("matchesDomain(%q, %q) = true, want false", host, r.Domain)
			}
		}
	})

	t.Run("domain wildcard invalid", func(t *testing.T) {
		for _, v := range []string{"*.", "*..", "*", "*.*.example.com", "api.*.example.com", "*example.com"} {
			if _, err := ParseScopeLine("domain", v); err == nil {
				t.Errorf("ParseScopeLine(%q): expected error", v)
			}
		}
	})

	t.Run("domain public suffix", func(t *testing.T) {
		for _, v := range []string{"co.uk", "*.com", "*.co.uk", "github.io", "*.github.io", "COM.",
			"np", "*.np", "*.mm", "*.kh", "ck", "kawasaki.jp", "*.compute.amazonaws.com", "*.公司.cn", "*.xn--55qx5d.cn"} {
			if _, err := ParseScopeLine("domain", v); err == nil || !strings.Contains(err.Error(), "public suffix") {
				t.Errorf("ParseScopeLine(%q) = %v, want public suffix error", v, err)
			}
		}
		for _, v := range []string{"example.co.uk", "*.example.com", "app.github.io", "juiceshop", "corp.local",
			"example.com.np", "city.kawasaki.jp", "*.例え.jp"} {
			if _, err := ParseScopeLine("domain", v); err != nil {
				t.Errorf("ParseScopeLine(%q): unexpected error %v", v, err)
			}
		}
	})

	t.Run("cidr too broad", func(t *testing.T) {
		for _, v := range []string{"0.0.0.0/0", "128.0.0.0/1", "10.0.0.0/7", "::/0", "2000::/3", "2001:db8::/31",
			"::ffff:0.0.0.0/96", "::ffff:8.0.0.0/104", "8.0.0.0/8", "11.0.0.0/8", "17.0.0.0/12"} {
			if _, err := ParseScopeLine("cidr", v); err == nil || !strings.Contains(err.Error(), "too broad") {
				t.Errorf("ParseScopeLine(%q) = %v, want too broad error", v, err)
			}
		}
		for _, v := range []string{"10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10", "192.168.0.0/16",
			"8.8.0.0/16", "::ffff:10.0.0.0/104", "::ffff:8.8.8.0/120", "2001:db8::/32"} {
			if _, err := ParseScopeLine("cidr", v); err != nil {
				t.Errorf("ParseScopeLine(%q): unexpected error %v", v, err)
			}
		}
	})

	t.Run("domain invalid", func(t *testing.T) {
		_, err := ParseScopeLine("domain", "has spaces")
		if err == nil {
			t.Error("expected error for invalid domain")
		}
	})

	t.Run("url and port", func(t *testing.T) {
		for _, tc := range []struct{ kind, value, domain, net string }{
			{"domain", "https://example.com", "example.com", ""},
			{"domain", "https://App.example.com:8443/x", "app.example.com", ""},
			{"domain", "example.com:8443", "example.com", ""},
			{"domain", "example.com/app", "example.com", ""},
			{"ip", "10.0.0.5:443", "", "10.0.0.5/32"},
			{"ip", "https://[2001:db8::1]/", "", "2001:db8::1/128"},
		} {
			r, err := ParseScopeLine(tc.kind, tc.value)
			if err != nil || r.Domain != tc.domain || r.Net != tc.net || r.Raw != tc.value {
				t.Errorf("ParseScopeLine(%s, %q) = %+v, %v, want domain %q net %q", tc.kind, tc.value, r, err, tc.domain, tc.net)
			}
		}
	})

	t.Run("names no one host", func(t *testing.T) {
		for _, v := range []string{"user@example.com", "https://example.com@evil.test/", "example.com:80@evil.test", "evil.test/x@example.com",
			`https://evil.test\.example.com/`, "evil.test?.example.com", "evil.test#.example.com", "evil.test,example.com",
			"example.com/24", "10.0.0.1-20", "127.1", "https://[::1%25.example.com]/", "https:/example.com"} {
			if classifyScopeLine(v) == "keyword" {
				t.Errorf("%q is taken for a keyword", v)
				continue
			}
			if r, err := ParseScopeLine(classifyScopeLine(v), v); err == nil {
				t.Errorf("%q = %+v, want an error", v, r)
			}
		}
	})

	t.Run("domain empty", func(t *testing.T) {
		_, err := ParseScopeLine("domain", "")
		if err == nil {
			t.Error("expected error for empty value")
		}
	})

	t.Run("ip v4", func(t *testing.T) {
		r, err := ParseScopeLine("ip", "10.10.10.1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Net != "10.10.10.1/32" {
			t.Errorf("Net = %q, want %q", r.Net, "10.10.10.1/32")
		}
	})

	t.Run("ip v6", func(t *testing.T) {
		r, err := ParseScopeLine("ip", "::1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Net != "::1/128" {
			t.Errorf("Net = %q, want %q", r.Net, "::1/128")
		}
	})

	t.Run("ip invalid", func(t *testing.T) {
		_, err := ParseScopeLine("ip", "not-an-ip")
		if err == nil {
			t.Error("expected error for invalid IP")
		}
	})

	t.Run("cidr", func(t *testing.T) {
		r, err := ParseScopeLine("cidr", "10.0.0.0/8")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Net != "10.0.0.0/8" {
			t.Errorf("Net = %q, want %q", r.Net, "10.0.0.0/8")
		}
	})

	t.Run("cidr invalid", func(t *testing.T) {
		_, err := ParseScopeLine("cidr", "not-a-cidr")
		if err == nil {
			t.Error("expected error for invalid CIDR")
		}
	})

	t.Run("keyword", func(t *testing.T) {
		r, err := ParseScopeLine("keyword", "some value")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Value != "some value" {
			t.Errorf("Value = %q, want %q", r.Value, "some value")
		}
	})

	t.Run("icp", func(t *testing.T) {
		r, err := ParseScopeLine("icp", "icp-123")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Value != "icp-123" {
			t.Errorf("Value = %q, want %q", r.Value, "icp-123")
		}
	})

	t.Run("unsupported kind", func(t *testing.T) {
		_, err := ParseScopeLine("unknown", "value")
		if err == nil {
			t.Error("expected error for unsupported kind")
		}
	})
}
