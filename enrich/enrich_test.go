package enrich

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestEnrichDomainLocalhost(t *testing.T) {
	t.Parallel()
	r, err := EnrichDomain(context.Background(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Facts {
		if f.Source == "dns" && strings.Contains(f.Text, "127.0.0.1") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected A record 127.0.0.1 in facts; got %v", r.Facts)
	}
}

func TestEnrichIPLoopback(t *testing.T) {
	t.Parallel()
	r, err := EnrichIP(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Facts {
		if f.Source == "reverse-dns" && strings.Contains(f.Text, "PTR") {
			found = true
			break
		}
	}
	if !found {
		t.Logf("no PTR record for 127.0.0.1 (may depend on host config); facts: %v", r.Facts)
	}
}

func TestEnrichServiceHTTP(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>Test Page</title></head><body>hello</body></html>")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	r, err := EnrichService(context.Background(), host, port, "http", nil)
	if err != nil {
		t.Fatal(err)
	}

	var hasStatus, hasTitle bool
	for _, f := range r.Facts {
		if strings.Contains(f.Text, "status 200") {
			hasStatus = true
		}
		if strings.Contains(f.Text, "title: Test Page") {
			hasTitle = true
		}
	}
	if !hasStatus {
		t.Errorf("expected status 200 fact; got %v", r.Facts)
	}
	if !hasTitle {
		t.Errorf("expected title fact; got %v", r.Facts)
	}
}

func TestEnrichServiceHTTPS(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	r, err := EnrichService(context.Background(), host, port, "https", nil)
	if err != nil {
		t.Fatal(err)
	}

	var hasTLSCN, hasTLSIssuer bool
	for _, f := range r.Facts {
		if f.Source == "tls" && strings.HasPrefix(f.Text, "TLS CN=") {
			hasTLSCN = true
		}
		if f.Source == "tls" && strings.HasPrefix(f.Text, "TLS issuer=") {
			hasTLSIssuer = true
		}
	}
	if !hasTLSCN {
		t.Errorf("expected TLS CN fact; got %v", r.Facts)
	}
	if !hasTLSIssuer {
		t.Errorf("expected TLS issuer fact; got %v", r.Facts)
	}
}

func TestTechFingerprinting(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "Express")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	r, err := EnrichService(context.Background(), host, port, "http", nil)
	if err != nil {
		t.Fatal(err)
	}

	var hasServer, hasPoweredBy bool
	for _, f := range r.Facts {
		if strings.Contains(f.Text, "header Server: nginx/1.25.3") {
			hasServer = true
		}
		if strings.Contains(f.Text, "header X-Powered-By: Express") {
			hasPoweredBy = true
		}
	}
	if !hasServer {
		t.Errorf("expected Server header fact; got %v", r.Facts)
	}
	if !hasPoweredBy {
		t.Errorf("expected X-Powered-By header fact; got %v", r.Facts)
	}
}

func TestEnrichServiceRedirectScope(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<title>Target</title>")
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+tu.Port()+"/", http.StatusFound)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	for _, tc := range []struct {
		name  string
		allow bool
		want  string
	}{
		{"in scope", true, "title: Target"},
		{"out of scope", false, "redirect to http://localhost:" + tu.Port() + "/ not followed: out of scope (no rule)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			r, err := EnrichService(context.Background(), u.Hostname(), port, "http", func(host string) (bool, string) {
				asked = append(asked, host)
				return tc.allow, "no rule"
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(asked) != 1 || asked[0] != "localhost" {
				t.Errorf("scope asked for %v; want [localhost]", asked)
			}
			var found bool
			for _, f := range r.Facts {
				found = found || f.Text == tc.want
			}
			if !found {
				t.Errorf("missing fact %q; got %v", tc.want, r.Facts)
			}
		})
	}
}

func TestEnrichServiceIPv6(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<title>Six</title>")
	})}}
	srv.StartTLS()
	defer srv.Close()
	port := l.Addr().(*net.TCPAddr).Port
	r, err := EnrichService(context.Background(), "::1", port, "https", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range r.Facts {
		got[f.Text] = f.Parent
	}
	parent := net.JoinHostPort("::1", strconv.Itoa(port))
	if got["title: Six"] != parent || !slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Source == "tls" }) {
		t.Errorf("facts = %v, want the title and TLS details of %s", r.Facts, parent)
	}
}

func TestEnrichServiceDialControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "internal")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	defer func() { DialControl = nil }()
	var dialed []string
	DialControl = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		dialed = append(dialed, address)
		return errors.New("refused")
	}
	r, err := EnrichService(context.Background(), u.Hostname(), port, "http", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Facts {
		if strings.Contains(f.Text, "internal") {
			t.Fatalf("the probe reached a refused address: %v", r.Facts)
		}
	}
	if len(dialed) == 0 || dialed[0] != u.Host {
		t.Errorf("DialControl saw %v, want %s", dialed, u.Host)
	}
}
