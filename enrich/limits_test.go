package enrich

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const maxReturned = 1 << 20

func returned(t *testing.T, r *Result) int {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

func texts(r *Result) []string {
	var out []string
	for _, f := range r.Facts {
		out = append(out, f.Text)
	}
	return out
}

func probe(t *testing.T, srv *httptest.Server, inScope func(string) (bool, string)) *Result {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	r, err := EnrichService(t.Context(), u.Hostname(), port, u.Scheme, inScope)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEnrichServiceCutsLongValues(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("<", 80_000)
	for _, tc := range []struct {
		name   string
		answer http.HandlerFunc
		want   []string
	}{
		{"one header", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", long) }, []string{"header Server: <"}},
		{"every header", func(w http.ResponseWriter, _ *http.Request) {
			for _, name := range techHeaders {
				w.Header().Set(name, long[:9_000])
			}
		}, []string{"header Server: <", "header Via: <"}},
		{"redirect followed", func(w http.ResponseWriter, r *http.Request) {
			if len(r.URL.Path) < 100 {
				w.Header().Set("Location", "/"+long[:50_000])
				w.WriteHeader(http.StatusFound)
			}
		}, []string{"redirect -> http"}},
		{"redirect refused", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://other.test/"+long)
			w.WriteHeader(http.StatusFound)
		}, []string{"redirect to http://other.test/"}},
		{"title and generator", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "<title>", strings.Repeat("&", 30_000), "</title><meta name='generator' content='", long[:20_000], "'>")
		}, []string{"title: &", "generator: <"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.answer)
			defer srv.Close()
			r := probe(t, srv, func(host string) (bool, string) { return host != "other.test", "no rule" })
			if n := returned(t, r); n > maxReturned {
				t.Errorf("result of %d bytes", n)
			}
			for _, want := range tc.want {
				i := slices.IndexFunc(texts(r), func(s string) bool { return strings.HasPrefix(s, want) })
				if i < 0 {
					t.Errorf("no fact %q", want)
				} else if !strings.Contains(r.Facts[i].Text, "... [truncated, ") {
					t.Errorf("fact %q of %d bytes does not say that it was cut", want, len(r.Facts[i].Text))
				}
			}
			if r.Note != incomplete {
				t.Errorf("note = %q", r.Note)
			}
			if tc.name == "redirect refused" && !strings.HasSuffix(texts(r)[1], "not followed: out of scope (no rule)") {
				t.Errorf("the reason is missing: %q", texts(r)[1][len(texts(r)[1])-100:])
			}
		})
	}
}

func TestEnrichServiceRefusesHugeHeaders(t *testing.T) {
	t.Parallel()
	for name, header := range map[string]func(http.Header){
		"one value":   func(h http.Header) { h.Set("Server", strings.Repeat("<", 2*maxHeaderBytes)) },
		"many values": func(h http.Header) { h["X-A"] = slices.Repeat([]string{"b"}, maxHeaderBytes/4) },
		"many names": func(h http.Header) {
			for i := range maxHeaderBytes / 8 {
				h.Set("X-"+strconv.Itoa(i), "")
			}
		},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" || r.URL.Path == "" {
				http.Redirect(w, r, "/"+strings.Repeat("a", 20_000), http.StatusFound)
				return
			}
			header(w.Header())
		}))
		r := probe(t, srv, nil)
		srv.Close()
		if len(r.Facts) != 1 || !strings.HasPrefix(r.Facts[0].Text, "HTTP probe failed: Get ") || !strings.Contains(r.Facts[0].Text, "headers exceeded") || r.Note != incomplete {
			t.Errorf("%s: %.300v", name, r.Facts)
		}
		if n := len(r.Facts[0].Text); n > 2*maxValueLen {
			t.Errorf("%s: error of %d bytes", name, n)
		}
	}
}

func TestEnrichServiceKeepsOrdinaryAnswersWhole(t *testing.T) {
	t.Parallel()
	login := "/login?SAMLRequest=" + strings.Repeat("fZJNT%2B", 400)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "" {
			http.Redirect(w, r, login, http.StatusFound)
			return
		}
		w.Header().Set("Server", "nginx/1.25.3 (Ubuntu) <internal>")
		w.Header().Set("Via", strings.Repeat("1.1 proxy.example.com (squid), ", 60)+"end")
		w.Header().Set("Content-Security-Policy", "script-src "+strings.Repeat("https://cdn.example.com ", 1000))
		for i := range 15 {
			w.Header().Add("Set-Cookie", fmt.Sprintf("session%d=%s", i, strings.Repeat("v", 4000)))
		}
		fmt.Fprint(w, "<title>"+strings.Repeat("Käse & Brot 密码 ", 200)+"end</title>")
	}))
	defer srv.Close()
	r := probe(t, srv, nil)
	want := []string{
		"status 200",
		"redirect -> " + srv.URL + login,
		"header Server: nginx/1.25.3 (Ubuntu) <internal>",
		"header Via: " + strings.Repeat("1.1 proxy.example.com (squid), ", 60) + "end",
		"title: " + strings.Repeat("Käse & Brot 密码 ", 200) + "end",
	}
	if got := texts(r); !slices.Equal(got, want) || r.Note != "" {
		t.Errorf("facts %q, note %q", got, r.Note)
	}
}

func TestCutKeepsCharactersWhole(t *testing.T) {
	t.Parallel()
	whole := strings.Repeat("密", maxValueLen)
	if got := cut(whole); got != whole {
		t.Errorf("%d characters were cut", maxValueLen)
	}
	if got, want := cut(whole+"码"), whole+fmt.Sprintf("... [truncated, %d bytes total]", 3*maxValueLen+3); got != want {
		t.Errorf("got the end %q", got[len(got)-60:])
	}
}

func TestEnrichServiceClosesConnections(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if s == http.StateClosed {
			delete(open, c)
		} else {
			open[c] = true
		}
	}
	srv.Start()
	defer srv.Close()
	for range 5 {
		probe(t, srv, nil)
	}
	left := -1
	for range 200 {
		mu.Lock()
		left = len(open)
		mu.Unlock()
		if left == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d connections are still open after the probes", left)
}

func TestEnrichServiceCertificateNames(t *testing.T) {
	t.Parallel()
	numbered := func(n int) (names []string) {
		for i := range n {
			names = append(names, fmt.Sprintf("host-%d.customer.example.com", i))
		}
		return names
	}
	for _, tc := range []struct {
		names      []string
		kept       int
		note       string
		assetsLike int
	}{
		{numbered(400), 400, "", 400},
		{numbered(3000), maxCertNames, "2500 of 3000 certificate names", maxCertNames},
		{append(numbered(1), strings.Repeat("<", 100_000), "last.example.com"), 3, incomplete, 2},
		{slices.Repeat([]string{strings.Repeat("<", 1000)}, 200), 9, "191 of 200 certificate names", 0},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"}, NotAfter: time.Now().Add(time.Hour), DNSNames: tc.names,
		}, &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		srv.StartTLS()
		r := probe(t, srv, nil)
		srv.Close()
		kept := 0
		for _, text := range texts(r) {
			if strings.HasPrefix(text, "TLS SAN=") {
				kept++
			}
		}
		if kept != tc.kept || len(r.Assets) != tc.assetsLike || !strings.HasSuffix(r.Note, tc.note) || (tc.note == "") != (r.Note == "") {
			t.Errorf("%d names: kept %d and %d assets, note %q", len(tc.names), kept, len(r.Assets), r.Note)
		}
		if n := returned(t, r); n > maxReturned {
			t.Errorf("%d names: result of %d bytes", len(tc.names), n)
		}
	}
}

// answerDNS points net.DefaultResolver at a DNS server on loopback.
func answerDNS(t *testing.T, answer func(dnsmessage.Type) []dnsmessage.ResourceBody) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old; ln.Close() })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
	}}
	serve := func(c net.Conn) {
		defer c.Close()
		for {
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(size[:]))
			var m dnsmessage.Message
			if _, err := io.ReadFull(c, q); err != nil || m.Unpack(q) != nil {
				return
			}
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			h := dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: m.Questions[0].Type, Class: dnsmessage.ClassINET}
			for _, body := range answer(h.Type) {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: body})
			}
			out, err := m.Pack()
			if err != nil || len(out) > 65535 {
				t.Errorf("answer of %d bytes: %v", len(out), err)
				return
			}
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
}

func dnsRecords(address, name, text int, longText string) func(dnsmessage.Type) []dnsmessage.ResourceBody {
	suffix := strings.Repeat(strings.Repeat("s", 59)+".", 4)
	return func(typ dnsmessage.Type) (out []dnsmessage.ResourceBody) {
		n := name
		switch typ {
		case dnsmessage.TypeAAAA:
			n = address
		case dnsmessage.TypeTXT:
			n = text
		case dnsmessage.TypeA, dnsmessage.TypeCNAME:
			n = 0
		}
		for i := range n {
			host := dnsmessage.MustNewName(fmt.Sprintf("h%04d.%s", i, suffix))
			switch typ {
			case dnsmessage.TypeAAAA:
				out = append(out, &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)}})
			case dnsmessage.TypeMX:
				out = append(out, &dnsmessage.MXResource{Pref: 10, MX: host})
			case dnsmessage.TypeNS:
				out = append(out, &dnsmessage.NSResource{NS: host})
			case dnsmessage.TypePTR:
				out = append(out, &dnsmessage.PTRResource{PTR: host})
			case dnsmessage.TypeTXT:
				var parts []string
				for s := longText; s != ""; s = s[min(len(s), 255):] {
					parts = append(parts, s[:min(len(s), 255)])
				}
				out = append(out, &dnsmessage.TXTResource{TXT: parts})
			}
		}
		return out
	}
}

func TestEnrichDomainBounded(t *testing.T) {
	answerDNS(t, dnsRecords(2000, 2500, 6, strings.Repeat("<", 10_000)))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := EnrichDomain(ctx, "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if n := returned(t, r); n > maxReturned {
		t.Errorf("result of %d bytes", n)
	}
	kept := map[string]int{}
	for _, text := range texts(r) {
		kind, _, _ := strings.Cut(text, " ")
		kept[kind]++
	}
	for kind, want := range map[string]int{"AAAA": maxRecords, "MX": maxRecords, "NS": maxRecords, "TXT": 2, "reverse-dns": maxReverseLookups * maxReverseNames} {
		if kept[kind] != want {
			t.Errorf("%d facts of %s, want %d", kept[kind], kind, want)
		}
	}
	if len(r.Assets) != maxRecords {
		t.Errorf("%d assets, want %d", len(r.Assets), maxRecords)
	}
	for _, want := range []string{"1900 of 2000 AAAA records", "2400 of 2500 MX records", "2400 of 2500 NS records", "4 of 6 TXT records", "1968 of 2000 reverse lookups", "2490 of 2500 reverse names of 2001:db8::"} {
		if !strings.Contains(r.Note, want) {
			t.Errorf("note lacks %q: %.400s", want, r.Note)
		}
	}
	if !strings.Contains(strings.Join(texts(r), "\n"), "<... [truncated, 10000 bytes total]") {
		t.Error("the long TXT record does not say that it was cut")
	}

	if r, err = EnrichIP(t.Context(), "192.0.2.1"); err != nil || len(r.Facts) != maxRecords || len(r.Assets) != maxRecords || !strings.HasSuffix(r.Note, "2400 of 2500 PTR records") {
		t.Errorf("PTR: %d facts, %d assets, note %q, %v", len(r.Facts), len(r.Assets), r.Note, err)
	}
}

func TestEnrichDomainKeepsOrdinaryAnswersWhole(t *testing.T) {
	dkim := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjAN", 90)
	answerDNS(t, dnsRecords(16, 8, 60, dkim))
	r, err := EnrichDomain(t.Context(), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Facts) != 16+8+8+60+16*8 || r.Note != "" || !slices.Contains(texts(r), "TXT "+dkim) {
		t.Errorf("%d facts, note %q", len(r.Facts), r.Note)
	}
}
