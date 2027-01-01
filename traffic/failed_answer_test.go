package traffic

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// rawAnswer has the target send answer as it is and close the connection.
func rawAnswer(w http.ResponseWriter, answer string) {
	if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
		_, _ = io.WriteString(c, answer)
		_ = c.Close()
	}
}

func recordedPaths(t *testing.T, tr *Traffic) (paths []string) {
	t.Helper()
	for _, e := range pageAll(t, tr, PageQuery{RespMin: -1, RespMax: -1}) {
		u, err := url.Parse(e.URL)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, u.Path)
	}
	return paths
}

// A failed request gets a 502 that says why, over plain HTTP and TLS alike.
// Neither the target's answer nor the client's URL stops the recording of what
// follows.
func TestFailedAnswerSaysWhy(t *testing.T) {
	answers := map[string]struct{ raw, want string }{
		"/status":                 {"HTTP/1.1 banana\r\n\r\n", `malformed HTTP status code "banana"`},
		"/header":                 {"HTTP/1.1 200 OK\r\nno colon\r\n\r\n", "malformed MIME header"},
		"/long":                   {"HTTP/1.1 " + strings.Repeat("a", 9000) + "\r\n\r\n", "malformed HTTP"},
		"/chunk":                  {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\n", "invalid byte in chunk length"},
		"/short":                  {"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello", "unexpected EOF"},
		"/malformed/http2/closed": {"", "EOF"},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a, ok := answers[r.URL.Path]; ok {
			rawAnswer(w, a.raw)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	for _, base := range []string{plain.URL, secure.URL} {
		for path, a := range answers {
			t.Run(base[:5]+path, func(t *testing.T) {
				logs := liveLogs(t)
				tr := startProxy(t)
				client := proxyClient(t, tr)
				client.Transport.(*http.Transport).DisableKeepAlives = false
				t.Cleanup(client.CloseIdleConnections)
				fetch := func(path string) (int, string) {
					t.Helper()
					res, err := client.Get(base + path)
					if err != nil {
						t.Fatal(err)
					}
					defer res.Body.Close()
					body, err := io.ReadAll(res.Body)
					if err != nil {
						t.Fatal(err)
					}
					return res.StatusCode, string(body)
				}
				host := strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://")
				code, body := fetch(path + "?token=s3cret")
				if code != http.StatusBadGateway || !strings.HasPrefix(body, "ARTEX recording proxy: the request to "+host+" failed and was not recorded: ") || !strings.Contains(body, a.want) || !strings.Contains(body, "SOCKS5") || len(body) > 700 {
					t.Errorf("got %d %q, want a 502 with %q", code, body, a.want)
				}
				if out := logs.String(); !strings.Contains(out, "request through the recording proxy failed") || !strings.Contains(out, "token=REDACTED") || strings.Contains(out, "s3cret") {
					t.Errorf("log = %s", out)
				}
				for range 3 {
					if code, body := fetch("/after"); code != http.StatusOK || body != "ok" {
						t.Errorf("the next request got %d %q", code, body)
					}
				}
				if got := recordedPaths(t, tr); len(got) != 3 {
					t.Errorf("recorded %v, want the 3 that followed", got)
				}
			})
		}
	}
}

// An event stream that breaks off does not look complete.
func TestFailedStreamIsNotHidden(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rawAnswer(w, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: x\n\n\r\n")
	}))
	t.Cleanup(target.Close)
	res, err := proxyClient(t, startProxy(t)).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if n, err := io.Copy(io.Discard, res.Body); err == nil {
		t.Errorf("%d bytes ended without an error", n)
	}
}

// openHTTP2 opens a tunnel to target that carries HTTP/2.
func openHTTP2(t *testing.T, tr *Traffic, target string) http.RoundTripper {
	t.Helper()
	c, _ := openConnect(t, tr, target)
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // test target
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cc, err := new(http2.Transport).NewClientConn(tc) //nolint:staticcheck // one connection, which net/http hides
	if err != nil {
		t.Fatal(err)
	}
	return cc
}

// A client may send more requests at once over HTTP/2 than the target takes,
// also as the first ones on the connection: they wait for their turn.
func TestRequestsPastTheTargetsStreamLimit(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, r.Proto)
	}))
	target.EnableHTTP2 = true
	target.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 8}
	target.StartTLS()
	t.Cleanup(target.Close)
	tr := startProxy(t)
	cc := openHTTP2(t, tr, strings.TrimPrefix(target.URL, "https://"))
	for round := range 2 {
		var wg sync.WaitGroup
		for i := range 40 {
			wg.Go(func() {
				req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/%d", target.URL, i), nil)
				res, err := cc.RoundTrip(req)
				if err != nil {
					t.Errorf("round %d: %v", round, err)
					return
				}
				defer res.Body.Close()
				if body, err := io.ReadAll(res.Body); res.StatusCode != http.StatusOK || string(body) != "HTTP/2.0" {
					t.Errorf("round %d: %d %q, %v", round, res.StatusCode, body, err)
				}
			})
		}
		wg.Wait()
	}
	if n, err := tr.Count(); n != 80 || err != nil {
		t.Errorf("recorded %d exchanges, %v, want 80", n, err)
	}
}

// A target that ends an HTTP/2 connection finishes the requests it took. The
// others are not sent on that connection again, and the client's next
// connection works.
func TestTargetEndsHTTP2Connection(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/9") {
			w.Header().Set("Connection", "close") // sends a GOAWAY
			return
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = io.WriteString(w, "ok")
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	t.Cleanup(target.Close)
	tr := startProxy(t)
	client := proxyClient(t, tr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	t.Cleanup(client.CloseIdleConnections)
	var ok, failed atomic.Int32
	for range 5 {
		var wg sync.WaitGroup
		for i := range 40 {
			wg.Go(func() {
				res, err := client.Get(fmt.Sprintf("%s/%d", target.URL, i))
				if err != nil {
					t.Error(err)
					return
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				switch {
				case res.StatusCode == http.StatusOK:
					ok.Add(1)
				case strings.Contains(string(body), "the target closed the HTTP/2 connection"):
					failed.Add(1)
				default:
					t.Errorf("got %d %q", res.StatusCode, body)
				}
			})
		}
		wg.Wait()
	}
	t.Logf("%d requests answered, %d failed", ok.Load(), failed.Load())
	if n, err := tr.Count(); n != int(ok.Load()) || err != nil {
		t.Errorf("recorded %d exchanges, %v, want %d", n, err, ok.Load())
	}
}

// A Location that is not a valid URL reaches the client and the record as the
// target sent it.
func TestUnreadableLocationIsRecorded(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.Header.Get("X-To"))
		w.WriteHeader(http.StatusFound)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	t.Cleanup(target.Close)
	plain := httptest.NewServer(target.Config.Handler)
	t.Cleanup(plain.Close)
	for _, tc := range []struct {
		name, url string
		h2        bool
	}{{"http", plain.URL, false}, {"https", target.URL, false}, {"h2", target.URL, true}} {
		t.Run(tc.name, func(t *testing.T) {
			tr := startProxy(t)
			transport := proxyClient(t, tr).Transport.(*http.Transport)
			transport.ForceAttemptHTTP2 = tc.h2
			for _, to := range []string{"/a%zz", "http://[bad", "/ok"} {
				req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
				req.Header.Set("X-To", to)
				res, err := transport.RoundTrip(req) // a Client would fail on it
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if got := res.Header.Get("Location"); res.StatusCode != http.StatusFound || got != to {
					t.Errorf("got %d to %q, want %q", res.StatusCode, got, to)
				}
				id := pageAll(t, tr, PageQuery{})[0].ID
				if _, resp, err := tr.Get(id); err != nil || !strings.Contains(resp, "Location: "+to) {
					t.Errorf("recorded %q, %v, want a Location %q", resp, err, to)
				}
			}
			if n, _ := tr.Count(); n != 3 {
				t.Errorf("recorded %d exchanges, want 3", n)
			}
		})
	}
}
