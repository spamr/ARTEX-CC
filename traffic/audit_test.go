package traffic

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/gorilla/websocket"
)

type fakeAuditor struct {
	mu     sync.Mutex
	events []audit.Event
}

func (f *fakeAuditor) Emit(stream audit.Stream, ev audit.Event) error {
	if stream != audit.StreamTarget {
		panic("proxy event on stream " + string(stream))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAuditor) Alert(stream audit.Stream, a audit.Alert) error {
	return f.Emit(stream, a.Event())
}

func (f *fakeAuditor) wait(t *testing.T, name string, n int) []audit.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		var got []audit.Event
		for _, ev := range f.events {
			if ev.Name == name {
				got = append(got, ev)
			}
		}
		f.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d %s events, want %d", len(got), name, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fakeAuditor) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ev := range f.events {
		if ev.Name == name {
			n++
		}
	}
	return n
}

func proxyClient(t *testing.T, tr *Traffic) *http.Client {
	t.Helper()
	proxyURL, _ := url.Parse("http://" + tr.Addr())
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test target and proxy CA
		DisableKeepAlives: true,
	}}
}

// A recorded exchange is written to target.jsonl as one artex.http record
// whose exchange id resolves in the index, with the query value redacted.
func TestProxyEmitsHTTPEvent(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("missing"))
	}))
	t.Cleanup(target.Close)
	tr := startProxy(t)
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{Dir: dir, Heartbeat: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetAudit(log)

	req, _ := http.NewRequest(http.MethodPost, target.URL+"/api/users/12345/ResetTokenAbcdefghijklmnopQR?token=s3cret", nil)
	req.Header.Set("User-Agent", "audit-test/1")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	tr.SetAudit(nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(filepath.Join(dir, "target.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	if len(recs) != 1 {
		t.Fatalf("target stream has %d records, want 1: %v", len(recs), recs)
	}
	rec := recs[0]
	u, _ := url.Parse(target.URL)
	port, _ := strconv.Atoi(u.Port())
	want := map[string]any{
		"event_name":                audit.EventHTTP,
		"artex.stream":              "target",
		"severity_text":             "INFO",
		"http.request.method":       "POST",
		"url.full":                  "http://" + u.Host + "/api/users/{id}/{token}?token=REDACTED",
		"url.scheme":                "http",
		"url.template":              "/api/users/{id}/{token}",
		"server.address":            u.Hostname(),
		"server.port":               float64(port),
		"http.response.status_code": float64(404),
		"http.request.body.size":    float64(0),
		"http.response.body.size":   float64(len("missing")),
		"user_agent.original":       "audit-test/1",
		"error.type":                "404",
		"body":                      "POST http://" + u.Host + "/api/users/{id}/{token}?token=REDACTED 404",
	}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %#v, want %#v", k, rec[k], v)
		}
	}
	if _, ok := rec["artex.registered_domain"]; ok {
		t.Errorf("registered domain set for an IP address: %v", rec["artex.registered_domain"])
	}
	if d, ok := rec["artex.duration_ns"].(float64); !ok || d <= 0 {
		t.Errorf("artex.duration_ns = %v, want a positive duration", rec["artex.duration_ns"])
	}
	id, _ := rec["artex.exchange_id"].(string)
	if ok, err := tr.Exists(id); err != nil || !ok {
		t.Errorf("exchange %q does not resolve: %v", id, err)
	}
}

// A tunnel copied as raw bytes, which leaves no exchange, yields one
// artex.tunnel event, and one whose content is recorded none.
func TestProxyEmitsRawTunnelEvent(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			if c, err := new(websocket.Upgrader).Upgrade(w, r, nil); err == nil {
				_, _, _ = c.ReadMessage()
				c.Close()
			}
		}
	}))
	t.Cleanup(target.Close)
	host := strings.TrimPrefix(target.URL, "http://")
	request := func(header string) string {
		return "GET / HTTP/1.1\r\nHost: " + host + "\r\n" + header + "Connection: close\r\n\r\n"
	}
	split := func(s string) []string { return []string{s[:9], s[9:]} }
	for _, tc := range []struct {
		name  string
		plain bool // a request before the CONNECT on the same connection
		parts []string
		raw   bool
	}{
		{"whole request", false, []string{request("")}, false},
		{"WebSocket", false, []string{upgradeRequest(host, "/")}, false},
		{"split request", false, split(request("")), false},
		{"split WebSocket", false, split(upgradeRequest(host, "/")), false},
		{"long header", false, []string{request("Cookie: a=" + strings.Repeat("x", 6000) + "\r\n")}, false},
		{"malformed header", false, []string{request("no colon\r\n")}, true},
		{"empty line first", false, []string{"\r\n" + request("")}, true},
		{"after a plain request", true, split(request("")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := startProxy(t)
			fa := &fakeAuditor{}
			tr.SetAudit(fa)
			c, err := net.Dial("tcp", tr.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(c)
			if tc.plain {
				_, _ = fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %[1]s\r\n\r\n", host)
				if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusOK {
					t.Fatalf("plain request: %v, %v", res, err)
				}
			}
			_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", host)
			if res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT: %v, %v", res, err)
			}
			for i, p := range tc.parts {
				if i > 0 {
					time.Sleep(100 * time.Millisecond)
				}
				_, _ = io.WriteString(c, p)
			}
			if _, err := http.ReadResponse(br, nil); err != nil {
				t.Fatalf("no answer from the target: %v", err)
			}
			c.Close()
			waitFor(t, "the stream has ended", func() bool { return nothingOpen(tr) })
			if !tc.raw {
				fa.wait(t, audit.EventHTTP, 1)
				time.Sleep(100 * time.Millisecond)
				if n := fa.count(audit.EventTunnel); n != 0 {
					t.Errorf("%d tunnel events for a recorded exchange", n)
				}
				return
			}
			ev := fa.wait(t, audit.EventTunnel, 1)[0]
			time.Sleep(100 * time.Millisecond)
			name, port, _ := net.SplitHostPort(host)
			if n := fa.count(audit.EventTunnel); n != 1 || ev.Attrs["artex.tunnel.reason"] != TunnelReasonRawBytes || ev.Attrs["server.address"] != name ||
				fmt.Sprint(ev.Attrs["server.port"]) != port || ev.Attrs["client.address"] != "127.0.0.1" {
				t.Errorf("%d tunnel events, the first %+v", n, ev)
			}
		})
	}
}
