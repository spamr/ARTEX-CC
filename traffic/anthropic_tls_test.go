package traffic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func selfSignedServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "impostor"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// A request to an Anthropic host whose upstream certificate does not verify,
// self-signed or issued for another name, is never sent: the upstream never
// sees the credential, and nothing reaches the target store.
func TestAnthropicUnverifiedUpstreamRefused(t *testing.T) {
	var reached atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"id":"msg_1"}`))
	})
	impostor := selfSignedServer(t, handler)
	trusted := httptest.NewTLSServer(handler)
	t.Cleanup(trusted.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(trusted.URL, "https://"))
	wrongName := "https://localhost:" + port

	for name, base := range map[string]string{"self-signed": impostor.URL, "wrong name": wrongName} {
		t.Run(name, func(t *testing.T) {
			u, _ := url.Parse(base)
			tr, data, log := anthropicSetup(t, u.Host, false)
			res, err := proxyClient(t, tr).Do(anthropicRequest(t, base, false))
			if err == nil {
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != http.StatusBadGateway {
					t.Errorf("status %d %q, want the request refused", res.StatusCode, body)
				}
			}
			closeAudit(t, tr, log)
			if n := reached.Load(); n != 0 {
				t.Fatalf("the unverified upstream got %d requests", n)
			}
			if n, _ := tr.Count(); n != 0 {
				t.Errorf("target store has %d exchanges", n)
			}
			assertNotOnDisk(t, []string{testAPIKey, testOAuthToken}, tr.dir, data)
		})
	}
}

// A target's Connection header is forwarded and recorded as the client sent
// it; only Anthropic requests lose Connection: close upstream, and their
// record still shows it.
func TestConnectionHeaderKeptForTargets(t *testing.T) {
	var got atomic.Value
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(strings.Join(r.Header.Values("Connection"), ","))
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr := startProxy(t)
	req, _ := http.NewRequest(http.MethodGet, target.URL+"/page", nil)
	req.Header.Set("Connection", "close")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if v, _ := got.Load().(string); !strings.EqualFold(v, "close") {
		t.Errorf("target got Connection %q, want close", v)
	}
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for id == "" {
		rows, _ := tr.Search("127.0.0.1", 0, 10)
		if len(rows) > 0 {
			id = rows[0].ID
		} else if time.Now().After(deadline) {
			t.Fatal("exchange not recorded")
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	raw, _, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(raw), "connection: close") {
		t.Errorf("recorded request lacks Connection: close:\n%s", raw)
	}
}

func TestDropConnectionClose(t *testing.T) {
	for in, want := range map[string]string{"close": "", "Upgrade, close": "Upgrade", "keep-alive": "keep-alive"} {
		h := http.Header{"Connection": {in}}
		orig := dropConnectionClose(h)
		if got := h.Get("Connection"); got != want {
			t.Errorf("%q: Connection %q, want %q", in, got, want)
		}
		if (orig != nil) != strings.Contains(in, "close") {
			t.Errorf("%q: original %v", in, orig)
		}
	}
}

// A chat conversation's Anthropic request, sent with the proxy URL the web
// runner gives claude, goes to the anthropic store with its credentials
// masked and the tag stripped, and never to the target store.
func TestAnthropicThroughRunnerTag(t *testing.T) {
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","content":[{"type":"text","text":"COMPLETION-MARKER"}]}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, false)
	tr.SetTagKey([]byte("tag-key"))
	tagged, err := tr.TaggedProxyAddr("chat/0b7c6f1e-5d2a-4e8b-9c3f-1a2b3c4d5e6f")
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse(tagged)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the proxy's CA
	}}
	res, err := client.Do(anthropicRequest(t, api.URL, false))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	closeAudit(t, tr, log)
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("target store has %d exchanges", n)
	}
	lines := storeLines(t, data)
	if len(lines) != 1 {
		t.Fatalf("anthropic store has %d lines", len(lines))
	}
	h, _ := lines[0]["request_headers"].(map[string]any)
	if fmt.Sprint(h["X-Api-Key"]) != "["+maskedValue+"]" || fmt.Sprint(h["Authorization"]) != "[Bearer "+maskedValue+"]" {
		t.Errorf("stored request headers = %v", h)
	}
	if _, ok := h["Proxy-Authorization"]; ok {
		t.Errorf("the tag was stored: %v", h)
	}
	mac, _ := proxyURL.User.Password()
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken, mac}, tr.dir, data)
}

// A WebSocket upgrade to an Anthropic host is refused with 502 and never
// reaches upstream.
func TestAnthropicWebSocketRefused(t *testing.T) {
	var reached atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, false)
	req := anthropicRequest(t, api.URL, false)
	req.Method = http.MethodGet
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), errAnthropicWebSocket.Error()) {
		t.Errorf("status %d %q, want the upgrade refused", res.StatusCode, body)
	}
	closeAudit(t, tr, log)
	if n := reached.Load(); n != 0 {
		t.Fatalf("upstream got %d requests", n)
	}
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("target store has %d exchanges", n)
	}
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken}, tr.dir, data)
}

// A CONNECT to a target carrying a request whose Host header names an
// Anthropic host is refused: the tunnel's upstream was not verified as that
// host, so the credential never reaches it.
func TestAnthropicHostOverTargetConnectRefused(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"id":"msg_1"}`))
	}))
	t.Cleanup(target.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "https://"))
	tr, data, log := anthropicSetup(t, "api.anthropic.test:"+port, false)
	req := anthropicRequest(t, target.URL, false)
	req.Host = "api.anthropic.test:" + port
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "upstream certificate was not verified") {
		t.Errorf("status %d %q, want the request refused", res.StatusCode, body)
	}
	closeAudit(t, tr, log)
	if n := reached.Load(); n != 0 {
		t.Fatalf("the target got %d requests", n)
	}
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("target store has %d exchanges", n)
	}
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken}, tr.dir, data)
}

// A CONNECT to an Anthropic host carrying a request whose Host header names
// another host the verified certificate covers is sent to the Anthropic
// server, so it belongs to the anthropic stream: masked, and kept out of the
// target store.
func TestAnthropicConnectWithOtherHost(t *testing.T) {
	var host atomic.Value
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host.Store(r.Host)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","content":[{"type":"text","text":"COMPLETION-MARKER"}]}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, false)
	req := anthropicRequest(t, api.URL, false)
	req.Host = "example.com:" + apiURL.Port()
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if h, _ := host.Load().(string); h != "example.com:"+apiURL.Port() {
		t.Fatalf("upstream got Host %q", h)
	}
	closeAudit(t, tr, log)
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("target store has %d exchanges", n)
	}
	if recs := readJSONL(t, filepath.Join(data, "audit", "anthropic.jsonl")); len(recs) != 1 {
		t.Errorf("anthropic stream has %d records, want 1", len(recs))
	}
	lines := storeLines(t, data)
	if len(lines) != 1 {
		t.Fatalf("anthropic store has %d lines", len(lines))
	}
	h, _ := lines[0]["request_headers"].(map[string]any)
	if fmt.Sprint(h["X-Api-Key"]) != "["+maskedValue+"]" || fmt.Sprint(h["Authorization"]) != "[Bearer "+maskedValue+"]" {
		t.Errorf("stored request headers = %v", h)
	}
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken, "COMPLETION-MARKER"}, tr.dir, data)
}

// A request in a tunnel to an Anthropic host stays in the stream, masked,
// whatever host it names: that host can be another name of the gateway.
func TestAnthropicTunnelKeepsCredentialsMasked(t *testing.T) {
	api, _ := countingTarget(t, true)
	var auth atomic.Value
	gateway := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { auth.Store(r.Header.Get("Authorization")) }))
	t.Cleanup(gateway.Close)
	apiHost := strings.TrimPrefix(api.URL, "https://")
	gatewayHost := strings.TrimPrefix(gateway.URL, "http://")
	alias := strings.Replace(gatewayHost, "127.0.0.1", "localhost", 1)
	req := func(target string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: " + alias + "\r\nAuthorization: Bearer " + testOAuthToken + "\r\nContent-Length: " +
			strconv.Itoa(len(testPrompt)) + "\r\nConnection: close\r\n\r\n" + testPrompt
	}
	for name, send := range map[string]func(*Traffic) int{
		"another Host in a tunnel to a plain-HTTP gateway": func(tr *Traffic) int {
			return rawTunnel(t, tr, gatewayHost, "", req("/v1/messages"), nil)
		},
		"an http:// URL in a TLS tunnel": func(tr *Traffic) int {
			code, _ := inTLSTunnel(t, tr, apiHost, req("http://"+alias+"/v1/messages"))
			return code
		},
	} {
		tr, data, log := anthropicSetup(t, apiHost, false)
		if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{apiHost, gatewayHost}, Dir: filepath.Join(data, "traffic-anthropic"), Key: []byte("audit-key"), Roots: httptestRoots(t)}); err != nil {
			t.Fatal(err)
		}
		auth.Store("")
		if code := send(tr); code != http.StatusOK || auth.Load() != "Bearer "+testOAuthToken {
			t.Fatalf("%s: status %d, the gateway got Authorization %q", name, code, auth.Load())
		}
		closeAudit(t, tr, log)
		if n, err := tr.Count(); n != 0 || err != nil {
			t.Errorf("%s: target store has %d exchanges (%v)", name, n, err)
		}
		lines := storeLines(t, data)
		if len(lines) != 1 {
			t.Fatalf("%s: anthropic store has %d lines", name, len(lines))
		}
		if h, _ := lines[0]["request_headers"].(map[string]any); fmt.Sprint(h["Authorization"]) != "[Bearer "+maskedValue+"]" {
			t.Errorf("%s: stored request headers = %v", name, h)
		}
		assertNotOnDisk(t, []string{testOAuthToken, testPrompt}, tr.dir, data)
	}
}
