package traffic

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

const (
	testAPIKey     = "sk-ant-api03-TESTKEYdoNotLeak0123456789"
	testOAuthToken = "sk-ant-oat01-TESTTOKENdoNotLeak9876543210"
	testPrompt     = "PROMPT-MARKER describe the target"
)

func TestAnthropicHostMatching(t *testing.T) {
	env := map[string]string{
		"ANTHROPIC_BASE_URL":    "https://gateway.example.net:8443/anthropic",
		"ARTEX_ANTHROPIC_HOSTS": " bedrock-runtime.us-east-1.amazonaws.com, *.vertex.example ,192.0.2.5:4000",
	}
	m := newHostMatcher(AnthropicHosts(func(k string) string { return env[k] }))
	for raw, want := range map[string]bool{
		"https://api.anthropic.com/v1/messages":            true,
		"https://API.Anthropic.com./v1/messages":           true,
		"https://mcp-proxy.anthropic.com/v1/mcp":           true,
		"https://claude.ai/api/oauth":                      true,
		"https://platform.claude.com/v1/oauth/token":       true,
		"https://anthropic.com.evil.example/":              false,
		"https://notanthropic.com/":                        false,
		"https://gateway.example.net:8443/anthropic/v1":    true,
		"https://gateway.example.net/":                     false,
		"https://bedrock-runtime.us-east-1.amazonaws.com/": true,
		"https://eu.vertex.example/v1":                     true,
		"https://vertex.example/v1":                        false,
		"http://192.0.2.5:4000/v1/messages":                true,
		"http://192.0.2.5:4001/v1/messages":                false,
		"https://app.target.example/":                      false,
	} {
		u, _ := url.Parse(raw)
		if got := m.match(u); got != want {
			t.Errorf("match(%s) = %v, want %v", raw, got, want)
		}
	}
	if got := AnthropicHosts(func(string) string { return "" }); len(got) != len(DefaultAnthropicHosts) {
		t.Errorf("hosts without env = %v", got)
	}
}

func TestMaskHeaders(t *testing.T) {
	h := http.Header{
		"X-Api-Key":            {testAPIKey},
		"Authorization":        {"Bearer " + testOAuthToken},
		"Proxy-Authorization":  {"Basic dXNlcjpwYXNz"},
		"Cookie":               {"session=abc; other=def"},
		"X-Amz-Security-Token": {"FwoGZXIvYXdzEJr"},
		"X-Goog-Api-Key":       {"AIzaSy"},
		"Anthropic-Version":    {"2023-06-01"},
		"Content-Type":         {"application/json"},
		"X-Custom":             {testAPIKey + " trailing"},
	}
	got := maskHeaders(h)
	want := map[string]string{
		"X-Api-Key": maskedValue, "Authorization": "Bearer " + maskedValue, "Proxy-Authorization": "Basic " + maskedValue,
		"Cookie": maskedValue, "X-Amz-Security-Token": maskedValue, "X-Goog-Api-Key": maskedValue,
		"Anthropic-Version": "2023-06-01", "Content-Type": "application/json",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v)
		}
	}
	if h.Get("X-Api-Key") != testAPIKey {
		t.Error("maskHeaders changed its input")
	}
	for _, k := range []string{"Anthropic-Ratelimit-Tokens-Remaining", "Request-Id", "X-Claude-Code-Session-Id"} {
		if credentialHeader(k) {
			t.Errorf("%s is masked", k)
		}
	}
}

func TestParseTraceparent(t *testing.T) {
	tid, sid, ok := parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok || tid != "4bf92f3577b34da6a3ce929d0e0e4736" || sid != "00f067aa0ba902b7" {
		t.Errorf("valid traceparent = %q %q %v", tid, sid, ok)
	}
	for _, bad := range []string{"", "garbage", "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"} {
		if _, _, ok := parseTraceparent(bad); ok {
			t.Errorf("parseTraceparent(%q) accepted", bad)
		}
	}
}

// httptestRoots trusts the certificate every httptest TLS server presents,
// as the test CA of the Anthropic hosts' upstream check.
func httptestRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

// anthropicSetup starts the proxy with an anthropic stream for host and an
// audit log, all in one data directory.
func anthropicSetup(t *testing.T, host string, bodies bool) (tr *Traffic, data string, log *audit.Log) {
	t.Helper()
	tr = startProxy(t)
	data = t.TempDir()
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{host}, Dir: filepath.Join(data, "traffic-anthropic"), Key: []byte("audit-key"), Bodies: bodies, Roots: httptestRoots(t)}); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(audit.Options{Dir: filepath.Join(data, "audit"), Heartbeat: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetAudit(log)
	return tr, data, log
}

func closeAudit(t *testing.T, tr *Traffic, log *audit.Log) {
	t.Helper()
	tr.SetAudit(nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func storeLines(t *testing.T, data string) []map[string]any {
	t.Helper()
	return readJSONL(t, filepath.Join(data, "traffic-anthropic", time.Now().UTC().Format(time.DateOnly)+".jsonl"))
}

// assertNotOnDisk fails if any file under the directories holds one of the
// secrets.
func assertNotOnDisk(t *testing.T, secrets []string, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, s := range secrets {
				if bytes.Contains(b, []byte(s)) {
					t.Errorf("%s holds %q", p, s)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func anthropicRequest(t *testing.T, base string, stream bool) *http.Request {
	t.Helper()
	body := fmt.Sprintf(`{"model":"claude-test-1","max_tokens":64,"stream":%v,"system":"be brief","messages":[{"role":"user","content":%q}]}`, stream, testPrompt)
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/messages?beta=true", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", testAPIKey)
	req.Header.Set("Authorization", "Bearer "+testOAuthToken)
	req.Header.Set("User-Agent", "claude-cli/9.9.9")
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	return req
}

// An Anthropic exchange goes to the anthropic store and anthropic.jsonl, never
// to the target store, and its credentials and prompt reach no file.
func TestAnthropicExchangeSeparated(t *testing.T) {
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != testAPIKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_011TEST")
		_, _ = w.Write([]byte(`{"id":"msg_01TEST","type":"message","model":"claude-test-1-20260101","stop_reason":"end_turn","content":[{"type":"text","text":"COMPLETION-MARKER"}],"usage":{"input_tokens":12,"cache_read_input_tokens":100,"cache_creation_input_tokens":7,"output_tokens":34}}`))
	}))
	t.Cleanup(api.Close)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("target"))
	}))
	t.Cleanup(target.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, false)
	client := proxyClient(t, tr)

	req := anthropicRequest(t, api.URL, false)
	req.URL.Path = "/gateway/ResetTokenAbcdefghijklmnopQR/v1/messages"
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("anthropic status %d: the credential did not reach upstream", res.StatusCode)
	}
	res, err = client.Get(target.URL + "/page")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	closeAudit(t, tr, log)

	if n, _ := tr.Count(); n != 1 {
		t.Errorf("target store has %d exchanges, want only the target's", n)
	}
	if rows, err := tr.Search(apiURL.Host, 0, 10); err != nil || len(rows) != 0 {
		t.Errorf("search for the anthropic host = %v, %v", rows, err)
	}
	if rows, _, err := tr.Page(t.Context(), PageQuery{Query: "v1/messages", RespMin: -1, RespMax: -1}, 0, 10); err != nil || len(rows) != 0 {
		t.Errorf("page query for the anthropic path = %v, %v", rows, err)
	}

	recs := readJSONL(t, filepath.Join(data, "audit", "anthropic.jsonl"))
	if len(recs) != 1 {
		t.Fatalf("anthropic stream has %d records, want 1: %v", len(recs), recs)
	}
	rec := recs[0]
	want := map[string]any{
		"event_name":                               audit.EventModelRequest,
		"artex.stream":                             "anthropic",
		"severity_text":                            "INFO",
		"trace_id":                                 "4bf92f3577b34da6a3ce929d0e0e4736",
		"span_id":                                  "00f067aa0ba902b7",
		"gen_ai.provider.name":                     "anthropic",
		"gen_ai.operation.name":                    "chat",
		"gen_ai.request.model":                     "claude-test-1",
		"gen_ai.response.model":                    "claude-test-1-20260101",
		"gen_ai.response.id":                       "msg_01TEST",
		"gen_ai.usage.input_tokens":                float64(119),
		"gen_ai.usage.output_tokens":               float64(34),
		"gen_ai.usage.cache_read.input_tokens":     float64(100),
		"gen_ai.usage.cache_creation.input_tokens": float64(7),
		"artex.anthropic.request_id":               "req_011TEST",
		"http.request.method":                      "POST",
		"http.response.status_code":                float64(200),
		"url.full":                                 "https://" + apiURL.Host + "/gateway/{token}/v1/messages?beta=REDACTED",
		"url.template":                             "/gateway/{token}/v1/messages",
		"user_agent.original":                      "claude-cli/9.9.9",
		"artex.prompt.hmac":                        audit.HMAC([]byte("audit-key"), []byte(`"be brief"`+"\x00"+fmt.Sprintf(`[{"role":"user","content":%q}]`, testPrompt))),
	}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %#v, want %#v", k, rec[k], v)
		}
	}
	if fr, _ := rec["gen_ai.response.finish_reasons"].([]any); len(fr) != 1 || fr[0] != "end_turn" {
		t.Errorf("finish reasons = %v", rec["gen_ai.response.finish_reasons"])
	}
	if d, _ := rec["artex.duration_ns"].(float64); d <= 0 {
		t.Errorf("artex.duration_ns = %v", rec["artex.duration_ns"])
	}
	if target := readJSONL(t, filepath.Join(data, "audit", "target.jsonl")); len(target) != 1 || target[0]["server.address"] != "127.0.0.1" ||
		strings.Contains(fmt.Sprint(target[0]), "v1/messages") {
		t.Errorf("target stream = %v, want the target exchange only", target)
	}

	lines := storeLines(t, data)
	if len(lines) != 1 {
		t.Fatalf("anthropic store has %d lines, want 1", len(lines))
	}
	line := lines[0]
	if line["id"] != rec["artex.exchange_id"] {
		t.Errorf("store id %v, audit exchange id %v", line["id"], rec["artex.exchange_id"])
	}
	reqH, _ := line["request_headers"].(map[string]any)
	if fmt.Sprint(reqH["X-Api-Key"]) != "["+maskedValue+"]" || fmt.Sprint(reqH["Authorization"]) != "[Bearer "+maskedValue+"]" {
		t.Errorf("stored request headers = %v", reqH)
	}
	if _, ok := line["request_body"]; ok {
		t.Error("request body stored without opting in")
	}
	if info, err := os.Stat(filepath.Join(data, "traffic-anthropic")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("anthropic store mode = %v, %v", info, err)
	}

	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken, "PROMPT-MARKER", "COMPLETION-MARKER"}, tr.dir, data)

	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHostExcept(t.Context(), "127.0.0.1", cites()); err != nil {
		t.Fatal(err)
	}
	if got := storeLines(t, data); len(got) != 1 {
		t.Errorf("clearing the target store left %d anthropic lines, want 1", len(got))
	}
}

// Bodies are kept only when configured, and even then the credential is not.
func TestAnthropicBodiesOptIn(t *testing.T) {
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid="+testOAuthToken)
		_, _ = w.Write([]byte(`{"id":"msg_1","content":[{"type":"text","text":"COMPLETION-MARKER"}]}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, true)
	res, err := proxyClient(t, tr).Do(anthropicRequest(t, api.URL, false))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	closeAudit(t, tr, log)

	line := storeLines(t, data)[0]
	if !strings.Contains(fmt.Sprint(line["request_body"]), "PROMPT-MARKER") || !strings.Contains(fmt.Sprint(line["response_body"]), "COMPLETION-MARKER") {
		t.Errorf("bodies not stored: %v", line)
	}
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken}, tr.dir, data)
	assertNotOnDisk(t, []string{"PROMPT-MARKER", "COMPLETION-MARKER"}, tr.dir, filepath.Join(data, "audit"))
}

// OAuth token endpoint bodies carry the refresh token, access token and
// authorization code, so they are never written even with bodies on.
func TestAnthropicOAuthBodiesMasked(t *testing.T) {
	const (
		refreshToken = "oauth-refresh-DONOTLEAK"
		accessToken  = "oauth-access-DONOTLEAK"
		authCode     = "oauth-code-DONOTLEAK"
	)
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + accessToken + `","refresh_token":"` + refreshToken + `","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, true)

	body := fmt.Sprintf(`{"grant_type":"authorization_code","code":%q,"refresh_token":%q}`, authCode, refreshToken)
	req, _ := http.NewRequest(http.MethodPost, api.URL+"/v1/oauth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	closeAudit(t, tr, log)

	line := storeLines(t, data)[0]
	if _, ok := line["request_body"]; ok {
		t.Errorf("OAuth request body stored: %v", line["request_body"])
	}
	if _, ok := line["response_body"]; ok {
		t.Errorf("OAuth response body stored: %v", line["response_body"])
	}
	attrs, _ := line["attrs"].(map[string]any)
	if attrs["http.request.method"] != "POST" || !strings.HasSuffix(fmt.Sprint(attrs["url.template"]), "/oauth/token") {
		t.Errorf("metadata missing from OAuth record: %v", attrs)
	}
	assertNotOnDisk(t, []string{refreshToken, accessToken, authCode}, tr.dir, data)
}

// A streamed response reaches the client event by event, and its token counts
// and time to first token come from the events.
func TestAnthropicSSE(t *testing.T) {
	release := make(chan struct{})
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Request-Id", "req_sse")
		fl := w.(http.Flusher)
		send := func(event, data string) {
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
			fl.Flush()
		}
		send("message_start", `{"type":"message_start","message":{"id":"msg_sse","model":"claude-test-2","usage":{"input_tokens":10,"cache_read_input_tokens":5,"cache_creation_input_tokens":3,"output_tokens":1}}}`)
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return
		}
		send("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
		send("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"COMPLETION-MARKER"}}`)
		send("message_delta", `{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":42}}`)
		send("message_stop", `{"type":"message_stop"}`)
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	tr, data, log := anthropicSetup(t, apiURL.Host, false)

	client := proxyClient(t, tr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	res, err := client.Do(anthropicRequest(t, api.URL, true))
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(res.Body)
	first, err := br.ReadString('\n')
	if err != nil || !strings.Contains(first, "message_start") {
		t.Fatalf("first line %q, %v: the stream was held back", first, err)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	rest := new(bytes.Buffer)
	if _, err := rest.ReadFrom(br); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !strings.Contains(rest.String(), "message_stop") {
		t.Fatalf("client missed the end of the stream: %q", rest)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, _ := os.ReadFile(filepath.Join(data, "audit", "anthropic.jsonl")); bytes.Contains(b, []byte(audit.EventModelRequest)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no model_request record")
		}
		time.Sleep(10 * time.Millisecond)
	}
	closeAudit(t, tr, log)
	rec := readJSONL(t, filepath.Join(data, "audit", "anthropic.jsonl"))[0]
	want := map[string]any{
		"gen_ai.response.id":                       "msg_sse",
		"gen_ai.response.model":                    "claude-test-2",
		"gen_ai.usage.input_tokens":                float64(18),
		"gen_ai.usage.output_tokens":               float64(42),
		"gen_ai.usage.cache_read.input_tokens":     float64(5),
		"gen_ai.usage.cache_creation.input_tokens": float64(3),
		"http.response.status_code":                float64(200),
		"artex.anthropic.request_id":               "req_sse",
	}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %#v, want %#v", k, rec[k], v)
		}
	}
	if fr, _ := rec["gen_ai.response.finish_reasons"].([]any); len(fr) != 1 || fr[0] != "max_tokens" {
		t.Errorf("finish reasons = %v", rec["gen_ai.response.finish_reasons"])
	}
	ttft, _ := rec["artex.time_to_first_token_ns"].(float64)
	if ttft < float64(20*time.Millisecond) || ttft > rec["artex.duration_ns"].(float64) {
		t.Errorf("time to first token %v ns, duration %v ns", ttft, rec["artex.duration_ns"])
	}
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("streamed anthropic exchange recorded %d target exchanges", n)
	}
	var msgs int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM stream_messages`).Scan(&msgs); err != nil || msgs != 0 {
		t.Errorf("stream messages recorded: %d, %v", msgs, err)
	}
	assertNotOnDisk(t, []string{testAPIKey, testOAuthToken, "PROMPT-MARKER", "COMPLETION-MARKER"}, tr.dir, data)
}

// A request that never gets a response is a failed model_request.
func TestAnthropicTransportError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, data, log := anthropicSetup(t, addr, false)
	if res, err := proxyClient(t, tr).Do(anthropicRequest(t, "http://"+addr, false)); err == nil {
		res.Body.Close()
	}
	closeAudit(t, tr, log)
	recs := readJSONL(t, filepath.Join(data, "audit", "anthropic.jsonl"))
	if len(recs) != 1 || recs[0]["severity_text"] != "WARN" || recs[0]["error.type"] != "connect_error" {
		t.Fatalf("records = %v", recs)
	}
	if _, ok := recs[0]["http.response.status_code"]; ok {
		t.Error("failed request has a status code")
	}
}

// The default hosts are classified before SetAnthropic, and the store cannot
// sit where traffic_clear reaches.
func TestAnthropicDefaults(t *testing.T) {
	tr := openTestTraffic(t)
	for _, raw := range []string{"https://api.anthropic.com/v1/messages", "https://claude.ai/"} {
		u, _ := url.Parse(raw)
		if !defaultAnthropicMatcher.match(u) {
			t.Errorf("%s is not an anthropic host by default", raw)
		}
	}
	if err := tr.SetAnthropic(AnthropicConfig{Dir: filepath.Join(tr.dir, "anthropic")}); err == nil {
		t.Error("an anthropic store inside the traffic directory was accepted")
	}
}

func TestRefusalCategory(t *testing.T) {
	for _, tc := range []struct{ name, reason, details, want string }{
		{"known", "refusal", `{"type":"refusal","category":"cyber","explanation":"x"}`, "cyber"},
		{"new value", "refusal", `{"type":"refusal","category":"not_seen_before"}`, "not_seen_before"},
		{"no named category", "refusal", `{"type":"refusal","category":null}`, ""},
		{"no details", "refusal", `null`, ""},
		{"another shape", "refusal", `["cyber"]`, ""},
		{"another stop reason", "end_turn", `{"type":"end_turn","category":"cyber"}`, ""},
	} {
		body := parseMessageBody([]byte(`{"id":"m","stop_reason":"` + tc.reason + `","stop_details":` + tc.details + `,"usage":{"output_tokens":3}}`))
		var stream modelResult
		stream.sseEvent("message_start", `{"type":"message_start","message":{"id":"m","stop_reason":null,"stop_details":null}}`, time.Time{})
		stream.sseEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"`+tc.reason+`","stop_details":`+tc.details+`},"usage":{"output_tokens":3}}`, time.Time{})
		for how, r := range map[string]modelResult{"body": body, "stream": stream} {
			if r.refusalCategory != tc.want || r.stopReason != tc.reason || r.usage.OutputTokens == nil {
				t.Errorf("%s, %s: category %q, stop reason %q, want %q and %q with the usage kept", tc.name, how, r.refusalCategory, r.stopReason, tc.want, tc.reason)
			}
		}
	}
}
