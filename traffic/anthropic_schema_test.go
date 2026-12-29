package traffic

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
)

func TestModelRequestEventsMatchSchema(t *testing.T) {
	refuse := false
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_011TEST")
		if refuse {
			_, _ = w.Write([]byte(`{"id":"msg_02TEST","type":"message","model":"claude-test-1-20260101","stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":null},"content":[],"usage":{"input_tokens":12,"output_tokens":0}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"msg_01TEST","type":"message","model":"claude-test-1-20260101","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"cache_read_input_tokens":100,"cache_creation_input_tokens":7,"output_tokens":34}}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()

	tr := startProxy(t)
	data := t.TempDir()
	if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{apiURL.Host, dead}, Dir: filepath.Join(data, "traffic-anthropic"), Key: []byte("audit-key"), Roots: httptestRoots(t)}); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(audit.Options{
		Dir:       filepath.Join(data, "audit"),
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr.SetAudit(log)
	client := proxyClient(t, tr)
	path := filepath.Join(data, "audit", "anthropic.jsonl")

	res, err := client.Do(anthropicRequest(t, api.URL, false))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	schematest.ReadLines(t, path, 1)
	if res, err := client.Do(anthropicRequest(t, "http://"+dead, false)); err == nil {
		res.Body.Close()
	}
	schematest.ReadLines(t, path, 2)

	tr.SetTagKey(testTagKey)
	res, err = taggedClient(t, tr, "chat/fixture").Do(anthropicRequest(t, api.URL, false))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	schematest.ReadLines(t, path, 3)

	refuse = true
	res, err = client.Do(anthropicRequest(t, api.URL, false))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	lines := schematest.ReadLines(t, path, 4)
	replace := append(portReplacements(apiURL.Host, "8443"), portReplacements(dead, "9")...)
	schematest.Check(t, audit.EventModelRequest, lines, replace...)
}
