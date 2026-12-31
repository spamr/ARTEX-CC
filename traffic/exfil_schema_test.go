package traffic

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
)

func TestExfilAlertsMatchSchema(t *testing.T) {
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:          dir,
		Resource:     audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat:    time.Hour,
		Correlations: []audit.Correlation{ExfilCorrelation},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr := &Traffic{}
	tr.SetAudit(log)
	tr.SetExfilHosts(exfilHosts(t, ""))
	valid := true
	tagged := Attribution{Identity: "chat/0b6f1c2e", TagValid: &valid, ClientAddr: "127.0.0.1"}

	tr.checkEgress("paste.ee", 443, Attribution{ClientAddr: "127.0.0.1"})
	tr.SetScope(scopeOf("app.example.test"))
	v := tr.checkEgress("abc.trycloudflare.com", 443, tagged)
	tr.checkBodySize("abc.trycloudflare.com", 443, "http.request.body.size", 1<<20, v, tagged)
	v = tr.checkEgress("203.0.113.9", 9001, Attribution{ClientAddr: "127.0.0.1"})
	tr.checkBodySize("203.0.113.9", 9001, "artex.tcp.bytes_sent", 1<<20, v, Attribution{ClientAddr: "127.0.0.1"})
	tr.SetEgressPolicy(EgressBlock, nil)
	tr.checkEgress("webhook.site", 443, tagged)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, audit.EventAlert+".exfil", schematest.ReadLines(t, filepath.Join(dir, "target.jsonl"), 8))
}

// Alerts about a host with a very long name keep every field, and say that the
// name was cut.
func TestAlertsOfALongHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target.jsonl")
	log, err := audit.Open(audit.Options{Dir: filepath.Dir(path), Heartbeat: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tr := &Traffic{}
	tr.SetAudit(log)
	tr.SetExfilHosts(exfilHosts(t, ""))
	tr.SetScope(scopeOf("app.example.test"))
	long := strings.Repeat("a", 17000) + ".pastebin.com"
	for _, host := range []string{long, "b" + long, "pastebin.com"} {
		v := tr.checkEgress(host, 443, claimed("chat/a"))
		tr.checkBodySize(host, 443, "http.request.body.size", 1<<20, v, claimed("chat/a"))
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	shown := audit.CutHost(long)
	seen := map[string]int{}
	for _, line := range schematest.ReadLines(t, path, 6) {
		if err := schematest.Validate(line); err != nil {
			t.Errorf("%v\n%s", err, line)
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		rule, _ := m["security_rule.name"].(string)
		seen[rule]++
		wantHost, wantCount := shown, float64(1)
		if seen[rule] == 2 { // the repeats, reported at the end
			wantHost, wantCount = "pastebin.com", 3
			hosts, _ := m["artex.alert.sample_hosts"].([]any)
			if m["artex.alert.distinct_hosts"] != float64(3) || len(hosts) != 3 || hosts[0] != shown || hosts[2] != "pastebin.com" {
				t.Errorf("%s: %v distinct hosts, sample %v", rule, m["artex.alert.distinct_hosts"], hosts)
			}
		}
		for k, want := range map[string]any{
			"server.address": wantHost, "server.port": float64(443), "artex.registered_domain": "pastebin.com", "client.address": "127.0.0.1",
			"artex.identity": "chat/a", "artex.attribution.identity_trust": "claimed", "artex.alert.count": wantCount, "artex.truncated": nil,
		} {
			if m[k] != want {
				t.Errorf("%s: %s = %v, want %v", rule, k, m[k], want)
			}
		}
		if body, _ := m["body"].(string); !strings.Contains(body, wantHost) || m["artex.alert.severity"] == nil || m["security_rule.category"] == nil {
			t.Errorf("incomplete alert: %s", line)
		}
	}
	if len(seen) != 3 || seen["scope.out"] != 2 || seen["dest.exfil"] != 2 || seen["body.large"] != 2 {
		t.Errorf("alerts %v", seen)
	}
}
