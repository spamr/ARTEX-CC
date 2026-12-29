package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestDomainKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"EXAMPLE.COM", "example.com"},
		{"  Example.COM  ", "example.com"},
		{"example.com.", "example.com"},
		{"", ""},
		{"  ", ""},
	}
	for _, tt := range tests {
		got := DomainKey(tt.input)
		if got != tt.want {
			t.Errorf("DomainKey(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestRootDomain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    string
		wantRoot string
		wantApex bool
	}{
		{"example.com", "example.com", true},
		{"sub.example.com", "example.com", false},
		{"deep.sub.example.com", "example.com", false},
		{"", "", true},
		{"10.10.10.1", "10.10.10.1", true},
		{"com", "com", true},
		{"co.uk", "co.uk", true},
		{"example.com.", "example.com", true},
		{"SUB.Example.Com", "example.com", false},
	}
	for _, tt := range tests {
		root, isApex := RootDomain(tt.input)
		if root != tt.wantRoot || isApex != tt.wantApex {
			t.Errorf("RootDomain(%q) = (%q, %v), want (%q, %v)",
				tt.input, root, isApex, tt.wantRoot, tt.wantApex)
		}
	}
}

func TestCalcCSegment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  *string
	}{
		{"192.168.1.42", strp("192.168.1.0/24")},
		{"10.0.0.1", strp("10.0.0.0/24")},
		{"not-an-ip", nil},
		{"", nil},
		{"::1", nil},
		{"2001:db8::1", nil},
	}
	for _, tt := range tests {
		got := calcCSegment(tt.input)
		if tt.want == nil {
			if got != nil {
				t.Errorf("calcCSegment(%q) = %q, want nil", tt.input, *got)
			}
		} else {
			if got == nil {
				t.Errorf("calcCSegment(%q) = nil, want %q", tt.input, *tt.want)
			} else if *got != *tt.want {
				t.Errorf("calcCSegment(%q) = %q, want %q", tt.input, *got, *tt.want)
			}
		}
	}
}

func strp(s string) *string { return &s }

func TestAssetLabel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		asset Asset
		want  string
	}{
		{"root_domain", Asset{Type: AssetRootDomain, Domain: "example.com"}, "example.com"},
		{"subdomain", Asset{Type: AssetSubdomain, Domain: "sub.example.com"}, "sub.example.com"},
		{"ip", Asset{Type: AssetIP, IP: "10.10.10.1"}, "10.10.10.1"},
		{"service with url", Asset{Type: AssetService, URL: "https://example.com"}, "https://example.com"},
		{"service with name", Asset{Type: AssetService, ServiceName: "ssh"}, "ssh"},
		{"endpoint", Asset{Type: AssetEndpoint, Method: "GET", URL: "/api/v1"}, "GET /api/v1"},
		{"app with bundle", Asset{Type: AssetApp, BundleID: "com.example.app"}, "com.example.app"},
		{"app with name", Asset{Type: AssetApp, AppName: "My App"}, "My App"},
		{"unknown type", Asset{ID: 42, Type: "unknown"}, "asset:42"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := assetLabel(tt.asset)
			if got != tt.want {
				t.Errorf("assetLabel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAssetToTools(t *testing.T) {
	t.Parallel()
	port := 443
	statusCode := 200
	a := Asset{
		ID:           1,
		Type:         AssetService,
		Domain:       "example.com",
		RootDomain:   "example.com",
		IP:           "10.10.10.1",
		URL:          "https://example.com",
		Port:         &port,
		StatusCode:   &statusCode,
		Technologies: []string{"nginx"},
		PageTitle:    "Example",
		ServiceType:  "http",
		ServiceName:  "web",
		BundleID:     "com.example",
		AppName:      "Example App",
		Method:       "GET",
		Extra:        json.RawMessage(`{"custom":"value"}`),
	}

	ta := (&Store{}).assetToTools(a)
	if ta.ID != 1 {
		t.Errorf("ID = %d, want 1", ta.ID)
	}
	if ta.Type != AssetService {
		t.Errorf("Type = %q, want %q", ta.Type, AssetService)
	}
	if ta.Label != "https://example.com" {
		t.Errorf("Label = %q, want %q", ta.Label, "https://example.com")
	}
	if ta.Data["domain"] != "example.com" {
		t.Errorf("Data[domain] = %v", ta.Data["domain"])
	}
	if ta.Data["ip"] != "10.10.10.1" {
		t.Errorf("Data[ip] = %v", ta.Data["ip"])
	}
	if ta.Data["port"] != 443 {
		t.Errorf("Data[port] = %v", ta.Data["port"])
	}
	if ta.Data["service_type"] != "http" {
		t.Errorf("Data[service_type] = %v, want http", ta.Data["service_type"])
	}
	if ta.Data["custom"] != "value" {
		t.Errorf("Data[custom] = %v", ta.Data["custom"])
	}
}

func TestAssetToToolsMinimal(t *testing.T) {
	t.Parallel()
	a := Asset{ID: 5, Type: AssetIP, IP: "1.2.3.4"}
	ta := (&Store{}).assetToTools(a)
	if ta.Data["ip"] != "1.2.3.4" {
		t.Errorf("Data[ip] = %v, want 1.2.3.4", ta.Data["ip"])
	}
	if _, ok := ta.Data["domain"]; ok {
		t.Error("empty domain should not be in Data")
	}
	if _, ok := ta.Data["url"]; ok {
		t.Error("empty url should not be in Data")
	}
	if _, ok := ta.Data["service_type"]; ok {
		t.Error("empty service_type should not be in Data")
	}
}

func TestStringArrayParsePostgresArray(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty braces", "{}", nil},
		{"empty string", "", nil},
		{"single unquoted", "{hello}", []string{"hello"}},
		{"single quoted", `{"hello"}`, []string{"hello"}},
		{"multiple quoted", `{"foo","bar","baz"}`, []string{"foo", "bar", "baz"}},
		{"mixed", `{foo,"bar"}`, []string{"foo", "bar"}},
		{"escaped quote", `{"say \"hi\""}`, []string{`say "hi"`}},
		{"escaped backslash", `{"path\\to"}`, []string{`path\to`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var a stringArray
			if err := a.parsePostgresArray(tt.input); err != nil {
				t.Fatalf("parsePostgresArray(%q): %v", tt.input, err)
			}
			if !sliceEqual([]string(a), tt.want) {
				t.Errorf("parsePostgresArray(%q) = %v, want %v", tt.input, a, tt.want)
			}
		})
	}
}

func TestStringArrayParseInvalid(t *testing.T) {
	t.Parallel()
	var a stringArray
	err := a.parsePostgresArray("not-an-array")
	if err == nil {
		t.Error("expected error for invalid format")
	}
}

func TestStringArrayValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input stringArray
		want  string
	}{
		{"nil", nil, "{}"},
		{"empty", stringArray{}, "{}"},
		{"single", stringArray{"hello"}, `{"hello"}`},
		{"multiple", stringArray{"a", "b"}, `{"a","b"}`},
		{"with quote", stringArray{`say "hi"`}, `{"say \"hi\""}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := tt.input.Value()
			if err != nil {
				t.Fatalf("Value(): %v", err)
			}
			got := fmt.Sprint(v)
			if got != tt.want {
				t.Errorf("Value() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStringArrayScan(t *testing.T) {
	t.Parallel()
	var a stringArray
	if err := a.Scan(nil); err != nil {
		t.Fatalf("Scan(nil): %v", err)
	}
	if a != nil {
		t.Errorf("Scan(nil) = %v, want nil", a)
	}

	if err := a.Scan([]byte(`{"x","y"}`)); err != nil {
		t.Fatalf("Scan([]byte): %v", err)
	}
	if len(a) != 2 || a[0] != "x" || a[1] != "y" {
		t.Errorf("Scan([]byte) = %v, want [x, y]", a)
	}

	if err := a.Scan(`{"a"}`); err != nil {
		t.Fatalf("Scan(string): %v", err)
	}
	if len(a) != 1 || a[0] != "a" {
		t.Errorf("Scan(string) = %v, want [a]", a)
	}

	err := a.Scan(42)
	if err == nil {
		t.Error("expected error for unsupported type")
	}
}

func sliceEqual(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func int64SliceEqual(a, b []int64) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestNormalizeAssetURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
	}{
		{"https://user:pass@Example.com/", "https://example.com/"},
		{"HTTPS://EXAMPLE.COM:443/Path?Q=A", "https://example.com/Path?Q=A"},
		{"http://Example.com:80/a", "http://example.com/a"},
		{"http://example.com:443/a", "http://example.com:443/a"},
		{"https://example.com:8443/a", "https://example.com:8443/a"},
		{"http://admin@[2001:DB8::1]:80/x", "http://[2001:db8::1]/x"},
		{"https://[::1]:8443/", "https://[::1]:8443/"},
		{"https://example.com/p#Frag", "https://example.com/p#Frag"},
		{"  https://example.com/a  ", "https://example.com/a"},
		{"http://u:p@host/%zz", "http://host/%zz"},
		{"http://u:p@exa mple.com/a", "http://exa mple.com/a"},
		{"https://BÜCHER.de/x", "https://bücher.de/x"},
		{"https://u:p@BÜCHER.de:443/x", "https://bücher.de/x"},
		{"https://user:pa/ss@Host/", "https://host/"},
		{"https://user:p#ss@host/", "https://host/"},
		{"http://u:p@host:abc/", "http://host:abc/"},
		{"//u:p@Host/x", "//host/x"},
		{"http://Host:8080/path@x", "http://host:8080/path@x"},
		{"https://Host/users/@me", "https://host/users/@me"},
		{"https://host/a b", "https://host/a b"},
		{"example.com/path", "example.com/path"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := NormalizeAssetURL(tt.in); got != tt.want {
			t.Errorf("NormalizeAssetURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func assetData(t *testing.T, s *Store, taskID, id int64) map[string]any {
	t.Helper()
	got, _, err := s.ListAssets(context.Background(), tools.AssetFilter{ID: id, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("asset %d: got %d assets, want 1", id, len(got))
	}
	return got[0].Data
}

func TestRecordingAssetAgain(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "record-again")
	host := fmt.Sprintf("record-again-%d.invalid", taskID)
	status := func(n int) *int { return &n }

	for name, tt := range map[string]struct {
		first, second  tools.AssetInput
		live, imported map[string]any
	}{
		"http service": {
			first:    tools.AssetInput{Type: AssetService, URL: "http://" + host + "/", PageTitle: "Old", IP: "192.0.2.1", ContentLength: new(int64), Technologies: []string{"nginx"}},
			second:   tools.AssetInput{Type: AssetService, URL: "http://" + host + "/", PageTitle: "New", StatusCode: status(200), IP: "192.0.2.2", Domain: host, Port: 80, Technologies: []string{"php"}},
			live:     map[string]any{"page_title": "New", "status_code": 200, "content_length": 0, "ip": "192.0.2.2", "domain": host, "port": 80, "technologies": "[nginx php]"},
			imported: map[string]any{"page_title": "Old", "status_code": 200, "content_length": 0, "ip": "192.0.2.1", "domain": host, "port": 80, "technologies": "[nginx php]"},
		},
		"other service": {
			first:    tools.AssetInput{Type: AssetService, ServiceName: "ssh", Domain: host, Port: 22, Proto: "tcp"},
			second:   tools.AssetInput{Type: AssetService, ServiceName: "ssh", Domain: host, Port: 22, Proto: "udp", Description: "sftp only"},
			live:     map[string]any{"proto": "udp", "description": "sftp only"},
			imported: map[string]any{"proto": "tcp", "description": "sftp only"},
		},
		// A new product must not keep the old one's version, extra info or CPE.
		"http service with other software": {
			first:    tools.AssetInput{Type: AssetService, URL: "http://" + host + "/sw", Software: &tools.Software{Product: "Apache httpd", Version: "2.4.49", ExtraInfo: "(Unix)", CPE: []string{"cpe:/a:apache:http_server:2.4.49"}}},
			second:   tools.AssetInput{Type: AssetService, URL: "http://" + host + "/sw", Software: &tools.Software{Product: "nginx"}},
			live:     map[string]any{"software": "map[product:nginx]"},
			imported: map[string]any{"software": "map[cpe:[cpe:/a:apache:http_server:2.4.49] extra_info:(Unix) product:Apache httpd version:2.4.49]"},
		},
		"other service scanned without version detection": {
			first:    tools.AssetInput{Type: AssetService, ServiceName: "ssh", Domain: host, Port: 2222, Software: &tools.Software{Product: "OpenSSH", Version: "8.2p1"}},
			second:   tools.AssetInput{Type: AssetService, ServiceName: "ssh", Domain: host, Port: 2222, Proto: "tcp"},
			live:     map[string]any{"software": "map[product:OpenSSH version:8.2p1]", "proto": "tcp"},
			imported: map[string]any{"software": "map[product:OpenSSH version:8.2p1]", "proto": "tcp"},
		},
		"other service with blank software": {
			first:    tools.AssetInput{Type: AssetService, ServiceName: "smtp", Domain: host, Port: 25, Software: &tools.Software{Product: " Postfix smtpd ", CPE: []string{"", " cpe:/a:postfix:postfix "}}},
			second:   tools.AssetInput{Type: AssetService, ServiceName: "smtp", Domain: host, Port: 25, Software: &tools.Software{Product: " ", CPE: []string{""}}},
			live:     map[string]any{"software": "map[cpe:[cpe:/a:postfix:postfix] product:Postfix smtpd]"},
			imported: map[string]any{"software": "map[cpe:[cpe:/a:postfix:postfix] product:Postfix smtpd]"},
		},
		"endpoint": {
			first:    tools.AssetInput{Type: AssetEndpoint, URL: "http://" + host + "/a", Method: "GET", IP: "192.0.2.1", Params: []map[string]any{{"name": "a"}}},
			second:   tools.AssetInput{Type: AssetEndpoint, URL: "http://" + host + "/a", Method: "get", IP: "192.0.2.2", Domain: host, StatusCode: status(403), Params: []map[string]any{{"name": "b"}}},
			live:     map[string]any{"ip": "192.0.2.2", "domain": host, "status_code": 403, "params": "[map[name:a] map[name:b]]"},
			imported: map[string]any{"ip": "192.0.2.1", "domain": host, "status_code": 403, "params": "[map[name:a] map[name:b]]"},
		},
		"root domain": {
			first:    tools.AssetInput{Type: AssetRootDomain, Domain: host, ICP: "old"},
			second:   tools.AssetInput{Type: AssetRootDomain, Domain: host, ICP: "new", Description: "main site"},
			live:     map[string]any{"icp": "new", "description": "main site"},
			imported: map[string]any{"icp": "old", "description": "main site"},
		},
		"subdomain": {
			first:    tools.AssetInput{Type: AssetSubdomain, Domain: "www." + host, IP: "192.0.2.1"},
			second:   tools.AssetInput{Type: AssetSubdomain, Domain: "www." + host, IP: "192.0.2.2", RecordValue: []string{"192.0.2.2"}},
			live:     map[string]any{"ip": "192.0.2.2", "record_value": "[192.0.2.2]"},
			imported: map[string]any{"ip": "192.0.2.1", "record_value": "[192.0.2.2]"},
		},
		"ip": {
			first:    tools.AssetInput{Type: AssetIP, IP: fmt.Sprintf("2001:db8::%x", taskID), BoundDomains: []string{"a." + host}},
			second:   tools.AssetInput{Type: AssetIP, IP: fmt.Sprintf("2001:db8::%x", taskID), BoundDomains: []string{"b." + host}, OpenPorts: []tools.PortService{{Port: 22}}},
			live:     map[string]any{"bound_domains": "[b." + host + "]", "open_ports": "[map[port:22]]"},
			imported: map[string]any{"bound_domains": "[a." + host + "]", "open_ports": "[map[port:22]]"},
		},
		"app by bundle id": {
			first:    tools.AssetInput{Type: AssetApp, BundleID: "invalid.bundle." + host, AppName: "Old"},
			second:   tools.AssetInput{Type: AssetApp, BundleID: "invalid.bundle." + host, AppName: "New", Domain: host, Category: "shop"},
			live:     map[string]any{"app_name": "New", "domain": host, "category": "shop"},
			imported: map[string]any{"app_name": "Old", "domain": host, "category": "shop"},
		},
		"app by name": {
			first:    tools.AssetInput{Type: AssetApp, AppName: host, Category: "old"},
			second:   tools.AssetInput{Type: AssetApp, AppName: host, Category: "new", Domain: host},
			live:     map[string]any{"category": "new", "domain": host},
			imported: map[string]any{"category": "old", "domain": host},
		},
	} {
		t.Run(name, func(t *testing.T) {
			record := func(in tools.AssetInput) int64 {
				t.Helper()
				id, err := s.InsertAsset(ctx, taskID, in)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			check := func(how string, id int64, want map[string]any) {
				t.Helper()
				data := assetData(t, s, taskID, id)
				for k, v := range want {
					if got := fmt.Sprint(data[k]); got != fmt.Sprint(v) {
						t.Errorf("%s: %s = %s, want %v", how, k, got, v)
					}
				}
			}

			id := record(tt.first)
			if again := record(tt.second); again != id {
				t.Fatalf("second insert returned asset %d, want %d", again, id)
			}
			check("insert", id, tt.live)

			if _, err := s.ExecContext(ctx, `DELETE FROM assets WHERE id = $1`, id); err != nil {
				t.Fatal(err)
			}
			id = record(tt.second)
			exportTask, _ := testEngagement(t, s, "record-again-export")
			if _, err := s.ExecContext(ctx, `UPDATE assets SET task_id = $2 WHERE id = $1`, id, exportTask); err != nil {
				t.Fatal(err)
			}
			export, err := s.ExportEngagementData(ctx, exportTask)
			if err != nil {
				t.Fatal(err)
			}
			id = record(tt.first)
			for _, a := range export.Assets {
				importAsset(t, s, taskID, a)
			}
			check("import", id, tt.imported)
		})
	}
}

// importAsset records an exported asset the way an import does, for an
// engagement that may have it already.
func importAsset(t *testing.T, s *Store, taskID int64, a map[string]any) {
	t.Helper()
	tx, err := s.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := s.insertAssetReturningID(tx, taskID, exportMapToAssetInput(a), true); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRecordingAssetAgainAppendsAuthAndParams(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "append-lists")

	const incoming = `[{"pass":"b","user":"admin"},{"user":"new","n":1},{"user":"new","n":1}]`
	for name, tt := range map[string]struct{ stored, want string }{
		"adds only new entries": {`{"auth":[{"user":"admin","pass":"a"},{"user":"admin","pass":"b"}]}`, `[{"user":"admin","pass":"a"},{"user":"admin","pass":"b"},{"user":"new","n":1}]`},
		"stored object":         {`{"auth":{"user":"root"}}`, `[{"user":"root"},{"user":"admin","pass":"b"},{"user":"new","n":1}]`},
		"stored string":         {`{"auth":"root:toor"}`, `["root:toor",{"user":"admin","pass":"b"},{"user":"new","n":1}]`},
		"stored null":           {`{"auth":null}`, `[{"user":"admin","pass":"b"},{"user":"new","n":1}]`},
	} {
		for _, how := range []string{"insert", "import"} {
			t.Run(name+", "+how, func(t *testing.T) {
				url := fmt.Sprintf("http://append-lists-%d-%d.invalid/", taskID, time.Now().UnixNano())
				var id int64
				if err := s.QueryRowContext(ctx, `INSERT INTO assets(type, service_type, url, task_id, extra, auth)
					VALUES ('service', 'http', $1, $2, jsonb_build_object('params', $3::jsonb->'auth'),
						ARRAY(SELECT e::text FROM jsonb_array_elements('[]'::jsonb || ($3::jsonb->'auth')) e WHERE e <> 'null')) RETURNING id`,
					url, taskID, tt.stored).Scan(&id); err != nil {
					t.Fatal(err)
				}
				var entries []map[string]any
				if err := json.Unmarshal([]byte(incoming), &entries); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					var err error
					if how == "insert" {
						_, err = s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetService, URL: url, Auth: entries, Params: entries})
					} else {
						importAsset(t, s, taskID, map[string]any{"type": AssetService, "service_type": "http", "url": url, "extra": map[string]any{"auth": entries, "params": entries}})
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				var auth, params string
				var ok bool
				if err := s.QueryRowContext(ctx, `SELECT auth::text, extra->>'params', auth::jsonb[] = ARRAY(SELECT jsonb_array_elements($2::jsonb)) AND extra->'params' = $2::jsonb
					FROM assets WHERE id = $1`, id, tt.want).Scan(&auth, &params, &ok); err != nil {
					t.Fatal(err)
				}
				if !ok {
					t.Errorf("auth = %s, params = %s, want %s", auth, params, tt.want)
				}
			})
		}
	}
}
