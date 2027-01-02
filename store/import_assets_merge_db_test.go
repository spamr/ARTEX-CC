package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type importedAssetRow struct {
	ID            int64
	Type          string
	Domain        string
	RootDomain    string
	IP            string
	RecordType    string
	BundleID      string
	AppName       string
	URL           string
	ServiceType   string
	ServiceName   string
	Method        string
	Port          sql.NullInt64
	Technologies  []string
	Extra         map[string]any
	Auth          []map[string]any
	CompanyID     sql.NullInt64
	CompanySource string
	RawExtra      string
}

func importedAssets(t *testing.T, s *Store, taskID int64) []importedAssetRow {
	t.Helper()
	rows, err := s.QueryContext(context.Background(), `
		SELECT id, type, COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''), COALESCE(record_type,''),
		       COALESCE(bundle_id,''), COALESCE(app_name,''), COALESCE(url,''), COALESCE(service_type,''),
		       COALESCE(service_name,''), COALESCE(method,''), port,
		       COALESCE(to_json(technologies)::text,'[]'), extra::text, COALESCE(to_json(auth)::text,'[]'),
		       company_id, company_source
		FROM assets WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []importedAssetRow
	for rows.Next() {
		var r importedAssetRow
		var tech, auth, extra string
		if err := rows.Scan(&r.ID, &r.Type, &r.Domain, &r.RootDomain, &r.IP, &r.RecordType,
			&r.BundleID, &r.AppName, &r.URL, &r.ServiceType, &r.ServiceName, &r.Method, &r.Port,
			&tech, &extra, &auth, &r.CompanyID, &r.CompanySource); err != nil {
			t.Fatal(err)
		}
		r.RawExtra = extra
		if err := json.Unmarshal([]byte(tech), &r.Technologies); err != nil {
			t.Fatal(err)
		}
		var authStrs []string
		if err := json.Unmarshal([]byte(auth), &authStrs); err != nil {
			t.Fatal(err)
		}
		for _, a := range authStrs {
			var m map[string]any
			if err := json.Unmarshal([]byte(a), &m); err != nil {
				t.Fatal(err)
			}
			r.Auth = append(r.Auth, m)
		}
		if err := json.Unmarshal([]byte(extra), &r.Extra); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func normalizeJSONForTest(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	return reflect.DeepEqual(normalizeJSONForTest(t, a), normalizeJSONForTest(t, b))
}

func TestImportRepeatedHTTPAssetMerges(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	bundle := &tools.EngagementExport{
		Version: 1, Goal: "repeat http", Description: "repeat http",
		Companies: []map[string]any{
			{"id": float64(10), "name": "Acme Repeat"},
			{"id": float64(20), "name": "Beta Repeat"},
		},
		Assets: []map[string]any{
			{"id": float64(1), "type": "service", "service_type": "http", "url": "HTTP://Example.COM:80/Path",
				"technologies": []any{"z", "a"}, "company_id": float64(10),
				"extra": map[string]any{"page_title": "first", "params": []any{map[string]any{"n": 1.0}, map[string]any{"n": 2.0}},
					"auth": []any{map[string]any{"user": "a", "pass": "1"}}}},
			{"id": float64(4), "type": "service", "service_type": "http", "url": "HTTP://Example.COM:80/Path",
				"technologies": []any{"q"}, "company_id": float64(10),
				"extra": map[string]any{"page_title": "first", "params": []any{map[string]any{"n": 5.0}},
					"auth": []any{map[string]any{"user": "d"}}}},
			{"id": float64(7), "type": "service", "service_type": "http", "url": "http://other.example/",
				"technologies": []any{"q"}},
			{"id": float64(2), "type": "service", "service_type": "http", "url": "http://user:p@example.com/Path ",
				"domain": " Other.Example ", "ip": " 192.0.2.5 ", "port": float64(8080),
				"technologies": []any{"m", "z"}, "company_id": float64(20),
				"extra": map[string]any{"page_title": "second", "status_code": 201.0,
					"params": []any{map[string]any{"n": 2.0}, map[string]any{"n": 3.0}, nil},
					"auth":   []any{map[string]any{"pass": "1", "user": "a"}, map[string]any{"user": "b"}}}},
			{"id": float64(8), "type": "service", "service_type": "http", "url": "http://single.example/",
				"technologies": []any{"z", "a", "z"}},
			{"id": float64(3), "type": "service", "service_type": "http", "url": "http://EXAMPLE.com:80/Path",
				"technologies": []any{"b", "m", "b"},
				"extra": map[string]any{"params": []any{map[string]any{"n": 1.0}, map[string]any{"n": 4.0}},
					"auth":       []any{map[string]any{"user": "b"}, map[string]any{"user": "c"}},
					"only_later": "yes", "nullable": nil}},
		},
		Nodes: []map[string]any{
			{"id": float64(1), "kind": "fact", "state": "origin", "priority": float64(1),
				"payload": map[string]any{"text": "refs", "asset_ids": []any{float64(1.0), float64(2.0), float64(3.0), float64(7.0), float64(8.0)}},
				"anchors": []any{float64(1.0), float64(3.0), float64(8.0)}},
			{"id": float64(2), "kind": "goal", "state": "open", "priority": float64(1), "payload": map[string]any{"text": "g"}},
		},
		Edges: []map[string]any{{"from": float64(1), "to": float64(2), "rel": "derived_from"}},
		Findings: []map[string]any{{
			"id": float64(1), "vulnclass": "idor", "severity": "high", "summary": "s", "status": "confirmed",
			"asset_ids": []any{float64(2.0), float64(7.0), float64(8.0)},
		}},
	}
	taskID, expID, err := s.ImportEngagementData(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	rows := importedAssets(t, s, taskID)
	if len(rows) != 3 {
		t.Fatalf("imported %d assets, want 3: %+v", len(rows), rows)
	}
	byURL := map[string]importedAssetRow{}
	for _, r := range rows {
		byURL[r.URL] = r
	}
	a, ok := byURL["http://example.com/Path"]
	if !ok {
		t.Fatalf("merged asset missing: %+v", rows)
	}
	if a.Domain != "other.example" || a.IP != "192.0.2.5" || !a.Port.Valid || a.Port.Int64 != 8080 {
		t.Errorf("merged scalars = domain %q ip %q port %v", a.Domain, a.IP, a.Port)
	}
	if a.Extra["page_title"] != "first" || fmt.Sprint(a.Extra["status_code"]) != "201" ||
		a.Extra["only_later"] != "yes" || a.Extra["nullable"] != nil {
		t.Errorf("merged extra = %s", a.RawExtra)
	}
	if _, ok := a.Extra["auth"]; ok {
		t.Errorf("stored extra kept auth: %s", a.RawExtra)
	}
	wantParams := []any{map[string]any{"n": float64(1)}, map[string]any{"n": float64(2)},
		map[string]any{"n": float64(5)}, map[string]any{"n": float64(3)}, map[string]any{"n": float64(4)}}
	if got := normalizeJSONForTest(t, a.Extra["params"]); !sameJSON(t, got, normalizeJSONForTest(t, wantParams)) {
		t.Errorf("merged params = %s, want 1,2,5,3,4", a.RawExtra)
	}
	if len(a.Auth) != 4 {
		t.Fatalf("auth = %#v, want 4 logins", a.Auth)
	}
	for i, user := range []string{"a", "d", "b", "c"} {
		if a.Auth[i]["user"] != user {
			t.Errorf("auth[%d] = %#v, want user %s", i, a.Auth[i], user)
		}
	}
	if wantTech := []string{"a", "b", "m", "q", "z"}; !reflect.DeepEqual(a.Technologies, wantTech) {
		t.Errorf("repeated technologies = %v, want %v", a.Technologies, wantTech)
	}
	if !a.CompanyID.Valid || a.CompanySource != "explicit" {
		t.Errorf("company = %v %q", a.CompanyID, a.CompanySource)
	}
	var companyName string
	if err := s.QueryRowContext(ctx, `SELECT name FROM companies WHERE id = $1`, a.CompanyID.Int64).Scan(&companyName); err != nil {
		t.Fatal(err)
	}
	if companyName != "Acme Repeat" {
		t.Errorf("company = %q, want Acme Repeat", companyName)
	}
	single, ok := byURL["http://single.example/"]
	if !ok {
		t.Fatalf("single asset missing")
	}
	if want := []string{"z", "a", "z"}; !reflect.DeepEqual(single.Technologies, want) {
		t.Errorf("single-entry technologies = %v, want %v", single.Technologies, want)
	}
	other, ok := byURL["http://other.example/"]
	if !ok {
		t.Fatalf("interleaved asset missing")
	}
	if a.ID == other.ID || a.ID == single.ID || other.ID == single.ID {
		t.Errorf("distinct assets share an id: %d, %d, %d", a.ID, other.ID, single.ID)
	}
	var factRaw, findingRaw string
	if err := s.QueryRowContext(ctx, `SELECT payload->'asset_ids'::text FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact'`, expID).Scan(&factRaw); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("[%d, %d, %d, %d, %d]", a.ID, a.ID, a.ID, other.ID, single.ID); factRaw != want {
		t.Errorf("fact asset_ids = %s, want %s", factRaw, want)
	}
	if err := s.QueryRowContext(ctx, `SELECT asset_ids::text FROM findings WHERE task_id = $1`, taskID).Scan(&findingRaw); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("[%d, %d, %d]", a.ID, other.ID, single.ID); findingRaw != want {
		t.Errorf("finding asset_ids = %s, want %s", findingRaw, want)
	}
	var anchorCount int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM exploration_anchors WHERE asset_id = ANY($1)`, []int64{a.ID, single.ID}).Scan(&anchorCount); err != nil {
		t.Fatal(err)
	}
	if anchorCount != 2 {
		t.Errorf("anchors = %d, want 2 (merged asset once and single asset)", anchorCount)
	}
}

func TestImportRepeatedSubdomainRecordTypes(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	entry := func(id int64, dom string, extra map[string]any, ip string) map[string]any {
		m := map[string]any{"id": float64(id), "type": "subdomain", "domain": dom}
		if ip != "" {
			m["ip"] = ip
		}
		if extra != nil {
			m["extra"] = extra
		}
		return m
	}
	bundle := &tools.EngagementExport{
		Version: 1, Goal: "sub", Description: "sub",
		Assets: []map[string]any{
			entry(1, "Sub.Example.com", map[string]any{"params": []any{map[string]any{"p": 1.0}}, "auth": []any{map[string]any{"u": 1.0}}}, ""),
			entry(2, " sub.example.com ", map[string]any{"record_type": "a", "params": []any{map[string]any{"p": 2.0}}, "auth": []any{map[string]any{"u": 2.0}}}, "192.0.2.1"),
			entry(3, "SUB.EXAMPLE.COM", map[string]any{"record_type": "A", "params": []any{map[string]any{"p": 3.0}}, "auth": []any{map[string]any{"u": 3.0}}}, "192.0.2.2"),
			entry(4, "sub.example.com", map[string]any{"record_type": "B", "params": []any{map[string]any{"p": 4.0}}, "auth": []any{map[string]any{"u": 4.0}}}, ""),
			entry(5, "sub.example.com.", map[string]any{"params": []any{map[string]any{"p": 5.0}}, "auth": []any{map[string]any{"u": 5.0}}}, ""),
			entry(6, "sub.example.com", map[string]any{"record_value": []any{"x"}, "params": []any{map[string]any{"p": 6.0}}, "auth": []any{map[string]any{"u": 6.0}}}, ""),
			// A second domain: an untyped row whose record_value is not nullish
			// is not moved by an incoming record type.
			entry(7, "z.example", map[string]any{"record_value": []any{"x"}}, ""),
			entry(8, "z.example", map[string]any{"record_type": "C"}, ""),
			entry(9, "z.example", map[string]any{"record_type": "C"}, ""),
			entry(10, "z.example", nil, ""),
			// Same input repeated after another entry: the second occurrence
			// belongs to the newer untyped row, not the first one.
			entry(11, "m.example", map[string]any{"params": []any{map[string]any{"p": 11.0}}, "auth": []any{map[string]any{"u": 11.0}}}, ""),
			entry(12, "m.example", map[string]any{"record_type": "A"}, ""),
			entry(13, "m.example", map[string]any{"record_value": []any{"x"}, "params": []any{map[string]any{"p": 13.0}}, "auth": []any{map[string]any{"u": 13.0}}}, ""),
			entry(14, "m.example", map[string]any{"params": []any{map[string]any{"p": 14.0}}, "auth": []any{map[string]any{"u": 14.0}}}, ""),
		},
	}
	taskID, _, err := s.ImportEngagementData(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	rows := importedAssets(t, s, taskID)
	type key struct{ dom, rt string }
	got := map[key]importedAssetRow{}
	for _, r := range rows {
		got[key{r.Domain, r.RecordType}] = r
	}
	if len(rows) != 7 {
		t.Fatalf("imported %d subdomain rows, want 7: %+v", len(rows), rows)
	}
	a := got[key{"sub.example.com", "A"}]
	if a.ID == 0 {
		t.Fatalf("no A row in %+v", rows)
	}
	if a.IP != "192.0.2.1" {
		t.Errorf("A row ip = %q, want first non-empty 192.0.2.1", a.IP)
	}
	if !sameJSON(t, normalizeJSONForTest(t, a.Extra["params"]), normalizeJSONForTest(t, []any{map[string]any{"p": float64(1)}, map[string]any{"p": float64(2)}, map[string]any{"p": float64(3)}, map[string]any{"p": float64(5)}})) {
		t.Errorf("A row params = %v", a.Extra["params"])
	}
	if len(a.Auth) != 4 {
		t.Errorf("A row auth = %+v, want u1,u2,u3,u5", a.Auth)
	} else {
		for i, u := range []string{"1", "2", "3", "5"} {
			if fmt.Sprint(a.Auth[i]["u"]) != u {
				t.Errorf("A row auth[%d] = %+v, want user %s", i, a.Auth[i], u)
			}
		}
	}
	b := got[key{"sub.example.com", "B"}]
	c := got[key{"sub.example.com", ""}]
	zNull := got[key{"z.example", ""}]
	zC := got[key{"z.example", "C"}]
	if a.ID == b.ID || a.ID == c.ID || b.ID == c.ID {
		t.Errorf("subdomain rows share an id: A %d B %d NULL %d", a.ID, b.ID, c.ID)
	}
	if zNull.ID == 0 || zC.ID == 0 || zNull.ID == zC.ID {
		t.Errorf("z.example rows = NULL %d C %d; want two rows", zNull.ID, zC.ID)
	}
	mA := got[key{"m.example", "A"}]
	mNull := got[key{"m.example", ""}]
	if mA.ID == 0 || mNull.ID == 0 || mA.ID == mNull.ID {
		t.Fatalf("m.example rows = A %d NULL %d, want two", mA.ID, mNull.ID)
	}
	// Entry 14 repeats entry 11's input and must land on the second untyped
	// row, whose entry 13 made it exist again after entry 12 moved the first.
	if len(mA.Auth) != 1 || fmt.Sprint(mA.Auth[0]["u"]) != "11" {
		t.Errorf("m.example A auth = %+v, want only entry 11", mA.Auth)
	}
	if len(mNull.Auth) != 2 || fmt.Sprint(mNull.Auth[0]["u"]) != "13" || fmt.Sprint(mNull.Auth[1]["u"]) != "14" {
		t.Errorf("m.example NULL auth = %+v, want entries 13 and 14", mNull.Auth)
	}
	if !sameJSON(t, normalizeJSONForTest(t, mNull.Extra["params"]), normalizeJSONForTest(t, []any{map[string]any{"p": float64(13)}, map[string]any{"p": float64(14)}})) {
		t.Errorf("m.example NULL params = %v", mNull.Extra["params"])
	}
	if len(c.Auth) != 1 || len(b.Auth) != 1 || len(zNull.Auth) != 0 || len(zC.Auth) != 0 {
		t.Errorf("auth split wrong: b=%v c=%v znull=%v zc=%v", b.Auth, c.Auth, zNull.Auth, zC.Auth)
	}
}

func TestImportRepeatedOtherAssetTypes(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	bundle := &tools.EngagementExport{
		Version: 1, Goal: "types", Description: "types",
		Assets: []map[string]any{
			{"id": float64(1), "type": "root_domain", "domain": "Example.COM", "extra": map[string]any{"icp": "old"}},
			{"id": float64(2), "type": "root_domain", "domain": " example.com. ", "extra": map[string]any{"icp": "new", "description": "d"}},
			{"id": float64(3), "type": "ip", "ip": " 192.0.2.7 ", "extra": map[string]any{"bound_domains": []any{"a.example"}}},
			{"id": float64(4), "type": "ip", "ip": "192.0.2.7", "extra": map[string]any{"open_ports": []any{map[string]any{"port": 22.0}}}},
			{"id": float64(5), "type": "app", "bundle_id": "com.app", "app_name": "", "extra": map[string]any{"category": "shop"}},
			{"id": float64(6), "type": "app", "bundle_id": "com.app", "app_name": "Named", "domain": "App.Example", "extra": map[string]any{"category": "other", "description": "desc"}},
			{"id": float64(7), "type": "app", "app_name": "NameOnly", "extra": map[string]any{"category": "n1"}},
			{"id": float64(8), "type": "app", "app_name": "NameOnly", "domain": "Name.Example", "extra": map[string]any{"category": "n2"}},
			{"id": float64(9), "type": "app", "bundle_id": "com.other", "app_name": "Named"},
			{"id": float64(10), "type": "endpoint", "url": "HTTP://Ep.Example:80/api", "method": "get"},
			{"id": float64(11), "type": "endpoint", "url": "http://ep.example/api", "method": "GET", "domain": "ep.example", "ip": "192.0.2.11"},
			{"id": float64(12), "type": "service", "service_name": "ssh", "domain": "Ssh.Example", "ip": " 192.0.2.9 ", "port": float64(22), "extra": map[string]any{"proto": "tcp", "title": "first"}},
			{"id": float64(13), "type": "service", "service_type": "ftp", "service_name": "ssh", "domain": " ssh.example ", "ip": " 192.0.2.9 ", "port": float64(22), "extra": map[string]any{"proto": "tcp", "title": "second", "description": "d"}},
			{"id": float64(14), "type": "service", "service_name": "nossh", "domain": "n.example"},
			{"id": float64(15), "type": "service", "service_name": "nossh", "domain": "N.EXAMPLE"},
			{"id": float64(16), "type": "ip", "ip": " 192.0.2.7 ", "extra": map[string]any{"params": []any{"p16"}}},
			{"id": float64(17), "type": "ip", "ip": " 192.0.2.7 ", "extra": map[string]any{"params": []any{"p17"}}},
			{"id": float64(18), "type": "service", "service_name": "nossh2", "domain": "twice.example", "extra": map[string]any{"params": []any{"p18"}}},
			{"id": float64(19), "type": "service", "service_name": "nossh2", "domain": "twice.example", "extra": map[string]any{"params": []any{"p19"}}},
		},
	}
	taskID, _, err := s.ImportEngagementData(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	rows := importedAssets(t, s, taskID)
	if len(rows) != 11 {
		t.Fatalf("imported %d rows, want 11: %+v", len(rows), rows)
	}
	var others []importedAssetRow
	for _, r := range rows {
		if r.Type == AssetService && r.ServiceType == "other" {
			others = append(others, r)
		}
	}
	find := func(typ, domain, url, name string) importedAssetRow {
		t.Helper()
		for _, r := range rows {
			if r.Type == typ && (domain == "" || r.Domain == domain) && (url == "" || r.URL == url) && (name == "" || r.ServiceName == name) {
				return r
			}
		}
		t.Fatalf("no %s row for %q %q %q in %+v", typ, domain, url, name, rows)
		return importedAssetRow{}
	}
	root := find(AssetRootDomain, "example.com", "", "")
	if root.Extra["icp"] != "old" || root.Extra["description"] != "d" || root.RootDomain != "example.com" {
		t.Errorf("root row = %+v", root)
	}
	ip := find(AssetIP, "", "", "")
	if ip.IP != "192.0.2.7" || ip.Extra["bound_domains"] == nil || ip.Extra["open_ports"] == nil {
		t.Errorf("ip row = %+v", ip)
	}
	appBundle := find(AssetApp, "app.example", "", "")
	if appBundle.BundleID != "com.app" || appBundle.AppName != "Named" || appBundle.Extra["category"] != "shop" || appBundle.Extra["description"] != "desc" {
		t.Errorf("bundle app = %+v", appBundle)
	}
	appName := find(AssetApp, "name.example", "", "")
	if appName.BundleID != "" || appName.AppName != "NameOnly" || appName.Extra["category"] != "n1" {
		t.Errorf("name app = %+v", appName)
	}
	if appName.ID == appBundle.ID {
		t.Errorf("bundle and name apps share id %d", appName.ID)
	}
	ep := find(AssetEndpoint, "ep.example", "http://ep.example/api", "")
	if ep.Method != "GET" || ep.IP != "192.0.2.11" {
		t.Errorf("endpoint = %+v", ep)
	}
	ssh := find(AssetService, "ssh.example", "", "ssh")
	if ssh.ServiceType != "other" || !ssh.Port.Valid || ssh.Port.Int64 != 22 || ssh.IP != "192.0.2.9" || ssh.Extra["proto"] != "tcp" || ssh.Extra["title"] != "first" || ssh.Extra["description"] != "d" {
		t.Errorf("other service = %+v", ssh)
	}
	// Two NULL-port other services never conflict, so both entries stay.
	var nullPorts []importedAssetRow
	for _, r := range others {
		if strings.HasPrefix(r.ServiceName, "nossh") {
			nullPorts = append(nullPorts, r)
		}
	}
	if len(nullPorts) != 4 || nullPorts[0].Port.Valid || nullPorts[1].Port.Valid || nullPorts[0].ID == nullPorts[1].ID {
		t.Errorf("NULL-port services = %+v, want four distinct rows", nullPorts)
	}
}

func TestImportRepeatedAssetParamsShapes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	cases := []struct {
		name                string
		first, second       any
		firstHas, secondHas bool
		want                any
	}{
		{"null then array", nil, []any{1.0}, true, true, []any{1.0}},
		{"null then null", nil, nil, true, true, nil},
		{"object then empty array", map[string]any{"a": 1.0}, []any{}, true, true, []any{map[string]any{"a": 1.0}}},
		{"duplicates then empty", []any{1.0, 1.0}, []any{}, true, true, []any{1.0}},
		{"null element then null element", []any{nil}, []any{nil}, true, true, []any{nil}},
		{"scalar then array", 5.0, []any{1.0}, true, true, []any{5.0, 1.0}},
		{"number forms dedup", []any{json.Number("1.0"), json.Number("1"), json.Number("1e0"), json.Number("1.5")}, []any{}, true, true, []any{float64(1), float64(1.5)}},
		{"one then duplicate", []any{1.0}, []any{1.0, 2.0}, true, true, []any{1.0, 2.0}},
		{"empty then one", []any{}, []any{1.0}, true, true, []any{1.0}},
		{"single entry keeps raw list", []any{"z", "a", "z", nil}, nil, true, false, []any{"z", "a", "z", nil}},
		{"lists in lists", []any{[]any{1.0}}, []any{[]any{1.0, 2.0}, []any{1.0}}, true, true, []any{[]any{1.0}, []any{1.0, 2.0}}},
		{"NUL", []any{"a\x00"}, []any{"b\x00", "a\x00"}, true, true, []any{`a\x00`, `b\x00`}},
		{"absent then one", nil, []any{1.0}, false, true, []any{1.0}},
		{"one then absent", []any{1.0}, nil, true, false, []any{1.0}},
		{"null then absent", nil, nil, true, false, nil},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := fmt.Sprintf("http://params-%d.example/api", i)
			mk := func(k int, has bool, params any) map[string]any {
				extra := map[string]any{"k": "same"}
				if has {
					extra["params"] = params
				}
				return map[string]any{"id": float64(k + 1), "type": "endpoint", "url": url, "method": "GET", "extra": extra}
			}
			bundle := &tools.EngagementExport{Version: 1, Goal: "params", Description: fmt.Sprintf("params %d", i),
				Assets: []map[string]any{mk(0, tc.firstHas, tc.first), mk(1, tc.secondHas, tc.second)}}
			taskID, _, err := s.ImportEngagementData(ctx, bundle)
			if err != nil {
				t.Fatal(err)
			}
			rows := importedAssets(t, s, taskID)
			if len(rows) != 1 {
				t.Fatalf("rows = %d, want 1", len(rows))
			}
			got, ok := rows[0].Extra["params"]
			if !ok {
				t.Fatalf("params key absent, extra = %s", rows[0].RawExtra)
			}
			if !sameJSON(t, normalizeJSONForTest(t, got), normalizeJSONForTest(t, tc.want)) {
				t.Errorf("params = %s, want %v", rows[0].RawExtra, tc.want)
			}
		})
	}
}

// Each entry of these bundles has its own finding, login and param, which must
// all end up on the asset that the entry belongs to.
func TestImportRepeatedEntriesKeepWhatTheyBring(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	subdomain := func(extra string) string {
		return `{"type":"subdomain","domain":"a.example.com","extra":` + extra + `}`
	}
	odd := subdomain(`{"record_type":5,"record_value":["x"]}`)
	service := func(name, port string) string {
		return `{"type":"service","service_name":"` + name + `"` + port + `,"extra":{}}`
	}
	http := `{"type":"service","service_type":"http","url":"http://a.example.com/","technologies":["nginx"],"extra":{}}`
	for name, tt := range map[string]struct {
		entries []string
		want    []int // the asset of each entry, counted from 0
	}{
		// The third entry gives the first asset type A, so the fourth makes a
		// new one. The fifth sets that one's type to 5 and makes another.
		"record types that are no strings": {[]string{subdomain(`{"record_type":null,"record_value":null}`), odd, subdomain(`{"record_type":"A"}`), odd, odd}, []int{0, 0, 0, 1, 2}},
		"equal subdomains":                 {[]string{subdomain(`{}`), subdomain(`{}`), subdomain(`{}`), subdomain(`{}`)}, []int{0, 0, 0, 0}},
		"equal subdomains, type between":   {[]string{subdomain(`{}`), subdomain(`{}`), subdomain(`{"record_type":"A"}`), subdomain(`{"record_value":["x"]}`), subdomain(`{}`), subdomain(`{}`)}, []int{0, 0, 0, 1, 1, 1}},
		"equal web services":               {[]string{http, http, http, http}, []int{0, 0, 0, 0}},
		"equal services with a port":       {[]string{service("ssh", `,"port":22`), service("ssh", `,"port":22`), service("ftp", `,"port":21`), service("ssh", `,"port":22`)}, []int{0, 0, 1, 0}},
		"equal services without a port":    {[]string{service("ssh", ""), service("ssh", ""), service("ssh", "")}, []int{0, 1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := &tools.EngagementExport{Version: 1}
			for i, entry := range tt.entries {
				var a map[string]any
				if err := json.Unmarshal([]byte(entry), &a); err != nil {
					t.Fatal(err)
				}
				a["id"] = float64(i + 1)
				extra := a["extra"].(map[string]any)
				extra["auth"], extra["params"] = []any{map[string]any{"user": fmt.Sprint(i)}}, []any{fmt.Sprint(i)}
				bundle.Assets = append(bundle.Assets, a)
				bundle.Findings = append(bundle.Findings, map[string]any{"id": float64(i + 1), "vulnclass": "idor", "severity": "high",
					"summary": fmt.Sprint(i), "status": "confirmed", "asset_ids": []any{float64(i + 1)}})
			}
			taskID, _, err := s.ImportEngagementData(t.Context(), bundle)
			if err != nil {
				t.Fatal(err)
			}
			rows := importedAssets(t, s, taskID)
			want := make([][]any, slices.Max(tt.want)+1)
			for i, asset := range tt.want {
				want[asset] = append(want[asset], fmt.Sprint(i))
			}
			if len(rows) != len(want) {
				t.Fatalf("imported %d assets, want %d: %+v", len(rows), len(want), rows)
			}
			for n, row := range rows {
				var auth, findings []byte
				if err := s.QueryRowContext(t.Context(), `
					SELECT (SELECT jsonb_agg(l::jsonb->'user' ORDER BY n) FROM assets, unnest(auth) WITH ORDINALITY u(l, n) WHERE id = $1),
					       (SELECT jsonb_agg(summary ORDER BY id) FROM findings WHERE task_id = $2 AND asset_ids = jsonb_build_array($1::bigint))`,
					row.ID, taskID).Scan(&auth, &findings); err != nil {
					t.Fatal(err)
				}
				for what, got := range map[string]any{"logins": json.RawMessage(auth), "findings": json.RawMessage(findings), "params": row.Extra["params"]} {
					if !sameJSON(t, got, want[n]) {
						t.Errorf("asset %d has the %s %s, want %v", n, what, got, want[n])
					}
				}
			}
		})
	}
}

// The second entry updates the asset, which takes a record type that is no
// string from extra.
func TestImportRepeatedSubdomainFillsRecordType(t *testing.T) {
	s := testDB(t)
	entry := func(id int) map[string]any {
		return map[string]any{"id": float64(id), "type": AssetSubdomain, "domain": "a.example.com",
			"extra": map[string]any{"record_type": float64(5), "params": []any{fmt.Sprint("p", id)}}}
	}
	taskID, _, err := s.ImportEngagementData(t.Context(), &tools.EngagementExport{Version: 1, Assets: []map[string]any{entry(1), entry(2), entry(3)}})
	if err != nil {
		t.Fatal(err)
	}
	got := importedAssets(t, s, taskID)
	if len(got) != 1 || got[0].RecordType != "5" || !sameJSON(t, got[0].Extra["params"], []any{"p1", "p2", "p3"}) {
		t.Errorf("assets = %+v, want one with record type 5 and all params", got)
	}
}

// A list that the database refuses is reported with the entry that has it, not
// the first one of its asset.
func TestImportNamesEntryWithBadTechnologies(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	for name, tt := range map[string]struct {
		bad  any
		want string
	}{
		"null": {nil, "technologies"},
		"NUL":  {[]any{"php", "a\x00b"}, "invalid byte sequence"},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := &tools.EngagementExport{Version: 1}
			for i, technologies := range []any{[]any{"php"}, []any{}, tt.bad, []any{"nginx"}} {
				bundle.Assets = append(bundle.Assets, map[string]any{"id": float64(i + 1), "type": AssetService, "service_type": "http",
					"url": "http://a.example.com/", "technologies": technologies})
			}
			_, _, err := s.ImportEngagementData(t.Context(), bundle)
			if err == nil || !strings.Contains(err.Error(), "import asset (old id 3)") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want entry 3 refused with %q", err, tt.want)
			}
		})
	}
}

func TestImportNullTechnologiesStillErrors(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	desc := fmt.Sprintf("null-tech-%d", time.Now().UnixNano())
	bundle := &tools.EngagementExport{Version: 1, Goal: "null tech", Description: desc, Assets: []map[string]any{
		{"id": float64(5), "type": "service", "service_type": "http", "url": "http://nulltech.example/", "technologies": nil},
		{"id": float64(6), "type": "service", "service_type": "http", "url": "http://nulltech.example/", "technologies": nil},
	}}
	_, _, err := s.ImportEngagementData(ctx, bundle)
	if err == nil {
		t.Fatal("import accepted null technologies, want the not-null error")
	}
	if !strings.Contains(err.Error(), "import asset (old id 5)") || !strings.Contains(err.Error(), `null value in column "technologies"`) {
		t.Errorf("error = %q", err)
	}
	var left int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM explorations WHERE description = $1`, desc).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d explorations left after failed import", left)
	}
}

// The entries of one asset list 300,000 params in all. Rewriting them for every
// entry takes more than ten times the limit, and writing them once less than a
// tenth.
func TestImportRepeatedAssetIsFast(t *testing.T) {
	s := testDB(t)
	for _, asset := range []map[string]any{
		{"type": AssetService, "service_type": "http", "url": "http://a.example.com/"},
		{"type": AssetSubdomain, "domain": "a.example.com"},
	} {
		t.Run(asset["type"].(string), func(t *testing.T) {
			bundle := &tools.EngagementExport{Version: 1}
			const entries, each = 3000, 100
			for i := range entries {
				params := make([]any, each)
				for j := range params {
					params[j] = fmt.Sprint("p", i*each+j)
				}
				entry := maps.Clone(asset)
				entry["extra"] = map[string]any{"page_title": fmt.Sprint(i), "params": params}
				bundle.Assets = append(bundle.Assets, entry)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			taskID, _, err := s.ImportEngagementData(ctx, bundle)
			if err != nil {
				t.Fatal(err)
			}
			rows := importedAssets(t, s, taskID)
			if len(rows) != 1 {
				t.Fatalf("imported %d assets, want 1", len(rows))
			}
			if params, _ := rows[0].Extra["params"].([]any); len(params) != entries*each {
				t.Errorf("params = %d, want %d", len(params), entries*each)
			}
		})
	}
}
