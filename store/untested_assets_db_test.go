package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// untestedLabels returns the labels of every untested asset of the task, sorted.
func untestedLabels(t *testing.T, s *Store, taskID int64, assetType string) []string {
	t.Helper()
	assets, total, err := s.ListUntestedAssets(context.Background(), taskID, assetType, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(assets) {
		t.Errorf("total = %d, want %d", total, len(assets))
	}
	labels := make([]string, len(assets))
	for i, a := range assets {
		labels[i] = a.Label
	}
	slices.Sort(labels)
	return labels
}

func recordAssets(t *testing.T, s *Store, taskID int64, items ...tools.AssetInput) {
	t.Helper()
	for _, in := range items {
		if _, err := s.InsertAsset(context.Background(), taskID, in); err != nil {
			t.Fatalf("InsertAsset(%+v): %v", in, err)
		}
	}
}

func TestListUntestedAssetsByScopeKind(t *testing.T) {
	t.Parallel()
	s := wholeCallStore(testDB(t))
	ctx := context.Background()

	base := fmt.Sprintf("untested%d.example", time.Now().UnixNano())
	host, elsewhere := "app."+base, "elsewhere-"+base
	const ip = "198.51.100.77"
	assets := map[string]tools.AssetInput{
		"root_domain":    {Type: AssetRootDomain, Domain: base},
		"subdomain":      {Type: AssetSubdomain, Domain: host},
		"ip":             {Type: AssetIP, IP: ip},
		"url":            {Type: AssetService, URL: "https://" + host + "/"},
		"url on ip":      {Type: AssetService, URL: "http://" + ip + ":8080/" + base},
		"ssh by domain":  {Type: AssetService, ServiceName: "ssh-" + base, Port: 22, Domain: host},
		"ssh by ip":      {Type: AssetService, ServiceName: "ssh-ip-" + base, Port: 22, IP: ip},
		"endpoint":       {Type: AssetEndpoint, Method: "GET", URL: "https://" + host + "/login"},
		"endpoint on ip": {Type: AssetEndpoint, Method: "GET", URL: "http://" + ip + "/login?" + base},
		"app":            {Type: AssetApp, AppName: "app-" + base},
		"elsewhere":      {Type: AssetService, URL: "https://" + elsewhere + "/"},
	}
	labels := map[string]string{
		"root_domain": base, "subdomain": host, "ip": ip,
		"url": "https://" + host + "/", "url on ip": "http://" + ip + ":8080/" + base,
		"ssh by domain": "ssh-" + base, "ssh by ip": "ssh-ip-" + base,
		"endpoint": "GET https://" + host + "/login", "endpoint on ip": "GET http://" + ip + "/login?" + base,
		"app": "app-" + base, "elsewhere": "https://" + elsewhere + "/",
	}
	onHost := []string{"subdomain", "url", "ssh by domain", "endpoint", "app"}
	onDomain := append([]string{"root_domain"}, onHost...)
	onIP := []string{"ip", "url on ip", "ssh by ip", "endpoint on ip", "app"}
	all := append(append([]string{"elsewhere"}, onDomain...), onIP[:4]...)

	company := func(name string, lines ...string) string {
		id, err := s.GetOrCreateCompany(ctx, name+" "+base, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) > 0 {
			if _, _, invalid, errs, err := s.AddCompanyScope(ctx, id, lines, "test"); err != nil || invalid > 0 {
				t.Fatalf("AddCompanyScope: %v %v", errs, err)
			}
		}
		return name + " " + base
	}
	for _, tt := range []struct {
		name  string
		scope [][2]string
		want  []string
	}{
		{"root_domain", [][2]string{{"root_domain", base}}, onDomain},
		{"subdomain", [][2]string{{"subdomain", host}}, onHost},
		{"wildcard", [][2]string{{"subdomain", "*." + base}}, onHost},
		{"ip", [][2]string{{"ip", ip}}, onIP},
		{"cidr", [][2]string{{"cidr", "198.51.100.0/24"}}, onIP},
		{"company domain and network", [][2]string{{"company", company("Hosts", base, "198.51.100.0/24")}}, append(append([]string{}, onDomain...), onIP[:4]...)},
		{"company without hosts", [][2]string{{"company", company("Bare")}}, []string{"app"}},
		{"icp and keyword restrict nothing", [][2]string{{"icp", "ICP-1"}, {"keyword", "acme"}}, all},
		{"no scope", nil, all},
	} {
		t.Run(tt.name, func(t *testing.T) {
			taskID, _ := testEngagement(t, s, "untested "+tt.name)
			for _, in := range assets {
				recordAssets(t, s, taskID, in)
			}
			for _, e := range tt.scope {
				if _, err := s.AddTaskScope(ctx, taskID, e[0], e[1], "", "manual"); err != nil {
					t.Fatal(err)
				}
			}
			for _, typ := range []string{"", AssetRootDomain, AssetIP, AssetSubdomain, AssetApp, AssetService, AssetEndpoint} {
				want := []string{}
				for _, k := range tt.want {
					if typ == "" || assets[k].Type == typ {
						want = append(want, labels[k])
					}
				}
				slices.Sort(want)
				if got := untestedLabels(t, s, taskID, typ); !slices.Equal(got, want) {
					t.Errorf("type %q: got %q, want %q", typ, got, want)
				}
			}
		})
	}
}

func TestListUntestedAssetsHostForms(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	n := time.Now().UnixNano()
	domain := fmt.Sprintf("forms%d.example", n)
	unicode := fmt.Sprintf("bücher%d.example", n)
	punycode := hostname.ASCII(unicode)
	if punycode == unicode {
		t.Fatalf("no punycode form of %q", unicode)
	}

	for _, tt := range []struct {
		name, kind, value string
		url, label        string
	}{
		{"port", "root_domain", domain, "https://" + domain + ":8443/", ""},
		{"upper case", "root_domain", domain, "HTTPS://WWW.FORMS" + domain[len("forms"):] + "/", "https://www." + domain + "/"},
		{"userinfo", "root_domain", domain, "https://admin:pa%40ss@user." + domain + "/", "https://user." + domain + "/"},
		{"trailing dot", "root_domain", domain, "https://dot." + domain + "./", ""},
		{"scope in Unicode, URL in punycode", "root_domain", unicode, "https://" + punycode + "/", ""},
		{"scope in Unicode, URL in Unicode", "root_domain", unicode, "https://www." + unicode + "/", ""},
		{"IPv6", "ip", "2001:db8::17", fmt.Sprintf("http://[2001:db8::17]/%d", n), ""},
		{"IPv6 with port in a network", "cidr", "2001:db8::/64", fmt.Sprintf("http://[2001:db8::17]:8080/%d", n), ""},
		{"IPv4 with port in a network", "cidr", "192.0.2.0/24", fmt.Sprintf("http://192.0.2.9:8080/%d", n), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			taskID, _ := testEngagement(t, s, "untested "+tt.name)
			if _, err := s.AddTaskScope(ctx, taskID, tt.kind, tt.value, "", "manual"); err != nil {
				t.Fatal(err)
			}
			recordAssets(t, s, taskID,
				tools.AssetInput{Type: AssetService, URL: tt.url},
				tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("http://203.0.113.200/%d", n)},
				tools.AssetInput{Type: AssetService, URL: "http://not" + domain + "/"})
			want := tt.label
			if want == "" {
				want = tt.url
			}
			if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{want}) {
				t.Errorf("got %q, want only %q", got, want)
			}
		})
	}
}

func TestListUntestedAssetsIgnoresUnenforcedScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "untested unenforced")
	base := fmt.Sprintf("enforced%d.example", taskID)
	pendingHost := fmt.Sprintf("pending%d.example", taskID)
	in, held := "https://"+base+"/", "https://"+pendingHost+"/"

	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", base, "", "manual"); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.AddTaskScope(ctx, taskID, "root_domain", pendingHost, "", "agent"); err != nil || !pending {
		t.Fatalf("agent entry: pending = %v, %v", pending, err)
	}
	// Written directly, as an engagement import or an older version would.
	for _, q := range []string{
		`INSERT INTO task_scope (task_id, kind, net, source) VALUES ($1, 'cidr', '0.0.0.0/0', 'manual')`,
		`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'subdomain', '*.com', 'manual')`,
	} {
		if _, err := s.ExecContext(ctx, q, taskID); err != nil {
			t.Fatal(err)
		}
	}
	recordAssets(t, s, taskID,
		tools.AssetInput{Type: AssetService, URL: in},
		tools.AssetInput{Type: AssetService, URL: held},
		tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("http://8.8.8.8/%d", taskID)},
		tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://broad%d.com/", taskID)})
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{in}) {
		t.Errorf("got %q, want only %q", got, in)
	}

	if _, err := s.ExecContext(ctx, `UPDATE task_scope SET pending = false WHERE task_id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{in, held}) {
		t.Errorf("after approval: got %q, want %q and %q", got, in, held)
	}
}

// An asset whose only host cannot be read is listed only where every host is
// in scope, as check_scope answers for it.
func TestListUntestedAssetsUnreadableURL(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, _ := testEngagement(t, s, "untested unreadable")
	base := fmt.Sprintf("unreadable%d.example", taskID)
	in, unreadable := "https://"+base+"/", fmt.Sprintf("/login/%d", taskID)
	recordAssets(t, s, taskID,
		tools.AssetInput{Type: AssetService, URL: in},
		tools.AssetInput{Type: AssetService, URL: unreadable})
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{unreadable, in}) {
		t.Errorf("without scope entries: got %q, want both", got)
	}
	addScope(t, s, taskID, "root_domain", base, "manual")
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{in}) {
		t.Errorf("got %q, want only %q", got, in)
	}
}

func TestListUntestedAssetsOfCompanyInScope(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "untested company")
	name := fmt.Sprintf("Untested Company %d", taskID)
	companyID, err := s.GetOrCreateCompany(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "company", name, "", "manual"); err != nil {
		t.Fatal(err)
	}
	owned := fmt.Sprintf("https://owned%d.example/", taskID)
	recordAssets(t, s, taskID,
		tools.AssetInput{Type: AssetService, URL: owned, CompanyID: &companyID},
		tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://unowned%d.example/", taskID)})
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, []string{owned}) {
		t.Errorf("got %q, want only %q", got, owned)
	}
}

func TestListUntestedAssetsPages(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "untested pages")
	otherTask, otherExp := testEngagement(t, s, "untested pages other")
	base := fmt.Sprintf("pages%d.example", taskID)
	for _, id := range []int64{taskID, otherTask} {
		if _, err := s.AddTaskScope(ctx, id, "root_domain", base, "", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	page := func(n int) ([]int64, int) {
		t.Helper()
		assets, total, err := s.ListUntestedAssets(ctx, taskID, "", 10, n*10)
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]int64, len(assets))
		for i, a := range assets {
			ids[i] = a.ID
		}
		return ids, total
	}

	var ids []int64
	for i := range 25 {
		in := tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://h%d.%s/", i, base)}
		id, err := s.InsertAsset(ctx, taskID, in)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		recordAssets(t, s, taskID, tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://h%d.outside-%s/", i, base)})
		recordAssets(t, s, otherTask, tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://other%d.%s/", i, base)})
	}

	var got []int64
	for n, want := range []int{10, 10, 5, 0} {
		p, total := page(n)
		if len(p) != want || total != 25 {
			t.Errorf("page %d: %d assets of %d, want %d of 25", n, len(p), total, want)
		}
		got = append(got, p...)
		// Recording an asset of a later page again must not move it to one already read.
		recordAssets(t, s, taskID, tools.AssetInput{Type: AssetService, URL: fmt.Sprintf("https://h%d.%s/", 24-n, base), PageTitle: "again"})
	}
	if !slices.Equal(got, ids) {
		t.Errorf("pages = %v, want %v", got, ids)
	}

	// Another engagement's fact on the same URL does not test it for this one.
	otherAsset, err := s.InsertAsset(ctx, otherTask, tools.AssetInput{Type: AssetService, URL: "https://h1." + base + "/"})
	if err != nil {
		t.Fatal(err)
	}
	for exp, asset := range map[int64]int64{expID: ids[0], otherExp: otherAsset} {
		if _, err := s.AddFact(ctx, exp, 0, map[string]any{"summary": "answers"}, []int64{asset}); err != nil {
			t.Fatal(err)
		}
	}
	if p, total := page(0); total != 24 || !slices.Equal(p, ids[1:11]) {
		t.Errorf("after a fact: %v of %d, want %v of 24", p, total, ids[1:11])
	}
}

// One match is enough, whichever address it is, and only facts take an asset
// off the list.
func TestListUntestedAssetsMatchesAnyAddress(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "untested-any-address")
	base := fmt.Sprintf("any%d.example", time.Now().UnixNano())
	for kind, value := range map[string]string{"cidr": "198.51.100.0/24", "root_domain": base} {
		if _, err := s.AddTaskScope(ctx, taskID, kind, value, "", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	other := "https://vendor-" + base + "/"
	recordAssets(t, s, taskID,
		tools.AssetInput{Type: AssetService, URL: other, IP: "198.51.100.7"},
		tools.AssetInput{Type: AssetService, URL: "https://app." + base + "/", IP: "203.0.113.7"},
		tools.AssetInput{Type: AssetService, URL: other + "out", IP: "203.0.113.7"},
		tools.AssetInput{Type: AssetApp, AppName: "app-" + base, Domain: "vendor-" + base},
		tools.AssetInput{Type: AssetService, ServiceName: "bare-" + base, Port: 22},
	)
	want := []string{"app-" + base, "bare-" + base, "https://app." + base + "/", other}
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, want) {
		t.Errorf("untested = %q, want %q", got, want)
	}

	if _, err := s.Exec(`
		WITH node AS (INSERT INTO exploration_nodes (exploration_id, kind, state) VALUES ($1, 'intent', 'open'), ($1, 'finding', 'confirmed') RETURNING id)
		INSERT INTO exploration_anchors (node_id, asset_id) SELECT node.id, a.id FROM node, assets a WHERE a.task_id = $2`, expID, taskID); err != nil {
		t.Fatal(err)
	}
	if got := untestedLabels(t, s, taskID, ""); !slices.Equal(got, want) {
		t.Errorf("untested with an intent and a finding on every asset = %q, want %q", got, want)
	}
}
