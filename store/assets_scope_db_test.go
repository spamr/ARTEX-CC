package store

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// The host insert_assets checks is the host of the URL stored.
func TestStoredAssetURLHost(t *testing.T) {
	t.Parallel()
	parts := []string{"", "a.test", "b.test", "@", ":", ":80", ":p", "/", "?", "#", `\`, "%40", "İ.test", "[::1]", ".", " ", "x"}
	seen := 0
	for _, a := range parts {
		for _, b := range parts {
			for _, c := range parts {
				for _, d := range parts {
					for _, scheme := range []string{"http://", "//"} {
						raw := scheme + a + b + c + d
						checked := extractScopeTarget(tools.RedactURLUserinfo(strings.TrimSpace(raw)))
						if checked == "" {
							continue
						}
						u, err := url.Parse(NormalizeAssetURL(raw))
						if err != nil {
							continue
						}
						seen++
						if DomainKey(u.Hostname()) != DomainKey(checked) {
							t.Errorf("%q: checked as %q, stored as %q", raw, checked, u)
						}
					}
				}
			}
		}
	}
	if seen < 1000 {
		t.Errorf("only %d URLs compared", seen)
	}
}

// A stored URL is normalized again when it is exported and imported, which
// must not give it another host.
func TestStoredAssetURLKeepsItsHost(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-url-again")
	addScope(t, s, taskID, "root_domain", "in-again.example", "manual")
	reg := tools.NewRegistry()
	tools.RegisterAssetTools(reg, s, taskID)
	insert, _ := reg.Lookup("insert_assets")
	stored := 0
	for _, user := range []string{"", "u@", "u:p@"} {
		for _, port := range []string{"", ":", ":80"} {
			for _, sep := range []string{"/", "?", "#"} {
				for _, text := range []string{"a", "%zz", "%zz b"} {
					for _, end := range []string{"", "@", "@out-again.test/", "@in-again.example:/%zz@out-again.test/", "@in-again.example x@out-again.test/"} {
						raw := "http://" + user + "in-again.example" + port + sep + text + end
						in, _ := json.Marshal(map[string]any{"assets": []map[string]any{{"type": "service", "url": raw}}})
						r, err := insert.Run(ctx, in)
						if err != nil || r.IsError {
							t.Fatalf("insert_assets: %v %s", err, r.Content)
						}
						var out struct{ Results []struct{ ID int64 } }
						if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
							t.Fatal(err)
						}
						if len(out.Results) == 0 {
							continue
						}
						stored++
						var u string
						if err := s.QueryRowContext(ctx, `SELECT url FROM assets WHERE id = $1`, out.Results[0].ID).Scan(&u); err != nil {
							t.Fatal(err)
						}
						for range 4 {
							if domain, _, _, ok := assetURLCredential(u); ok && domain != "in-again.example" {
								t.Errorf("%q: stored text holds a credential for %s", raw, domain)
							}
							if host := extractScopeTarget(u); host != "in-again.example" {
								t.Errorf("%q: stored text %q reads as host %q", raw, u, host)
								break
							}
							u = NormalizeAssetURL(u)
						}
					}
				}
			}
		}
	}
	if stored < 50 {
		t.Errorf("only %d URLs were stored", stored)
	}
}

func TestInsertAssetsStoresOnlyCheckedHosts(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "asset-hosts")
	addScope(t, s, taskID, "root_domain", "in-asset.example", "manual")
	reg := tools.NewRegistry()
	tools.RegisterAssetTools(reg, s, taskID)
	insert, _ := reg.Lookup("insert_assets")

	parts := []string{"in-asset.example", "out-asset.test", "@", ":", "/", "?", "#", `\`, "x"}
	var assets []map[string]any
	var ids []int64
	flush := func() {
		in, _ := json.Marshal(map[string]any{"assets": assets})
		if r, err := insert.Run(ctx, in); err != nil || r.IsError {
			t.Fatalf("insert_assets: %v %s", err, r.Content)
		} else {
			var out struct{ Results []struct{ ID int64 } }
			if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
				t.Fatal(err)
			}
			for _, a := range out.Results {
				ids = append(ids, a.ID)
			}
		}
		assets = nil
	}
	for _, a := range parts[:2] {
		for _, b := range parts {
			for _, c := range parts {
				for _, d := range parts {
					assets = append(assets, map[string]any{"type": "service", "url": "http://" + a + b + c + d + parts[1-len(assets)%2] + "/"})
					if len(assets) == 50 {
						flush()
					}
				}
			}
		}
	}
	flush()
	rows, err := s.QueryContext(ctx, `SELECT url FROM assets WHERE id = ANY($1)`, ids)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	stored := 0
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		stored++
		u, err := url.Parse(raw)
		if err != nil || (u.Hostname() != "in-asset.example" && !strings.HasSuffix(u.Hostname(), ".in-asset.example")) {
			t.Errorf("stored %q", raw)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if stored == 0 {
		t.Error("nothing was stored")
	}
	var credentials int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM task_credentials WHERE task_id = $1 AND domain = 'out-asset.test'`, taskID).Scan(&credentials); err != nil {
		t.Fatal(err)
	}
	if credentials != 0 {
		t.Errorf("%d credentials for a host out of scope", credentials)
	}
}
