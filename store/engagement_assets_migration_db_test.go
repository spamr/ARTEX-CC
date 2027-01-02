package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// databaseAt returns a new database with the schema as migration version left
// it, and its DSN.
func databaseAt(t *testing.T, version int) (*Store, string) {
	t.Helper()
	ctx := context.Background()
	admin := testDB(t)
	// Two parallel tests can read the same time.
	name := fmt.Sprintf("artex_at_%d_%s", version, strings.ToLower(rand.Text()))
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(ctx, `DROP DATABASE `+name+` WITH (FORCE)`); err != nil {
			t.Error(err)
		}
	})
	dsn := withDatabase(t, os.Getenv("ARTEX_TEST_PG"), name)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	migrations, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	upTo := fstest.MapFS{}
	for _, m := range migrations {
		if m.version <= version {
			upTo[m.name] = &fstest.MapFile{Data: []byte(m.sql)}
		}
	}
	if err := withSchemaMigrationLock(ctx, db, func(conn *sql.Conn) error {
		if err := applySchema(ctx, conn); err != nil {
			return err
		}
		return applyMigrations(ctx, conn, upTo)
	}); err != nil {
		t.Fatal(err)
	}
	return &Store{DB: db}, dsn
}

// sharedAssets are rows as versions before migration 0021 left them. The
// engagements are 1, 2 and 3, and 99 is one deleted before.
const sharedAssets = `
INSERT INTO companies (id, name, nkey) VALUES (1, 'Alpha', 'alpha'), (2, 'Beta', 'beta');
INSERT INTO explorations (id, goal) SELECT g, 'goal ' || g FROM generate_series(1, 3) g;
INSERT INTO tasks (id, description, goal, exploration_id, company_id, created_at)
	SELECT g, '', 'goal ' || g, g, CASE g WHEN 1 THEN 1 END, CASE g WHEN 3 THEN now() - interval '1 day' ELSE now() - interval '9 days' END
	FROM generate_series(1, 3) g;
INSERT INTO assets (id, type, service_type, url, task_ids, extra, technologies, company_id, created_at, last_seen, updated_at)
SELECT id, 'service', 'http', url, tasks::bigint[], extra::jsonb, '{nginx}', company, now() - interval '5 days', now() - interval '4 days', now() - interval '3 days'
FROM (VALUES
	(1,  'http://own.example/',       '{1}',    '{"page_title":"own","auth":[{"pass":"own-b"},{"pass":"own-a"},null,{"pass":"own-b"}]}', 2),
	(2,  'http://shared.example/',    '{2,1}',  '{"page_title":"shared","auth":[{"pass":"shared-secret"}],"params":[{"name":"q"}]}', 1),
	(3,  'http://plain.example/',     '{1,2,2}','{"page_title":"plain"}', NULL),
	(4,  'http://older.example/',     '{3}',    '{"page_title":"older","auth":[{"pass":"older-secret"}]}', NULL),
	(5,  'http://former.example/',    '{1,99}', '{"page_title":"former","auth":{"pass":"former-secret"}}', NULL),
	(6,  'http://orphan.example/',    '{}',     '{"page_title":"orphan-title","auth":"root:orphan-secret"}', NULL),
	(7,  'http://dead.example/',      '{99}',   '{"page_title":"dead-title"}', 2),
	(8,  'http://cited.example/',     '{1}',    '{"page_title":"cited","auth":[{"pass":"cited-secret"}]}', NULL),
	(9,  'http://ops:cited-url-secret@cited-dead.example/', '{}', '{"page_title":"cited-dead-title","auth":[{"pass":"cited-dead-secret"}],"deep":{"kept":null}}', NULL),
	(10, 'http://scalar.example/',    '{1}',    '"auth"', NULL),
	(11, 'http://list.example/',      '{1,2}',  '["auth"]', NULL),
	(12, 'http://null.example/',      '{1}',    '{"auth":null}', NULL),
	(13, 'http://ops:url-secret@orphan2.example/', '{}', '{}', NULL),
	(14, 'http://company.example/',   '{2,3}',  '{}', 1)
) a(id, url, tasks, extra, company);
INSERT INTO assets (id, type, domain, root_domain, ip, port, service_type, service_name, record_type, bundle_id, app_name, url, method, task_ids, extra) VALUES
	(20, 'root_domain', 'example', 'example', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '{1,2}', '{}'),
	(21, 'subdomain', 'www.example', 'example', '192.0.2.1', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '{1,2}', '{}'),
	(22, 'subdomain', 'www.example', 'example', NULL, NULL, NULL, NULL, 'MX', NULL, NULL, NULL, NULL, '{1,2}', '{}'),
	(23, 'ip', NULL, NULL, '192.0.2.1', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '{1,2}', '{}'),
	(24, 'service', 'www.example', NULL, NULL, 22, 'other', 'ssh', NULL, NULL, NULL, NULL, NULL, '{1,2}', '{}'),
	(25, 'endpoint', 'www.example', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'http://www.example/x', 'GET', '{1,2}', '{}'),
	(26, 'app', NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'example.app', 'App', NULL, NULL, '{1,2}', '{}'),
	(27, 'app', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'App', NULL, NULL, '{1,2}', '{}');
SELECT setval('assets_id_seq', 27);
INSERT INTO exploration_nodes (id, exploration_id, kind, state, payload, updated_at) VALUES
	(1, 1, 'intent', 'open', '{"summary":"one","asset_ids":[2,1]}', now() - interval '3 days'),
	(2, 2, 'intent', 'open', '{"summary":"two","asset_ids":[3,2,777]}', now() - interval '3 days'),
	(3, 2, 'intent', 'open', '{"summary":"cites","asset_ids":[8,9]}', now() - interval '3 days'),
	(4, 2, 'finding', 'confirmed', '{}', now() - interval '3 days');
SELECT setval('exploration_nodes_id_seq', 4);
INSERT INTO exploration_anchors VALUES (1, 2), (1, 1), (2, 3), (2, 2), (3, 8), (3, 9), (4, 2);
`

// startUp opens the database as serve does.
func startUp(dsn string, keys CredentialKeys) (*Store, error) {
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		return nil, err
	}
	s.SetCredentialKeys(keys)
	if err := s.RunBackfills(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// databaseState describes the rows and the definitions the upgrade changes.
func databaseState(t *testing.T, s *Store) string {
	t.Helper()
	var out string
	if err := s.QueryRowContext(context.Background(), `SELECT concat_ws(E'\n',
		(SELECT string_agg(a::text, E'\n' ORDER BY id) FROM assets a),
		(SELECT string_agg(a::text, E'\n' ORDER BY node_id, asset_id) FROM exploration_anchors a),
		(SELECT string_agg(n::text, E'\n' ORDER BY id) FROM exploration_nodes n),
		(SELECT string_agg(f::text, E'\n' ORDER BY id) FROM findings f),
		(SELECT max(version)::text FROM schema_migrations),
		(SELECT string_agg(indexdef, E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname = 'public'),
		(SELECT string_agg(tgname || tgenabled::text, ' ' ORDER BY tgname) FROM pg_trigger WHERE NOT tgisinternal),
		(SELECT string_agg(table_name || '.' || column_name, ' ' ORDER BY table_name, column_name) FROM information_schema.columns WHERE table_schema = 'public'))`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// sharedAssetDatabase is a database of the version before migration 0021 with
// sharedAssets, and findings of engagement 2 on the asset it shares.
func sharedAssetDatabase(t *testing.T) (*Store, string) {
	t.Helper()
	ctx := context.Background()
	old, dsn := databaseAt(t, 20)
	if _, err := old.ExecContext(ctx, sharedAssets); err != nil {
		t.Fatal(err)
	}
	loc := tools.FindingLocation{Method: "GET", Path: "/"}
	if _, err := old.ExecContext(ctx, `INSERT INTO findings (id, task_id, node_id, vulnclass, asset_ids, method, path, fingerprint, updated_at) VALUES
		(1, 2, 4, 'xss', '[2]', 'GET', '/', $1, now() - interval '3 days'),
		(2, 1, NULL, 'xss', '[2]', 'GET', '/', $1, now() - interval '3 days')`,
		tools.FindingFingerprint("xss", []int64{2}, loc)); err != nil {
		t.Fatal(err)
	}
	if _, err := old.ExecContext(ctx, `SELECT setval('findings_id_seq', 2)`); err != nil {
		t.Fatal(err)
	}
	return old, dsn
}

// Not parallel: it replaces the default logger.
func TestMigrationGivesEachEngagementItsAssets(t *testing.T) {
	old, dsn := sharedAssetDatabase(t)
	ctx := context.Background()
	stamps := func(q string) (out string) {
		t.Helper()
		if err := old.QueryRowContext(ctx, q).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const nodeStamps = `SELECT string_agg(updated_at::text, ' ' ORDER BY id) FROM exploration_nodes`
	const findingStamps = `SELECT string_agg(updated_at::text, ' ' ORDER BY id) FROM findings`
	const keptStamps = `SELECT string_agg(concat_ws(' ', id, created_at, last_seen, updated_at), ',' ORDER BY id) FROM assets WHERE id IN (1, 2, 3, 5, 8, 10)`
	before := []string{stamps(nodeStamps), stamps(findingStamps), stamps(keptStamps)}

	var log bytes.Buffer
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	defer slog.SetDefault(logger)
	s, err := startUp(dsn, CredentialKeys{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	slog.SetDefault(logger)

	if after := []string{stamps(nodeStamps), stamps(findingStamps), stamps(keptStamps)}; !slices.Equal(after, before) {
		t.Errorf("times changed:\nbefore %q\nafter  %q", before, after)
	}
	if strings.Contains(databaseState(t, s), "updD") {
		t.Error("a trigger is still disabled")
	}

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	first := slices.IndexFunc(lines, func(l string) bool {
		return strings.Contains(l, "needs a backup") && strings.Contains(l, `"assets":22`)
	})
	last := slices.IndexFunc(lines, func(l string) bool {
		return strings.Contains(l, `"assets":32,"set_aside":8,"set_aside_shared":2,"set_aside_former":2,"set_aside_orphaned":4,"set_aside_logins":7`)
	})
	if first < 0 || last <= first {
		t.Errorf("log does not announce the backup and then report the counts:\n%s", log.String())
	}
	if strings.Contains(log.String(), "secret") || strings.Contains(log.String(), "own-") {
		t.Errorf("log holds a login:\n%s", log.String())
	}

	// Titles and logins by URL. Every engagement keeps the details of what it recorded.
	type details struct{ title, auth string }
	for taskID, want := range map[int64]map[string]details{
		1: {
			"http://own.example/": {"own", `[{"pass":"own-b"},{"pass":"own-a"}]`}, "http://shared.example/": {"shared", "null"},
			"http://plain.example/": {"plain", "null"}, "http://former.example/": {"former", "null"},
			"http://cited.example/": {"cited", `[{"pass":"cited-secret"}]`}, "http://scalar.example/": {"", "null"},
			"http://list.example/": {"", "null"}, "http://null.example/": {"", "null"},
		},
		2: {
			"http://shared.example/": {"shared", "null"}, "http://plain.example/": {"plain", "null"}, "http://list.example/": {"", "null"},
			"http://company.example/": {"", "null"}, "http://cited.example/": {"", "null"}, "http://cited-dead.example/": {"", "null"},
		},
		3: {"http://older.example/": {"older", "null"}, "http://company.example/": {"", "null"}},
	} {
		assets, _, err := s.ListAssets(ctx, tools.AssetFilter{TaskID: taskID, DSL: "service_type==http", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]details{}
		for _, a := range assets {
			title, _ := a.Data["page_title"].(string)
			auth, _ := json.Marshal(a.Data["auth"])
			got[a.Label] = details{title, string(auth)}
			_, hasTech := a.Data["technologies"]
			if cited := taskID == 2 && strings.Contains(a.Label, "cited"); cited == hasTech {
				t.Errorf("engagement %d, %s: technologies present = %v", taskID, a.Label, hasTech)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("engagement %d:\ngot  %v\nwant %v", taskID, got, want)
		}
	}
	for _, taskID := range []int64{1, 2} {
		counts, err := s.CountAssetsByType(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}
		services := map[int64]int{1: 9, 2: 7}[taskID]
		if want := map[string]int{"root_domain": 1, "subdomain": 2, "ip": 1, "service": services, "endpoint": 1, "app": 2}; !reflect.DeepEqual(counts, want) {
			t.Errorf("engagement %d: %v, want %v", taskID, counts, want)
		}
	}

	scan := func(q string) string {
		t.Helper()
		var out sql.NullString
		if err := s.QueryRowContext(ctx, q).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out.String
	}
	for what, c := range map[string][2]string{
		"asset ids kept by the first engagement": {`SELECT string_agg(id::text, ' ' ORDER BY id) FROM assets WHERE id < 28 AND task_id = 1`, "1 2 3 5 8 10 11 12 20 21 22 23 24 25 26 27"},
		"own company":                            {`SELECT company_id::text FROM assets WHERE id = 1`, "2"},
		"shared company":                         {`SELECT string_agg(COALESCE(company_id, 0)::text, ' ' ORDER BY task_id) FROM assets WHERE url = 'http://shared.example/'`, "1 0"},
		"company neither engagement names":       {`SELECT count(company_id)::text FROM assets WHERE url = 'http://company.example/'`, "0"},
		"references to another engagement's asset": {`SELECT count(*)::text FROM (
			SELECT an.asset_id AS id, t.id AS task FROM exploration_anchors an JOIN exploration_nodes n ON n.id = an.node_id JOIN tasks t USING (exploration_id)
			UNION ALL SELECT e::bigint, t.id FROM exploration_nodes n JOIN tasks t USING (exploration_id), jsonb_array_elements_text(n.payload->'asset_ids') e WHERE e <> '777'
			UNION ALL SELECT e::bigint, task_id FROM findings, jsonb_array_elements_text(asset_ids) e
			) r WHERE NOT EXISTS (SELECT 1 FROM assets a WHERE a.id = r.id AND a.task_id = r.task)`, "0"},
		"references": {`SELECT concat_ws(' ', (SELECT count(*) FROM exploration_anchors), (SELECT string_agg(jsonb_array_length(payload->'asset_ids')::text, ',' ORDER BY id) FROM exploration_nodes))`, "7 2,3,2"},
		"order of a node's asset ids": {`SELECT string_agg(COALESCE(a.url, '?'), ' ' ORDER BY ord) FROM exploration_nodes n,
			jsonb_array_elements_text(n.payload->'asset_ids') WITH ORDINALITY e(id, ord) LEFT JOIN assets a ON a.id = e.id::bigint WHERE n.id = 2`, "http://plain.example/ http://shared.example/ ?"},
		"set aside": {`SELECT string_agg(concat_ws('|', asset_id, reason, task_ids, gone_task_ids, auth), ' ' ORDER BY asset_id) FROM asset_set_aside`,
			`2|shared|{1,2}|{}|{"{\"pass\": \"shared-secret\"}"} 4|former|{3}|{}|{"{\"pass\": \"older-secret\"}"} 5|former|{1}|{99}|{"{\"pass\": \"former-secret\"}"} ` +
				`6|orphaned|{}|{}|{"\"root:orphan-secret\""} 7|orphaned|{}|{99}|{} 9|orphaned|{}|{}|{"{\"pass\": \"cited-dead-secret\"}","{\"url\": \"http://ops:cited-url-secret@cited-dead.example/\"}"} ` +
				`13|orphaned|{}|{}|{"{\"url\": \"http://ops:url-secret@orphan2.example/\"}"} 14|shared|{2,3}|{}|{}`},
		"set-aside details":              {`SELECT concat_ws(' ', asset->>'url', asset->'extra'->>'page_title', asset->>'company_id') FROM asset_set_aside WHERE asset_id = 7`, "http://dead.example/ dead-title 2"},
		"set-aside companies":            {`SELECT string_agg(asset->>'company_id', ' ' ORDER BY asset_id) FROM asset_set_aside WHERE reason = 'shared'`, "1 1"},
		"set-aside logins in details":    {`SELECT count(*)::text FROM asset_set_aside WHERE asset::text LIKE '%secret%'`, "0"},
		"table of findings to redo":      {`SELECT to_regclass('finding_fingerprint_redo')::text`, ""},
		"nulls inside set-aside details": {`SELECT asset->'extra'->>'deep' FROM asset_set_aside WHERE asset_id = 9`, `{"kept": null}`},
		"set-aside creation times":       {`SELECT count(*)::text FROM asset_set_aside WHERE asset->>'created_at' IS NULL OR (asset->>'created_at')::timestamptz > now() - interval '4 days'`, "0"},
		"fingerprint of the first":       {`SELECT (fingerprint = '` + tools.FindingFingerprint("xss", []int64{2}, tools.FindingLocation{Method: "GET", Path: "/"}) + `')::text FROM findings WHERE id = 2`, "true"},
		"logins left in extra":           {`SELECT count(*)::text FROM assets WHERE jsonb_typeof(extra) = 'object' AND extra ? 'auth'`, "0"},
		"created before the engagement":  {`SELECT count(*)::text FROM assets a JOIN tasks t ON t.id = a.task_id WHERE a.created_at < t.created_at`, "0"},
	} {
		if got := scan(c[0]); got != c[1] {
			t.Errorf("%s:\ngot  %s\nwant %s", what, got, c[1])
		}
	}

	// Reporting the finding of engagement 2 again is still refused.
	var shared int64
	if err := s.QueryRowContext(ctx, `SELECT id FROM assets WHERE task_id = 2 AND url = 'http://shared.example/'`).Scan(&shared); err != nil {
		t.Fatal(err)
	}
	loc := tools.FindingLocation{Method: "GET", Path: "/"}
	_, _, err = s.AddFinding(ctx, tools.FindingInput{TaskID: 2, ExplorationID: 2, VulnClass: "xss", Severity: "high", Summary: "again",
		AssetIDs: []int64{shared}, Location: loc, Fingerprint: tools.FindingFingerprint("xss", []int64{shared}, loc)})
	if dup := (*tools.DuplicateFindingError)(nil); !errors.As(err, &dup) || dup.Existing.ID != 1 {
		t.Errorf("reporting finding 1 again: %v", err)
	}

	// Nothing the tools return holds what was set aside, whatever is asked for.
	for _, engagement := range [][2]int64{{1, 1}, {2, 2}, {3, 3}, {0, 0}} {
		reg := tools.NewRegistry()
		tools.RegisterAll(reg, s, engagement[0], engagement[1])
		for _, tool := range reg.Tools() {
			if !tool.ReadOnly || strings.HasPrefix(tool.Name, "enrich_") {
				continue
			}
			for _, args := range []string{
				`{"task_id":2,"since":"2000-01-01T00:00:00Z","limit":200,"page_size":100,"dsl":"url!=none","node_id":1,"id":0}`,
				`{"task_id":3,"dsl":"secret","ids":[2,4,5,6,7,9,13,14],"format":"csv","target":"http://orphan.example/"}`,
				`{"dsl":"orphan","id":6}`,
			} {
				r, err := tool.Run(ctx, json.RawMessage(args))
				if err != nil {
					t.Fatal(err)
				}
				for _, mark := range []string{"shared-secret", "older-secret", "former-secret", "orphan-secret", "url-secret", "cited-dead-secret", "orphan-title", "dead-title", "cited-dead-title", "set_aside"} {
					if strings.Contains(r.Content, mark) {
						t.Errorf("%s in engagement %d shows %s: %s", tool.Name, engagement[0], mark, r.Content)
					}
				}
			}
		}
	}

	state := databaseState(t, s)
	again, err := startUp(dsn, CredentialKeys{})
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	if after := databaseState(t, s); after != state {
		t.Error("the next start changed the database")
	}

	// What was set aside goes with the last engagement it can belong to.
	for _, step := range []struct {
		deleted int64
		want    string
	}{{1, "2 4 6 7 9 13 14"}, {2, "4 6 7 9 13 14"}, {3, "6 7 9 13"}} {
		if err := s.DeleteEngagement(ctx, step.deleted); err != nil {
			t.Fatal(err)
		}
		if got := scan(`SELECT string_agg(asset_id::text, ' ' ORDER BY asset_id) FROM asset_set_aside`); got != step.want {
			t.Errorf("after deleting engagement %d: set aside %s, want %s", step.deleted, got, step.want)
		}
	}
}

func TestEngagementAssetsUpgradeInterrupted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	old, dsn := sharedAssetDatabase(t)
	before := databaseState(t, old)

	raw, err := fs.ReadFile(migrationsFS(), "0021_engagement_assets.sql")
	if err != nil {
		t.Fatal(err)
	}
	statements := strings.SplitAfter(string(raw), ";\n")
	if len(statements) < 30 {
		t.Fatalf("%d statements", len(statements))
	}
	conn, err := old.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= len(statements); n++ {
		cut := migration{version: 21, name: "0021_engagement_assets.sql", sql: strings.Join(statements[:n], "") + "SELECT 1/0;"}
		if err := applyMigration(ctx, conn, cut); err == nil || !strings.Contains(err.Error(), "division by zero") {
			t.Fatalf("after statement %d: %v", n, err)
		}
		if databaseState(t, old) != before {
			t.Fatalf("stopping after statement %d changed the database", n)
		}
	}
	conn.Close()

	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.ExecContext(ctx, backfillsTable); err != nil {
		t.Fatal(err)
	}
	var disabled int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgenabled = 'D'`).Scan(&disabled); err != nil || disabled > 0 {
		t.Errorf("the migration left %d triggers disabled, %v", disabled, err)
	}
	s.SetCredentialKeys(CredentialKeys{Current: testKey(1)})
	stopped := errors.New("stopped")
	migrated := databaseState(t, s)
	if !strings.Contains(migrated, "finding_fingerprint_redo") {
		t.Fatal("no fingerprint to replace")
	}
	if err := runBackfill(ctx, s.DB, assetAuthBackfill, func(ctx context.Context, tx *sql.Tx) error {
		if err := s.backfillAssetAuth(ctx, tx); err != nil {
			return err
		}
		return stopped
	}); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if databaseState(t, s) != migrated {
		t.Error("the stopped encryption changed the database")
	}
	if err := runBackfill(ctx, s.DB, fingerprintBackfill, func(ctx context.Context, tx *sql.Tx) error {
		if err := backfillFindingFingerprints(ctx, tx); err != nil {
			return err
		}
		return stopped
	}); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if databaseState(t, s) != migrated {
		t.Error("the stopped fingerprint step changed the database")
	}
	done, err := startUp(dsn, CredentialKeys{Current: testKey(1)})
	if err != nil {
		t.Fatal(err)
	}
	defer done.Close()
	if strings.Contains(databaseState(t, s), "finding_fingerprint_redo") {
		t.Error("the next start left fingerprints to redo")
	}
	if n := plaintextLogins(t, s); n != 0 {
		t.Errorf("the next start left %d logins in plaintext", n)
	}
}

func TestEngagementAssetsUpgradeBySeveralServers(t *testing.T) {
	t.Parallel()
	_, dsn := sharedAssetDatabase(t)
	_, aloneDSN := sharedAssetDatabase(t)
	keys := CredentialKeys{Current: testKey(1)}
	alone, err := startUp(aloneDSN, keys)
	if err != nil {
		t.Fatal(err)
	}
	defer alone.Close()

	servers := make([]*Store, 4)
	var wg sync.WaitGroup
	for i := range servers {
		wg.Go(func() {
			var err error
			if servers[i], err = startUp(dsn, keys); err != nil {
				t.Errorf("server %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	const summary = `SELECT concat_ws(' ', (SELECT string_agg(concat_ws('|', id, task_id, url, extra, cardinality(auth)), ' ' ORDER BY id) FROM assets),
		(SELECT string_agg(concat_ws('|', asset_id, reason, task_ids, cardinality(auth)), ' ' ORDER BY id) FROM asset_set_aside),
		(SELECT string_agg(fingerprint, ' ' ORDER BY id) FROM findings), (SELECT count(*) FROM schema_migrations))`
	var got, want string
	if err := alone.QueryRow(summary).Scan(&want); err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		if s == nil {
			continue
		}
		defer s.Close()
		if err := s.QueryRow(summary).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("four servers left\n%s\none leaves\n%s", got, want)
		}
		if n := plaintextLogins(t, s); n != 0 {
			t.Errorf("%d logins in plaintext", n)
		}
	}
}

func plaintextLogins(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.QueryRowContext(context.Background(), `SELECT count(*) FROM
		(SELECT unnest(auth) e FROM assets UNION ALL SELECT unnest(auth) FROM asset_set_aside) l WHERE e NOT LIKE 'enc:v2:%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Logins stay readable, and assets unchanged, through the first key, the next
// one and a start with neither.
func TestStoredAssetLoginsAreEncryptedAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, dsn := sharedAssetDatabase(t)
	first, second := testKey(1), testKey(2)
	open := func(keys CredentialKeys) *Store {
		t.Helper()
		s, err := startUp(dsn, keys)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	shown := func(s *Store) (string, string) {
		t.Helper()
		data := assetData(t, s, 1, 1)
		var stamps string
		if err := s.QueryRowContext(ctx, `SELECT string_agg(updated_at::text, ' ' ORDER BY id) FROM assets`).Scan(&stamps); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(data["auth"], data["auth_error"]), stamps
	}
	setAside := func(s *Store) string {
		t.Helper()
		var id int64
		var auth stringArray
		if err := s.QueryRowContext(ctx, `SELECT id, auth FROM asset_set_aside WHERE asset_id = 2`).Scan(&id, &auth); err != nil || len(auth) != 1 {
			t.Fatalf("%q, %v", auth, err)
		}
		plain, _, err := s.credentialKeys.Open(auth[0], authPlace("asset_set_aside", 0, id))
		if err != nil {
			t.Fatal(err)
		}
		return canonicalJSON(plain)
	}
	const login, aside = `[map[pass:own-b] map[pass:own-a]] <nil>`, `{"pass":"shared-secret"}`

	s := open(CredentialKeys{})
	auth, stamps := shown(s)
	if auth != login || plaintextLogins(t, s) != 10 {
		t.Fatalf("without a key: %s, %d in plaintext", auth, plaintextLogins(t, s))
	}
	check := func(when string, s *Store, wantPlaintext int) {
		t.Helper()
		gotAuth, gotStamps := shown(s)
		if gotAuth != login || setAside(s) != aside {
			t.Errorf("%s: logins %s and %s, want %s and %s", when, gotAuth, setAside(s), login, aside)
		}
		if gotStamps != stamps {
			t.Errorf("%s: updated_at changed", when)
		}
		if n := plaintextLogins(t, s); n != wantPlaintext {
			t.Errorf("%s: %d logins in plaintext, want %d", when, n, wantPlaintext)
		}
	}
	s = open(CredentialKeys{Current: first})
	check("first start with a key", s, 0)

	s.SetCredentialKeys(CredentialKeys{Current: second, Previous: first})
	check("new key", s, 0)
	for _, dryRun := range []bool{true, false, false} {
		before := databaseState(t, s)
		res, err := s.RekeyAssetAuth(ctx, dryRun)
		if dryRun && databaseState(t, s) != before {
			t.Error("a dry run changed the database")
		}
		if err != nil || len(res.Problems) > 0 || res.PreviousKey+res.Current != 10 {
			t.Fatalf("rekey: %+v, %v", res, err)
		}
	}
	s.SetCredentialKeys(CredentialKeys{Current: second})
	check("rekeyed", s, 0)

	s.SetCredentialKeys(CredentialKeys{Current: first})
	res, err := s.RekeyAssetAuth(ctx, false)
	if err != nil || len(res.Problems) != 10 || strings.Contains(fmt.Sprint(res.Problems), "secret") {
		t.Errorf("rekey with the wrong key: %+v, %v", res, err)
	}
	s.SetCredentialKeys(CredentialKeys{Current: second})
	check("after a rekey with the wrong key", s, 0)
}
