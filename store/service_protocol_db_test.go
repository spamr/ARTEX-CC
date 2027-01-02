package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/jackc/pgx/v5/pgconn"
)

// serviceRows lists name, protocol and description of the
// services of an engagement, oldest first.
func serviceRows(t *testing.T, s *Store, taskID int64) []string {
	t.Helper()
	return queryStrings(t, s, `SELECT CASE WHEN jsonb_typeof(extra) <> 'object' THEN extra::text
			ELSE concat_ws(' ', service_name, COALESCE(extra->>'proto', '-'), extra->>'description') END
		FROM assets WHERE task_id = $1 AND type = 'service' ORDER BY id`, taskID)
}

func TestServiceProtocols(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	type step func(t *testing.T, taskID int64)
	record := func(proto, desc string) step {
		return func(t *testing.T, taskID int64) {
			t.Helper()
			if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{
				Type: AssetService, ServiceName: "domain", IP: "192.0.2.53", Port: 53, Proto: proto, Description: desc,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	imported := func(proto any, desc string) step {
		return func(t *testing.T, taskID int64) {
			t.Helper()
			extra := map[string]any{"description": desc}
			if proto != nil {
				extra["proto"] = proto
			}
			importAsset(t, s, taskID, map[string]any{"type": AssetService, "service_name": "domain", "ip": "192.0.2.53", "port": 53, "extra": extra})
		}
	}
	stored := func(extra string) step {
		return func(t *testing.T, taskID int64) {
			t.Helper()
			if _, err := s.ExecContext(ctx, `INSERT INTO assets(type, service_type, service_name, ip, port, task_id, extra)
				VALUES ('service', 'other', 'domain', '192.0.2.53', 53, $1, $2)`, taskID, extra); err != nil {
				t.Fatal(err)
			}
		}
	}

	for name, tt := range map[string]struct {
		steps []step
		want  []string
	}{
		"two protocols":                {[]step{record("tcp", "a"), record("udp", "b"), record("tcp", "c")}, []string{"domain tcp c", "domain udp b"}},
		"sctp is the third":            {[]step{record("sctp", "a"), record("tcp", "b")}, []string{"domain sctp a", "domain tcp b"}},
		"case and spaces":              {[]step{record("tcp", "a"), record(" TCP\n", "b"), record("\tUdp ", "c")}, []string{"domain  TCP\n b", "domain \tUdp  c"}},
		"part of a word":               {[]step{imported("notudp", "a"), record("tcp", "b")}, []string{"domain tcp b"}},
		"known after unknown":          {[]step{record("", "a"), record("udp", "b"), record("tcp", "c")}, []string{"domain tcp c", "domain udp b"}},
		"unknown joins tcp":            {[]step{record("udp", "a"), record("tcp", "b"), record("", "c")}, []string{"domain udp a", "domain tcp c"}},
		"unknown beside udp":           {[]step{record("udp", "a"), record("", "b"), record("sctp", "c"), record("", "d")}, []string{"domain udp a", "domain - d", "domain sctp c"}},
		"unknown alone":                {[]step{record("", "a"), record("", "b")}, []string{"domain - b"}},
		"other value counts as tcp":    {[]step{record("tcp", "a"), record("tls", "b"), record("udp", "c")}, []string{"domain tls b", "domain udp c"}},
		"other value alone is kept":    {[]step{record("tls", "a"), record("", "b")}, []string{"domain tls b"}},
		"known after other value":      {[]step{record("tls", "a"), record("tcp", "b")}, []string{"domain tcp b"}},
		"legacy spelling":              {[]step{stored(`{"proto":" TCP "}`), record("tcp", "a"), record("", "b")}, []string{"domain tcp b"}},
		"legacy number":                {[]step{stored(`{"proto":6}`), record("udp", "a"), record("tcp", "b")}, []string{"domain tcp b", "domain udp a"}},
		"legacy list":                  {[]step{stored(`{"proto":["tcp"]}`), record("tcp", "a")}, []string{"domain tcp a"}},
		"imported, two protocols":      {[]step{imported("tcp", "a"), imported("udp", "b"), imported("tcp", "c")}, []string{"domain tcp a", "domain udp b"}},
		"imported known after unknown": {[]step{imported(nil, "a"), imported("udp", "b"), imported("tcp", "c")}, []string{"domain tcp a", "domain udp b"}},
		"imported unknown beside udp":  {[]step{imported("udp", "a"), imported(nil, "b")}, []string{"domain udp a", "domain - b"}},
		"imported unknown":             {[]step{imported("udp", "a"), imported("tcp", "b"), imported(nil, "c")}, []string{"domain udp a", "domain tcp b"}},
		"imported number":              {[]step{imported(17, "a"), imported("tcp", "b")}, []string{"domain 17 a"}},
		"imported object":              {[]step{imported(map[string]any{"x": nil}, "a"), imported(nil, "b"), imported("tcp", "c")}, []string{`domain {"x": null} a`}},
		"imported long value":          {[]step{imported(strings.Repeat("x", 5000), "a"), imported("tcp", "b")}, []string{"domain " + strings.Repeat("x", 5000) + " a"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			taskID, _ := testEngagement(t, s, "service-protocol")
			for _, step := range tt.steps {
				step(t, taskID)
			}
			if got := serviceRows(t, s, taskID); !slices.Equal(got, tt.want) {
				t.Errorf("services = %q, want %q", got, tt.want)
			}
		})
	}
}

// A UDP port is not hidden behind a service of its name that was recorded
// without a protocol and tested.
func TestServiceWithoutProtocolLeavesUDPUntested(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for _, order := range [][]string{{"", "udp"}, {"udp", ""}} {
		taskID, expID := testEngagement(t, s, "service-untested")
		for _, proto := range order {
			id, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetService, ServiceName: "domain", IP: "192.0.2.53", Port: 53, Proto: proto})
			if err == nil && proto == "" {
				_, err = s.AddFact(ctx, expID, 0, map[string]any{"summary": "tested"}, []int64{id})
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		untested, _, err := s.ListUntestedAssets(ctx, taskID, AssetService, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(untested) != 1 || untested[0].Label != "domain/udp" {
			t.Errorf("order %q: untested = %+v, want the UDP service", order, untested)
		}
	}
}

// Only the protocol is new in the identity: another name, address or domain is
// another service, and so is one without a port.
func TestServiceProtocolKeepsOtherIdentity(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	taskID, _ := testEngagement(t, s, "service-identity")
	base := tools.AssetInput{Type: AssetService, ServiceName: "ssh", IP: "192.0.2.1", Port: 22, Proto: "tcp"}
	name, address, domain, port, noPort := base, base, base, base, base
	name.ServiceName, address.IP, domain.Domain, port.Port, noPort.Port = "OpenSSH", "192.0.2.2", "h.invalid", 2222, 0
	for _, in := range []tools.AssetInput{base, name, address, domain, port, noPort} {
		in.Proto = ""
		for range 2 {
			if _, err := s.InsertAsset(context.Background(), taskID, in); err != nil {
				t.Fatal(err)
			}
		}
		in.Proto = "tcp"
		if _, err := s.InsertAsset(context.Background(), taskID, in); err != nil {
			t.Fatal(err)
		}
	}
	// The one without a port is added each time, as before.
	if got := serviceRows(t, s, taskID); len(got) != 5+3 {
		t.Errorf("services = %q, want 5 with a port and 3 without", got)
	}
}

func TestServiceProtocolIsShownAndFound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "service-protocol-shown")
	for _, in := range []tools.AssetInput{
		{ServiceName: "domain", Port: 53, Proto: "tcp"},
		{ServiceName: "domain", Port: 53, Proto: "UDP"},
		{ServiceName: "domain", Port: 53, Proto: "sctp"},
		{ServiceName: "ssh", Port: 22},
		{URL: "http://192.0.2.1:8080", Port: 8080, Proto: "udp"},
	} {
		in.Type, in.IP = AssetService, "192.0.2.1"
		if _, err := s.InsertAsset(ctx, taskID, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetIP, IP: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	for dsl, want := range map[string][]string{
		"port>0":                     {"domain", "domain/sctp", "domain/udp", "http://192.0.2.1:8080", "ssh"},
		"proto==tcp":                 {"domain", "ssh"},
		"proto!=tcp AND port>0":      {"domain/sctp", "domain/udp", "http://192.0.2.1:8080"},
		"proto==UDP AND port==53":    {"domain/udp"},
		"service_name==domain":       {"domain", "domain/sctp", "domain/udp"},
		"proto=sctp OR proto==other": {"domain/sctp"},
	} {
		assets, _, err := s.ListAssets(ctx, tools.AssetFilter{DSL: dsl, TaskID: taskID})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range assets {
			got = append(got, a.Label)
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", dsl, got, want)
		}
	}
}

func TestConcurrentServiceInserts(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "service-race")
	for i := range 40 {
		port := 1000 + i
		var wg sync.WaitGroup
		for _, proto := range []string{"", "tcp", "udp", "", "tcp", "udp"} {
			wg.Go(func() {
				if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetService, ServiceName: "x", IP: "192.0.2.1", Port: port, Proto: proto}); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		wantStrings(t, s, fmt.Sprintf("port %d", port), []string{"tcp", "udp"},
			`SELECT COALESCE(extra->>'proto', '-') FROM assets WHERE task_id = $1 AND port = $2 ORDER BY 1`, taskID, port)
	}
}

func TestAssignSetAsideWhileRecordingService(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "service-set-aside-race")
	for i := range 40 {
		port := 1000 + i
		details, _ := json.Marshal(map[string]any{"type": "service", "service_type": "other", "service_name": "x", "ip": "192.0.2.1", "port": port})
		var entry int64
		if err := s.QueryRowContext(ctx, `INSERT INTO asset_set_aside (asset_id, reason, task_ids, asset)
			VALUES (1, 'shared', ARRAY[$1::bigint], $2) RETURNING id`, taskID, string(details)).Scan(&entry); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := s.AssignSetAside(ctx, entry, taskID, false); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetService, ServiceName: "x", IP: "192.0.2.1", Port: port, Proto: "tcp"}); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		wantStrings(t, s, fmt.Sprintf("port %d", port), []string{"tcp"},
			`SELECT COALESCE(extra->>'proto', '-') FROM assets WHERE task_id = $1 AND port = $2`, taskID, port)
	}
}

// A shared entry has no protocol: its login belongs to the service that the
// engagement has had the longest, not to a new one on TCP.
func TestAssignSetAsideKeepsTheProtocol(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	for name, tt := range map[string]struct {
		stored []string
		entry  string
		want   []string
	}{
		"udp":                 {[]string{"UDP "}, "", []string{"UDP  1"}},
		"udp is older":        {[]string{"udp", "tcp"}, "", []string{"udp 1", "tcp 0"}},
		"tcp is older":        {[]string{"tcp", "udp"}, "", []string{"tcp 1", "udp 0"}},
		"none recorded":       {[]string{"", "udp"}, "", []string{"- 1", "udp 0"}},
		"no service":          {nil, "", []string{"- 1"}},
		"entry with protocol": {[]string{"udp"}, "tcp", []string{"udp 0", "tcp 1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			taskID, _ := testEngagement(t, s, "service-assign")
			for _, proto := range tt.stored {
				extra := map[string]any{}
				if proto != "" {
					extra["proto"] = proto
				}
				importAsset(t, s, taskID, map[string]any{"type": AssetService, "service_name": "snmp", "ip": "192.0.2.1", "port": 161, "extra": extra})
			}
			// The same service elsewhere is not this engagement's.
			other, _ := testEngagement(t, s, "service-assign-other")
			importAsset(t, s, other, map[string]any{"type": AssetService, "service_name": "snmp", "ip": "192.0.2.1", "port": 161, "extra": map[string]any{"proto": "sctp"}})
			details := map[string]any{"type": "service", "service_type": "other", "service_name": "snmp", "ip": "192.0.2.1", "port": 161}
			if tt.entry != "" {
				details["extra"] = map[string]any{"proto": tt.entry}
			}
			asset, _ := json.Marshal(details)
			var entry int64
			if err := s.QueryRowContext(ctx, `INSERT INTO asset_set_aside (asset_id, reason, task_ids, asset, auth)
				VALUES (1, 'shared', ARRAY[$1::bigint], $2, ARRAY['{"community":"x"}']) RETURNING id`, taskID, string(asset)).Scan(&entry); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AssignSetAside(ctx, entry, taskID, false); err != nil {
				t.Fatal(err)
			}
			if got := queryStrings(t, s, `SELECT concat_ws(' ', COALESCE(extra->>'proto', '-'), cardinality(auth)) FROM assets
				WHERE task_id = $1 ORDER BY id`, taskID); !slices.Equal(got, tt.want) {
				t.Errorf("protocols and logins = %q, want %q", got, tt.want)
			}
		})
	}
}

// The upgrade changes no row, whatever extra holds, and a server of an earlier
// version that still runs stores no service instead of a wrong one.
func TestServiceProtocolMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	old, dsn := databaseAt(t, 24)
	if _, err := old.ExecContext(ctx, `
		INSERT INTO explorations (id, goal) VALUES (1, 'g');
		INSERT INTO tasks (id, description, goal, exploration_id) VALUES (1, '', 'g', 1);
		INSERT INTO assets (type, service_type, service_name, ip, port, task_id, extra)
		SELECT 'service', 'other', 'n' || n, '192.0.2.1', NULLIF(n, 1), 1, e::jsonb
		FROM unnest(ARRAY['{}', '{"proto":"tcp"}', '{"proto":"UDP "}', '{"proto":"icmp"}', '{"proto":null}', '{"proto":6}', '{"proto":["udp"]}',
			'{"proto":{"a":1}}', '[]', '["proto"]', '"proto"', '7', 'null', '{"proto":"`+strings.Repeat("y", 9000)+`"}']) WITH ORDINALITY x(e, n)`); err != nil {
		t.Fatal(err)
	}
	const rows = `SELECT to_jsonb(a)::text FROM assets a ORDER BY id`
	before := queryStrings(t, old, rows)
	for range 2 {
		s, err := startUp(dsn, CredentialKeys{})
		if err != nil {
			t.Fatal(err)
		}
		if after := queryStrings(t, s, rows); !slices.Equal(after, before) {
			t.Errorf("the upgrade changed rows: %q, want %q", after, before)
		}
		for _, proto := range []string{"tcp", "udp", ""} {
			if _, err := s.InsertAsset(ctx, 1, tools.AssetInput{Type: AssetService, ServiceName: "new", IP: "192.0.2.1", Port: 99, Proto: proto}); err != nil {
				t.Error(err)
			}
		}
		wantStrings(t, s, "new services", []string{"tcp", "udp"}, `SELECT extra->>'proto' FROM assets WHERE service_name = 'new' ORDER BY id`)
		if _, err := s.ExecContext(ctx, `DELETE FROM assets WHERE service_name = 'new'`); err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	_, err := old.ExecContext(ctx, `INSERT INTO assets (type, service_type, service_name, ip, port, task_id) VALUES ('service', 'other', 'n2', '192.0.2.1', 2, 1)
		ON CONFLICT (task_id, COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type='service' AND service_type='other' DO UPDATE SET last_seen = now()`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P10" {
		t.Errorf("insert of an earlier version = %v, want it refused for its conflict target", err)
	}
}

// A line break in an index expression changes when a tool rewrites the line ends
// of a dump, and ON CONFLICT then no longer finds the restored index.
func TestIndexesHaveNoLineBreaks(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	if got := queryStrings(t, s, `SELECT indexdef FROM pg_indexes
		WHERE schemaname = current_schema() AND indexdef ~ '[\n\r]'`); len(got) > 0 {
		t.Errorf("indexes with a line break: %q", got)
	}
	if got := queryStrings(t, s, `SELECT indexname FROM pg_indexes
		WHERE schemaname = current_schema() AND indexname = 'uq_av2_service_other'`); len(got) != 1 {
		t.Errorf("uq_av2_service_other in the schema = %q", got)
	}
}
