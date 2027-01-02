package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
)

const engagementAssetsMigration = 21

// announceEngagementAssets says what migration 0021 is about to do to a
// database with assets, and returns how many it has.
func announceEngagementAssets(ctx context.Context, conn *sql.Conn) (int64, error) {
	var assets int64
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM assets`).Scan(&assets); err != nil {
		return 0, err
	}
	if assets > 0 {
		slog.Warn("giving each engagement its own copy of its assets; earlier versions cannot use the database afterwards, "+
			"so going back needs a backup made before this upgrade. This can take minutes on a large database. "+
			"If it is interrupted, nothing changes and the next start does it again, so an MCP client that stops a slow server never gets past it: "+
			"stop every server and run artex-cc serve once in a terminal, without --stdio but with the same database, data directory and ARTEX_CREDENTIAL_KEY, until it logs \"serving\"", "assets", assets)
	}
	return assets, nil
}

func reportEngagementAssets(ctx context.Context, conn *sql.Conn, before int64) {
	var after int64
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM assets`).Scan(&after); err != nil {
		slog.Warn("each engagement has its own assets, but counting them failed", "err", err)
		return
	}
	c, err := countSetAside(ctx, conn)
	if err != nil {
		slog.Warn("each engagement has its own assets, but counting what was set aside failed", "err", err)
		return
	}
	slog.Info("each engagement has its own copy of its assets", "assets_before", before, "assets", after,
		"set_aside", c.Entries, "set_aside_shared", c.Shared, "set_aside_former", c.Former, "set_aside_orphaned", c.Orphaned,
		"set_aside_logins", c.Logins)
}

// SetAsideCounts counts what migration 0021 could not attribute to an
// engagement, by reason, and the logins in it.
type SetAsideCounts struct {
	Entries, Shared, Former, Orphaned, Logins int64
	// Engagements names the ones the logins can belong to, "" for none.
	Engagements string
}

// CountSetAside is all a server reads of asset_set_aside.
func (s *Store) CountSetAside(ctx context.Context) (SetAsideCounts, error) {
	return countSetAside(ctx, s.DB)
}

const setAsideEngagementsListed = 20

func countSetAside(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (SetAsideCounts, error) {
	var c SetAsideCounts
	var engagements int
	if err := q.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE reason = 'shared'), count(*) FILTER (WHERE reason = 'former'),
			count(*) FILTER (WHERE reason = 'orphaned'), COALESCE(sum(cardinality(auth)), 0)
		FROM asset_set_aside`).Scan(&c.Entries, &c.Shared, &c.Former, &c.Orphaned, &c.Logins); err != nil {
		return c, err
	}
	err := q.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(string_agg(id::text, ', ' ORDER BY id) FILTER (WHERE n <= $1), '')
		FROM (SELECT id, row_number() OVER (ORDER BY id) AS n
		      FROM (SELECT DISTINCT unnest(task_ids) AS id FROM asset_set_aside WHERE auth <> '{}') e) l`,
		setAsideEngagementsListed).Scan(&engagements, &c.Engagements)
	if more := engagements - setAsideEngagementsListed; more > 0 {
		c.Engagements += fmt.Sprintf(" and %d more", more)
	}
	return c, err
}

// SetAsideEntry is what was set aside of one asset.
type SetAsideEntry struct {
	ID     int64
	Reason string
	// Asset names the asset, for a person to recognize.
	Asset string
	// TaskIDs are the engagements the entry can belong to, GoneTaskIDs deleted
	// ones that recorded the asset too.
	TaskIDs, GoneTaskIDs []int64
	Details              json.RawMessage
	Logins               int

	input AssetInput
	auth  stringArray
}

// ErrNotSetAside is returned for an id with no entry.
var ErrNotSetAside = errors.New("no such set-aside entry")

func querySetAside(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, details, rest string, args ...any) ([]SetAsideEntry, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, reason, to_jsonb(task_ids), to_jsonb(gone_task_ids), `+details+`, auth
		FROM asset_set_aside `+rest, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SetAsideEntry
	for rows.Next() {
		e := SetAsideEntry{input: AssetInput{Technologies: []string{}}}
		var taskIDs, gone, asset []byte
		if err := rows.Scan(&e.ID, &e.Reason, &taskIDs, &gone, &asset, &e.auth); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal(taskIDs, &e.TaskIDs), json.Unmarshal(gone, &e.GoneTaskIDs), json.Unmarshal(asset, &e.input)); err != nil {
			return nil, fmt.Errorf("set-aside entry %d: %w", e.ID, err)
		}
		e.Details, e.Logins, e.Asset = asset, len(e.auth), assetInputLabel(e.input)
		out = append(out, e)
	}
	return out, rows.Err()
}

func assetInputLabel(in AssetInput) string {
	where := in.URL
	if where == "" {
		where = cmp.Or(in.Domain, in.IP)
		if in.Port != nil {
			where = net.JoinHostPort(where, strconv.Itoa(*in.Port))
		}
	}
	return strings.Join(strings.Fields(strings.Join([]string{
		in.Type, in.RecordType, in.Method, in.ServiceName, cmp.Or(in.BundleID, in.AppName), where}, " ")), " ")
}

// ListSetAside returns every entry, without the extra details.
func (s *Store) ListSetAside(ctx context.Context) ([]SetAsideEntry, error) {
	return querySetAside(ctx, s.DB, `asset - 'extra'`, `ORDER BY id`)
}

func (s *Store) GetSetAside(ctx context.Context, id int64) (SetAsideEntry, error) {
	return getSetAside(ctx, s.DB, id)
}

func getSetAside(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, id int64) (SetAsideEntry, error) {
	found, err := querySetAside(ctx, q, `asset`, `WHERE id = $1`, id)
	if err != nil {
		return SetAsideEntry{}, err
	}
	if len(found) == 0 {
		return SetAsideEntry{}, ErrNotSetAside
	}
	return found[0], nil
}

// OpenSetAsideLogins returns the logins of an entry as JSON, or an error if
// one of them cannot be decrypted.
func (s *Store) OpenSetAsideLogins(e SetAsideEntry) ([]string, error) {
	var logins []string
	for i, stored := range e.auth {
		login, _, err := s.credentialKeys.Open(stored, authPlace("asset_set_aside", 0, e.ID))
		if err != nil {
			return nil, fmt.Errorf("login %d of %d %s", i+1, len(e.auth), undecryptable(err))
		}
		logins = append(logins, canonicalJSON(login))
	}
	return logins, nil
}

// AssignSetAside adds the details and logins of an entry to the asset of an
// engagement, creating it if needed, without replacing what it has. The entry
// stays for the other engagements it can belong to, which are the TaskIDs of
// the one returned, and is deleted when there are none.
func (s *Store) AssignSetAside(ctx context.Context, id, taskID int64, dryRun bool) (SetAsideEntry, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return SetAsideEntry{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := holdEngagement(ctx, tx, taskID); err != nil {
		return SetAsideEntry{}, err
	}
	// Not locked yet: an entry is locked after the asset.
	e, err := getSetAside(ctx, tx, id)
	if err != nil {
		return e, err
	}
	logins, err := s.OpenSetAsideLogins(e)
	if err != nil {
		return e, err
	}
	if e.input.Extra != nil {
		var extra map[string]any
		if err := json.Unmarshal(e.input.Extra, &extra); err != nil {
			return e, fmt.Errorf("its extra details are not an object: %w", err)
		}
		if e.input.RecordType == "" {
			e.input.RecordType = exportMapString(extra, "record_type")
		}
	}
	if e.input.Type == AssetSubdomain {
		if err := lockSubdomain(tx, taskID, DomainKey(e.input.Domain)); err != nil {
			return e, err
		}
	}
	assetID, err := fillAsset(tx, taskID, e.input)
	if err != nil {
		return e, err
	}
	if err := s.addAssetAuth(tx, taskID, assetID, logins); err != nil {
		return e, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE assets a
		SET company_id = c.id, company_source = COALESCE($2::jsonb->>'company_source', 'explicit'), extra = a.extra - 'unverified_company_id'
		FROM companies c
		WHERE a.id = $1 AND a.company_id IS NULL AND c.id = ($2::jsonb->>'company_id')::bigint`, assetID, string(e.Details)); err != nil {
		return e, fmt.Errorf("set company: %w", err)
	}
	var left []byte
	err = tx.QueryRowContext(ctx, `
		UPDATE asset_set_aside SET task_ids = array_remove(task_ids, $2) WHERE id = $1 RETURNING to_jsonb(task_ids)`, id, taskID).Scan(&left)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotSetAside // assigned or purged meanwhile
	}
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(left, &e.TaskIDs); err != nil {
		return e, err
	}
	if len(e.TaskIDs) == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM asset_set_aside WHERE id = $1`, id); err != nil {
			return e, err
		}
	}
	if dryRun {
		return e, nil
	}
	return e, tx.Commit()
}

func fillAsset(tx *sql.Tx, taskID int64, in AssetInput) (int64, error) {
	if in.Type == AssetService && in.ServiceType == "other" && in.Port == nil {
		// No index is unique for a service without a port, so upsertAsset would
		// add one the engagement has.
		var id int64
		err := tx.QueryRow(`
			UPDATE assets SET extra = COALESCE($5::jsonb, '{}') || extra, last_seen = now()
			WHERE id = (SELECT id FROM assets
			            WHERE task_id = $1 AND type = 'service' AND service_type = 'other' AND port IS NULL
			              AND service_name = $2 AND COALESCE(domain,'') = $3 AND COALESCE(ip,'') = $4
			            ORDER BY id LIMIT 1)
			RETURNING id`, taskID, in.ServiceName, DomainKey(in.Domain), strings.TrimSpace(in.IP), in.Extra).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return id, err
		}
	} else if in.Type == AssetService && in.ServiceType == "other" {
		// A shared entry has no protocol and would count as TCP, next to the UDP
		// service its login is for.
		err := tx.QueryRow(`
			SELECT COALESCE($6::jsonb, '{}') || jsonb_build_object('proto', proto)
			FROM (SELECT `+serviceProto+` AS proto FROM assets
			      WHERE task_id = $1 AND type = 'service' AND service_type = 'other' AND port = $5
			        AND service_name = $2 AND COALESCE(domain,'') = $3 AND COALESCE(ip,'') = $4
			      ORDER BY id LIMIT 1) oldest
			WHERE proto <> 'tcp' AND COALESCE($6::jsonb->>'proto', '') = ''`,
			taskID, in.ServiceName, DomainKey(in.Domain), strings.TrimSpace(in.IP), in.Port, in.Extra).Scan(&in.Extra)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	return upsertAsset(tx, taskID, in, true)
}

// PurgeSetAside deletes the entries with these ids, or all of them for nil,
// and returns them. It deletes nothing if one of the ids has no entry.
func (s *Store) PurgeSetAside(ctx context.Context, ids []int64, dryRun bool) ([]SetAsideEntry, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := holdEngagements(ctx, tx); err != nil {
		return nil, err
	}
	found, err := querySetAside(ctx, tx, `asset - 'extra'`, `WHERE $1::bigint[] IS NULL OR id = ANY($1) ORDER BY id FOR UPDATE`, ids)
	if err != nil {
		return nil, err
	}
	purged := map[int64]bool{}
	for _, e := range found {
		purged[e.ID] = true
	}
	for _, id := range ids {
		if !purged[id] {
			return nil, fmt.Errorf("entry %d: %w", id, ErrNotSetAside)
		}
	}
	if dryRun {
		return found, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_set_aside WHERE id = ANY($1)`, slices.Collect(maps.Keys(purged))); err != nil {
		return nil, err
	}
	return found, tx.Commit()
}
