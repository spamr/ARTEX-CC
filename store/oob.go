package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	defaultOOBListLimit = 50
	maxOOBListLimit     = 500
)

// boundFindingIDs selects, as JSON, the findings that callback i is bound to.
const boundFindingIDs = `COALESCE((SELECT json_agg(b.finding_id ORDER BY b.finding_id) FROM finding_oob_bindings b WHERE b.interaction_id = i.id), '[]'::json)`

func (s *Store) CreateOOBToken(ctx context.Context, taskID int64, subdomain, domain, label string, findingID int64) (*tools.OOBToken, error) {
	subdomain = strings.ToLower(strings.TrimSpace(subdomain))
	if subdomain == "" {
		return nil, errors.New("oob token subdomain is empty")
	}
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if findingID != 0 {
		f, err := s.TaskFinding(ctx, taskID, findingID)
		if err != nil {
			return nil, err
		}
		switch {
		case f == nil:
			return nil, fmt.Errorf("finding %d not found", findingID)
		case f.Dismissed:
			return nil, tools.FindingDismissedError{FindingID: findingID}
		case f.MergedInto != 0:
			live, err := s.LiveFinding(ctx, taskID, findingID)
			if err != nil {
				return nil, err
			}
			if live == 0 {
				live = f.MergedInto
			}
			return nil, tools.FindingMergedError{FindingID: findingID, MergedInto: live}
		}
	}
	tok := &tools.OOBToken{TaskID: taskID, Subdomain: subdomain, Domain: domain, Label: label, FindingID: findingID}
	err := s.QueryRowContext(ctx, `
		INSERT INTO oob_tokens (task_id, subdomain, domain, label, finding_id)
		VALUES ($1, $2, $3, $4, NULLIF($5, 0))
		RETURNING id, created_at`,
		taskID, subdomain, domain, label, findingID).Scan(&tok.ID, &tok.CreatedAt)
	if err != nil {
		return nil, err
	}
	return tok, nil
}

// OOBTokenTask returns the engagement that minted the token whose subdomain is
// uniqueID, or 0 when there is none, so a callback is recorded under
// that engagement even after switch_engagement moved serve to another.
func (s *Store) OOBTokenTask(ctx context.Context, uniqueID string) (int64, error) {
	var taskID int64
	err := s.QueryRowContext(ctx, `SELECT task_id FROM oob_tokens WHERE subdomain = lower($1)`,
		strings.TrimSpace(utf8Clean(uniqueID))).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return taskID, err
}

// oobHostChars are the characters of a plain host name. Anything else, such as
// an address with a zone or a path, can lead a client to another host than the
// one it ends in.
const oobHostChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."

// OOBHostMinted reports whether host is a full out-of-band name this engagement
// minted with oob_url: the exact subdomain.domain, or any name under it. The
// scope gate allows such a host even when it is not in the approved scope, so an
// agent can plant its own callback domain in a payload. The match is narrow on
// purpose: the host must carry one of this engagement's 33-character
// correlation subdomains followed by the interactsh domain that subdomain was
// minted under, so a minted label in front of any other domain (MINTED.evil.com)
// is not allowed, and the interactsh domain on its own is not either.
func (s *Store) OOBHostMinted(ctx context.Context, taskID int64, host string) (bool, error) {
	host = strings.Trim(strings.TrimSpace(host), ".")
	// Before lowercasing, which turns some other letters into ASCII ones.
	if host == "" || taskID <= 0 || strings.Trim(host, oobHostChars) != "" {
		return false, nil
	}
	host = strings.ToLower(host)
	labels := strings.Split(host, ".")
	rows, err := s.QueryContext(ctx,
		`SELECT subdomain, domain FROM oob_tokens WHERE task_id = $1 AND domain <> '' AND subdomain = ANY($2)`,
		taskID, labels)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var subdomain, domain string
		if err := rows.Scan(&subdomain, &domain); err != nil {
			return false, err
		}
		full := subdomain + "." + domain
		if host == full || strings.HasSuffix(host, "."+full) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// OldestOOBToken is when taskID minted subdomain, or its first subdomain when
// that is empty, and zero when there is none. The age is measured by the
// database and taken from this process's clock, so the result compares with
// other times here even when the two clocks differ.
func (s *Store) OldestOOBToken(ctx context.Context, taskID int64, subdomain string) (time.Time, error) {
	now := time.Now() // before the query, so its duration makes the token older, not newer
	var age sql.NullFloat64
	err := s.QueryRowContext(ctx, `
		SELECT extract(epoch FROM clock_timestamp() - min(created_at))::float8
		FROM oob_tokens WHERE task_id = $1 AND ($2 = '' OR subdomain = lower($2))`,
		taskID, strings.TrimSpace(utf8Clean(subdomain))).Scan(&age)
	if err != nil || !age.Valid {
		return time.Time{}, err
	}
	return now.Add(-time.Duration(age.Float64 * float64(time.Second))), nil
}

// RecordOOBInteraction stores one fetched interaction for taskID and
// ties it to the token whose subdomain is in.UniqueID, if taskID has one. Text
// the sender wrote loses NUL bytes and invalid UTF-8, which PostgreSQL refuses,
// so one malformed callback cannot be lost or hold up the rest. A zero
// ReceivedAt is stored as now. The returned copy carries what was stored.
func (s *Store) RecordOOBInteraction(ctx context.Context, taskID int64, in tools.OOBInteraction) (tools.OOBInteraction, error) {
	in.Protocol = strings.ToLower(strings.TrimSpace(utf8Clean(in.Protocol)))
	in.UniqueID = strings.TrimSpace(utf8Clean(in.UniqueID))
	for _, f := range []*string{&in.FullID, &in.SourceIP, &in.QueryName, &in.DNSQType, &in.HTTPMethod, &in.HTTPPath} {
		*f = utf8Clean(*f)
	}
	headers := make([]tools.OOBHeader, len(in.Headers))
	for i, h := range in.Headers {
		headers[i] = tools.OOBHeader{Name: utf8Clean(h.Name), Value: utf8Clean(h.Value)}
	}
	in.Headers = headers
	rawHeaders, err := json.Marshal(headers)
	if err != nil {
		return in, err
	}
	if in.Body == nil {
		in.Body = []byte{}
	}
	var inScope sql.NullBool
	if in.InScopeSource != nil {
		inScope = sql.NullBool{Bool: *in.InScopeSource, Valid: true}
	}
	var received sql.NullTime
	if !in.ReceivedAt.IsZero() {
		received = sql.NullTime{Time: in.ReceivedAt, Valid: true}
	}
	err = s.QueryRowContext(ctx, `
		WITH tok AS (
			SELECT id, subdomain, label FROM oob_tokens WHERE task_id = $1 AND subdomain = lower($3)
		), ins AS (
			INSERT INTO oob_interactions (task_id, token_id, protocol, unique_id, full_id, source_ip,
				query_name, dns_qtype, http_method, http_path, headers, body, body_size, in_scope_src, received_at)
			SELECT $1, (SELECT id FROM tok), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, COALESCE($14, now())
			RETURNING id, token_id, received_at, recorded_at
		)
		SELECT ins.id, COALESCE(ins.token_id, 0), COALESCE(tok.subdomain, ''), COALESCE(tok.label, ''), ins.received_at, ins.recorded_at
		FROM ins LEFT JOIN tok ON tok.id = ins.token_id`,
		taskID, in.Protocol, in.UniqueID, in.FullID, in.SourceIP,
		in.QueryName, in.DNSQType, in.HTTPMethod, in.HTTPPath, rawHeaders, in.Body, in.BodySize, inScope, received,
	).Scan(&in.ID, &in.TokenID, &in.Subdomain, &in.Label, &in.ReceivedAt, &in.RecordedAt)
	if err != nil {
		return in, err
	}
	return in, nil
}

// oobInteractionCols is what scanOOBInteraction reads of a callback i and its
// token t: all but the headers and the body.
const oobInteractionCols = `i.id, COALESCE(i.token_id, 0), COALESCE(t.subdomain, ''), COALESCE(t.label, ''),
			i.protocol, i.unique_id, i.full_id, i.source_ip, i.query_name, i.dns_qtype,
			i.http_method, i.http_path, i.body_size, i.in_scope_src, i.received_at, i.recorded_at`

// scanOOBInteraction reads oobInteractionCols into in, and the columns selected
// after them into rest.
func scanOOBInteraction(rows *sql.Rows, in *tools.OOBInteraction, rest ...any) error {
	var inScope sql.NullBool
	if err := rows.Scan(append([]any{&in.ID, &in.TokenID, &in.Subdomain, &in.Label,
		&in.Protocol, &in.UniqueID, &in.FullID, &in.SourceIP, &in.QueryName, &in.DNSQType,
		&in.HTTPMethod, &in.HTTPPath, &in.BodySize, &inScope, &in.ReceivedAt, &in.RecordedAt}, rest...)...); err != nil {
		return err
	}
	if inScope.Valid {
		in.InScopeSource = &inScope.Bool
	}
	return nil
}

func (s *Store) ListOOBInteractions(ctx context.Context, taskID int64, f tools.OOBInteractionFilter) ([]tools.OOBInteraction, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultOOBListLimit
	}
	limit = min(limit, maxOOBListLimit)
	rows, err := s.QueryContext(ctx, `
		SELECT `+oobInteractionCols+`, `+boundFindingIDs+`
		FROM oob_interactions i
		LEFT JOIN oob_tokens t ON t.id = i.token_id
		WHERE i.task_id = $1 AND i.id > $2
		  AND ($3 = '' OR t.subdomain = lower($3))
		  AND ($4 = '' OR i.protocol = lower($4))
		  AND (NOT $5 OR i.token_id IS NULL)
		ORDER BY i.id
		LIMIT $6`,
		taskID, f.SinceID, f.Subdomain, f.Protocol, f.Unmatched, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.OOBInteraction
	for rows.Next() {
		var in tools.OOBInteraction
		var findingIDs []byte
		if err := scanOOBInteraction(rows, &in, &findingIDs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(findingIDs, &in.FindingIDs); err != nil {
			return nil, fmt.Errorf("findings of oob interaction %d: %w", in.ID, err)
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) GetOOBInteraction(ctx context.Context, taskID, id int64) (*tools.OOBInteraction, error) {
	in := tools.OOBInteraction{ID: id}
	var inScope sql.NullBool
	var rawHeaders, findingIDs []byte
	err := s.QueryRowContext(ctx, `
		SELECT COALESCE(i.token_id, 0), COALESCE(t.subdomain, ''), COALESCE(t.label, ''),
			i.protocol, i.unique_id, i.full_id, i.source_ip, i.query_name, i.dns_qtype,
			i.http_method, i.http_path, i.headers, i.body, i.body_size, i.in_scope_src, i.received_at, i.recorded_at,
			`+boundFindingIDs+`
		FROM oob_interactions i
		LEFT JOIN oob_tokens t ON t.id = i.token_id
		WHERE i.task_id = $1 AND i.id = $2`,
		taskID, id).Scan(&in.TokenID, &in.Subdomain, &in.Label,
		&in.Protocol, &in.UniqueID, &in.FullID, &in.SourceIP, &in.QueryName, &in.DNSQType,
		&in.HTTPMethod, &in.HTTPPath, &rawHeaders, &in.Body, &in.BodySize, &inScope, &in.ReceivedAt, &in.RecordedAt, &findingIDs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rawHeaders, &in.Headers); err != nil {
		return nil, fmt.Errorf("oob interaction %d headers: %w", id, err)
	}
	if err := json.Unmarshal(findingIDs, &in.FindingIDs); err != nil {
		return nil, fmt.Errorf("findings of oob interaction %d: %w", id, err)
	}
	if inScope.Valid {
		in.InScopeSource = &inScope.Bool
	}
	return &in, nil
}

// OwnOOBSubdomains returns those of subdomains that taskID minted, in lower case.
func (s *Store) OwnOOBSubdomains(ctx context.Context, taskID int64, subdomains []string) ([]string, error) {
	clean := make([]string, len(subdomains))
	for i, sub := range subdomains {
		clean[i] = strings.ToLower(utf8Clean(sub))
	}
	rows, err := s.QueryContext(ctx, `SELECT subdomain FROM oob_tokens WHERE task_id = $1 AND subdomain = ANY($2)`, taskID, clean)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// DroppedOOBInteractions returns the subdomains of taskID, or only subdomain
// when that is set, whose callbacks PruneOOBInteractions deleted to keep to the
// cap. Those with no callback left come first, then those that lost the most.
func (s *Store) DroppedOOBInteractions(ctx context.Context, taskID int64, subdomain string) ([]tools.OOBDropped, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT t.subdomain, t.dropped, t.dropped_at
		FROM oob_tokens t
		WHERE t.task_id = $1 AND t.dropped > 0 AND ($2 = '' OR t.subdomain = lower($2))
		ORDER BY EXISTS (SELECT 1 FROM oob_interactions i WHERE i.token_id = t.id), t.dropped DESC, t.id`,
		taskID, strings.TrimSpace(utf8Clean(subdomain)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.OOBDropped
	for rows.Next() {
		var d tools.OOBDropped
		if err := rows.Scan(&d.Subdomain, &d.Count, &d.LastAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneOOBInteractions deletes taskID's interactions recorded before before,
// unless it is zero, and all but its keep newest, unless keep is 0. Those bound
// to a finding stay either way, whatever became of the finding. It returns how
// many it deleted. Those deleted only for being past keep are counted on their
// token, for DroppedOOBInteractions.
func (s *Store) PruneOOBInteractions(ctx context.Context, taskID int64, keep int, before time.Time) (int64, error) {
	var cutoff sql.NullTime
	if !before.IsZero() {
		cutoff = sql.NullTime{Time: before, Valid: true}
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	// DeleteEngagement locks this row first too. Without it the two take the
	// callbacks and their tokens in opposite orders and can deadlock, as can two
	// prunes. BindFindingOOB and MergeFindings hold it as well, so a callback
	// bound at the same moment is seen here and kept.
	var one int
	err = tx.QueryRowContext(ctx, `
		SELECT 1 FROM explorations WHERE id = (SELECT exploration_id FROM tasks WHERE id = $1) FOR NO KEY UPDATE`, taskID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil // deleted meanwhile, with its callbacks
	}
	if err != nil {
		return 0, err
	}
	var deleted int64
	err = tx.QueryRowContext(ctx, `
		WITH gone AS (
			DELETE FROM oob_interactions i
			WHERE task_id = $1
			  AND NOT EXISTS (SELECT 1 FROM finding_oob_bindings b WHERE b.interaction_id = i.id)
			  AND (($2::timestamptz IS NOT NULL AND recorded_at < $2)
			    OR ($3::bigint > 0 AND id <= (SELECT id FROM oob_interactions WHERE task_id = $1 ORDER BY id DESC OFFSET $3 LIMIT 1)))
			RETURNING token_id, $2::timestamptz IS NOT NULL AND recorded_at < $2 AS expired
		), counted AS (
			UPDATE oob_tokens t SET dropped = t.dropped + n.dropped, dropped_at = now()
			FROM (SELECT token_id, count(*) AS dropped FROM gone WHERE NOT expired GROUP BY token_id) n
			WHERE t.id = n.token_id
		)
		SELECT count(*) FROM gone`,
		taskID, cutoff, keep).Scan(&deleted)
	if err != nil {
		return 0, err
	}
	return deleted, tx.Commit()
}

// BindFindingOOB binds a stored callback to a finding, after those already bound
// to it. Binding it again replaces its role and note.
func (s *Store) BindFindingOOB(ctx context.Context, taskID, findingID, interactionID int64, role, note string) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// A prune, merge or dismissal takes this lock first too, so the callback and
	// the state of the finding read here hold until the commit.
	if err := lockTaskExploration(ctx, tx, taskID); err != nil {
		return err
	}
	f, err := lockFindingTx(ctx, tx, taskID, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("finding %d not found", findingID)
	}
	if err != nil {
		return fmt.Errorf("lock finding %d: %w", findingID, err)
	}
	if f.Dismissed {
		return tools.FindingDismissedError{FindingID: findingID}
	}
	if f.MergedInto != nil {
		live := *f.MergedInto
		chain, err := mergeChain(ctx, tx, taskID, findingID)
		if err != nil {
			return err
		}
		if len(chain) > 0 {
			live = chain[len(chain)-1]
		}
		if root, err := lockFindingTx(ctx, tx, taskID, live); err != nil {
			return fmt.Errorf("lock finding %d: %w", live, err)
		} else if root.Dismissed {
			return tools.FindingDismissedError{FindingID: live}
		}
		return tools.FindingMergedError{FindingID: findingID, MergedInto: live}
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO finding_oob_bindings (finding_id, interaction_id, role, note, position)
		SELECT $2, i.id, $4, $5, (SELECT COALESCE(MAX(position) + 1, 0) FROM finding_oob_bindings WHERE finding_id = $2)
		FROM oob_interactions i WHERE i.id = $3 AND i.task_id = $1
		ON CONFLICT (finding_id, interaction_id) DO UPDATE SET role = EXCLUDED.role, note = EXCLUDED.note`,
		taskID, findingID, interactionID, role, utf8Clean(note))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return tools.ErrOOBInteractionNotFound
	}
	return tx.Commit()
}

// ListFindingOOB returns the callbacks bound to a finding of taskID, without
// their headers and bodies.
func (s *Store) ListFindingOOB(ctx context.Context, taskID, findingID int64) ([]tools.OOBBinding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT `+oobInteractionCols+`, b.id, b.finding_id, b.role, b.note, b.position
		FROM finding_oob_bindings b
		JOIN oob_interactions i ON i.id = b.interaction_id
		LEFT JOIN oob_tokens t ON t.id = i.token_id
		WHERE b.finding_id = $2 AND i.task_id = $1
		ORDER BY b.position, b.id`, taskID, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.OOBBinding
	for rows.Next() {
		var b tools.OOBBinding
		if err := scanOOBInteraction(rows, &b.Interaction, &b.ID, &b.FindingID, &b.Role, &b.Note, &b.Position); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) FindingOOBCount(ctx context.Context, findingID int64) (int, error) {
	var count int
	err := s.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_oob_bindings WHERE finding_id = $1`, findingID).Scan(&count)
	return count, err
}
