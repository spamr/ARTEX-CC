package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// ListChanges returns rows created or updated after the cursor, oldest first,
// keyed on updated_at. now() stamps a row with its transaction's start time,
// so a write still uncommitted when a later-stamped row is read can be missed;
// tool writes are short single transactions, which keeps that window small.
func (s *Store) ListChanges(ctx context.Context, explorationID, taskID int64, after tools.ChangeCursor, limit int) ([]tools.Change, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT kind, id, changed_at, created_at FROM (
			SELECT 'finding' AS kind, f.id, f.updated_at AS changed_at, f.created_at
			FROM findings f JOIN exploration_nodes n ON n.id = f.node_id
			WHERE n.exploration_id = $1
			UNION ALL
			SELECT n.kind, n.id, n.updated_at, n.created_at
			FROM exploration_nodes n
			WHERE n.exploration_id = $1 AND n.kind IN ('fact', 'intent', 'goal', 'hint')
			UNION ALL
			SELECT 'asset', a.id, a.updated_at, a.created_at
			FROM assets a
			WHERE a.task_id = $2
			UNION ALL
			SELECT 'scope', ts.id, ts.updated_at, ts.created_at
			FROM task_scope ts
			WHERE ts.task_id = $2
			UNION ALL
			SELECT 'company_scope', cs.id, cs.updated_at, cs.created_at
			FROM company_scope cs
			WHERE cs.company_id IN (
				SELECT company_id FROM task_scope WHERE task_id = $2 AND kind = 'company'
				UNION SELECT company_id FROM tasks WHERE id = $2 AND company_id IS NOT NULL)
			UNION ALL
			SELECT ac.kind, ac.id, ac.created_at, ac.created_at
			FROM activity ac
			WHERE ac.exploration_id = $1 AND ac.kind = '`+kindScopeDeclined+`' AND ac.metadata ? '`+kindScopeDeclined+`'
				AND ac.created_at >= $3::timestamptz
			UNION ALL
			SELECT 'wrapup', w.id, w.updated_at, w.created_at
			FROM engagement_wrapup w
			WHERE w.exploration_id = $1
		) c
		WHERE (changed_at, kind, id) > ($3::timestamptz, $4::text, $5::bigint)
		ORDER BY changed_at, kind, id
		LIMIT $6`,
		explorationID, taskID, after.At, after.Kind, after.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct {
		kind    string
		id      int64
		at      time.Time
		created time.Time
	}
	var keys []key
	var nodeIDs, findingIDs, assetIDs, scopeIDs, companyScopeIDs, declinedIDs []int64
	hasWrapup := false
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.kind, &k.id, &k.at, &k.created); err != nil {
			return nil, err
		}
		keys = append(keys, k)
		switch k.kind {
		case "finding":
			findingIDs = append(findingIDs, k.id)
		case "asset":
			assetIDs = append(assetIDs, k.id)
		case "scope":
			scopeIDs = append(scopeIDs, k.id)
		case "company_scope":
			companyScopeIDs = append(companyScopeIDs, k.id)
		case kindScopeDeclined:
			declinedIDs = append(declinedIDs, k.id)
		case "wrapup":
			hasWrapup = true
		default:
			nodeIDs = append(nodeIDs, k.id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}

	nodes, err := s.changedNodes(ctx, nodeIDs)
	if err != nil {
		return nil, err
	}
	findings, err := s.changedFindings(ctx, findingIDs)
	if err != nil {
		return nil, err
	}
	assets, err := s.changedAssets(ctx, assetIDs)
	if err != nil {
		return nil, err
	}
	scope, err := s.changedScope(ctx, taskID, scopeIDs, companyScopeIDs)
	if err != nil {
		return nil, err
	}
	declined, err := s.changedDeclines(ctx, taskID, declinedIDs)
	if err != nil {
		return nil, err
	}
	wrapup := map[int64]map[string]any{}
	if hasWrapup {
		if wrapup, err = s.changedWrapup(ctx, explorationID); err != nil {
			return nil, err
		}
	}

	out := make([]tools.Change, 0, len(keys))
	for _, k := range keys {
		var fields map[string]any
		switch k.kind {
		case "finding":
			fields = findings[k.id]
		case "asset":
			fields = assets[k.id]
		case "scope", "company_scope":
			fields = scope[scopeKey{k.kind, k.id}]
		case kindScopeDeclined:
			fields = declined[k.id]
		case "wrapup":
			fields = wrapup[k.id]
		default:
			fields = nodes[k.id]
		}
		if fields == nil {
			continue
		}
		change := "updated"
		if k.created.After(after.At) {
			change = "new"
		}
		if k.kind == kindScopeDeclined {
			change = "declined"
		}
		fields["change"] = change
		fields["changed_at"] = k.at.UTC().Format(time.RFC3339)
		out = append(out, tools.Change{
			Kind:   k.kind,
			Cursor: tools.ChangeCursor{At: k.at, Kind: k.kind, ID: k.id},
			Fields: fields,
		})
	}
	return out, nil
}

// changedWrapup describes each window row as it stands, with whether it
// counts now (by the database clock) and the engagement's effective level.
func (s *Store) changedWrapup(ctx context.Context, explorationID int64) (map[int64]map[string]any, error) {
	rows, err := s.GetWrapup(ctx, explorationID)
	if err != nil {
		return nil, err
	}
	effective := tools.ResolveWrapup(rows)
	out := map[int64]map[string]any{}
	for _, r := range rows.Rows {
		m := map[string]any{
			"window":          r.Window,
			"level":           r.Level,
			"reason":          r.Reason,
			"source":          r.Source,
			"active":          r.Counts(rows.Now),
			"effective_level": effective.Level,
		}
		if r.Utilization != nil {
			m["utilization"] = *r.Utilization
		}
		for k, t := range map[string]*time.Time{"resets_at": r.ResetsAt, "expires_at": r.ExpiresAt, "set_at": r.SetAt} {
			if t != nil {
				m[k] = t.Format(time.RFC3339)
			}
		}
		if r.LastLevel != "" {
			m["last_level"], m["cleared_by"] = r.LastLevel, r.ClearedBy
		}
		if effective.Active() {
			m["checklist"] = tools.WrapupChecklist
		}
		out[r.ID] = m
	}
	return out, nil
}

func (s *Store) changedNodes(ctx context.Context, ids []int64) (map[int64]map[string]any, error) {
	out := map[int64]map[string]any{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.QueryContext(ctx,
		`SELECT `+nodeSelectCols+` FROM exploration_nodes n WHERE n.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, n := range nodes {
		m := map[string]any{}
		if len(n.Payload) > 0 {
			_ = json.Unmarshal(n.Payload, &m)
			if m == nil {
				// A stored JSON null payload, as an older import could leave.
				m = map[string]any{}
			}
		}
		delete(m, "history")
		m["id"] = n.ID
		m["state"] = n.State
		if n.Kind == KindHint {
			m["origin"] = n.Origin
		}
		if n.Kind == KindIntent && n.State == "running" {
			if n.claimLive(now) {
				m["claimed_by"] = tools.OwnerLabel(n.Owner)
				m["claim_expires_at"] = n.ClaimExpires.Time.UTC().Format(time.RFC3339)
			} else {
				m["claim_expired"] = true
			}
		}
		out[n.ID] = m
	}
	return out, nil
}

func (s *Store) changedFindings(ctx context.Context, ids []int64) (map[int64]map[string]any, error) {
	out := map[int64]map[string]any{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.QueryContext(ctx,
		`SELECT `+findingSelectCols+` FROM findings WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		m := map[string]any{
			"id":        f.ID,
			"vulnclass": f.VulnClass,
			"name":      f.Name,
			"severity":  f.Severity,
			"summary":   f.Summary,
			"status":    f.Status,
		}
		if f.NodeID != nil {
			m["node_id"] = *f.NodeID
		}
		if f.Location != (tools.FindingLocation{}) {
			m["location"] = f.Location
		}
		if f.MergedInto != nil {
			m["merged_into"] = *f.MergedInto
		}
		if f.Dismissed {
			m["dismissed"] = true
			m["dismiss_reason"] = f.DismissReason
		}
		out[f.ID] = m
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sup, err := s.QueryContext(ctx,
		`SELECT f.id, (n.payload->>'superseded_by_reopen')::bigint
		 FROM findings f JOIN exploration_nodes n ON n.id = f.node_id
		 WHERE f.id = ANY($1) AND (n.payload->>'superseded_by_reopen') IS NOT NULL`, ids)
	if err != nil {
		return nil, err
	}
	defer sup.Close()
	for sup.Next() {
		var id, intent int64
		if err := sup.Scan(&id, &intent); err != nil {
			return nil, err
		}
		if m, ok := out[id]; ok {
			m["superseded_by_reopen"] = intent
		}
	}
	return out, sup.Err()
}

func (s *Store) changedAssets(ctx context.Context, ids []int64) (map[int64]map[string]any, error) {
	out := map[int64]map[string]any{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.QueryContext(ctx,
		`SELECT `+assetSelectCols+` FROM assets WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	assets, err := scanAssets(rows)
	if err != nil {
		return nil, err
	}
	for _, a := range assets {
		t := s.assetToTools(a)
		out[a.ID] = map[string]any{"id": t.ID, "type": t.Type, "label": t.Label, "data": t.Data}
	}
	return out, nil
}

type scopeKey struct {
	kind string
	id   int64
}

// changedScope returns the fields list_changes shows for task scope entries
// and company scope lines: source and auto_approved show which ones an agent
// added and which of those the auto-approve opt-in enforced unreviewed.
func (s *Store) changedScope(ctx context.Context, taskID int64, scopeIDs, companyScopeIDs []int64) (map[scopeKey]map[string]any, error) {
	out := map[scopeKey]map[string]any{}
	if len(scopeIDs) == 0 && len(companyScopeIDs) == 0 {
		return out, nil
	}
	entries, err := s.ListScopeEntries(ctx, taskID)
	if err != nil {
		return nil, err
	}
	want := map[scopeKey]bool{}
	for _, id := range scopeIDs {
		want[scopeKey{"scope", id}] = true
	}
	for _, id := range companyScopeIDs {
		want[scopeKey{"company_scope", id}] = true
	}
	for _, e := range entries {
		k := scopeKey{"scope", e.ID}
		if e.Table == "company" {
			k.kind = "company_scope"
		}
		if !want[k] {
			continue
		}
		m := map[string]any{"id": e.ID, "kind": e.Kind, "value": e.Value, "source": e.Source, "pending": e.Pending}
		if e.Company != "" {
			m["company"] = e.Company
		}
		if e.AutoApproved {
			m["auto_approved"] = true
		}
		out[k] = m
	}
	return out, nil
}

// changedDeclines returns the declined entries list_changes shows, with
// listed_again on one that is in the task's scope list again, because it was
// proposed or added after the decline.
func (s *Store) changedDeclines(ctx context.Context, taskID int64, ids []int64) (map[int64]map[string]any, error) {
	out := map[int64]map[string]any{}
	if len(ids) == 0 {
		return out, nil
	}
	entries, err := s.ListScopeEntries(ctx, taskID)
	if err != nil {
		return nil, err
	}
	listed := map[declinedScope]bool{}
	for _, e := range entries {
		d := declinedScope{Table: e.Table, Kind: e.Kind, Value: e.Value}
		if e.Table == "company" {
			d.Company = e.Company
		}
		listed[d] = true
	}
	rows, err := s.QueryContext(ctx, `SELECT id, metadata->$2 FROM activity WHERE id = ANY($1)`, ids, kindScopeDeclined)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var d declinedScope
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, err
		}
		m := map[string]any{"kind": d.Kind, "value": d.Value}
		if d.Company != "" {
			m["company"] = d.Company
		}
		if listed[d] {
			m["listed_again"] = true
		}
		out[id] = m
	}
	return out, rows.Err()
}

// ListClaims returns the running intents owner holds, including ones whose
// lease has lapsed but that no other session has taken yet.
func (s *Store) ListClaims(ctx context.Context, explorationID int64, owner string) ([]tools.HeldClaim, error) {
	rows, err := s.QueryContext(ctx, `SELECT `+nodeSelectCols+`
		FROM exploration_nodes n
		WHERE n.exploration_id = $1 AND n.kind = 'intent' AND n.state = 'running' AND n.owner = $2
		ORDER BY n.claim_expires_at NULLS FIRST, n.id`, explorationID, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := []tools.HeldClaim{}
	for _, n := range nodes {
		c := tools.HeldClaim{NodeID: n.ID, Expired: !n.claimLive(now)}
		if n.ClaimExpires.Valid {
			c.ExpiresAt = n.ClaimExpires.Time.UTC()
		}
		if len(n.Payload) > 0 {
			_ = json.Unmarshal(n.Payload, &c.Payload)
			delete(c.Payload, "history")
		}
		out = append(out, c)
	}
	return out, nil
}

// IntentLeases returns the engagement's intents among intentIDs, in any
// state, and its running intents anchored to an asset at host. Remaining is
// measured on the database clock.
func (s *Store) IntentLeases(ctx context.Context, explorationID int64, intentIDs []int64, host string) ([]tools.ClaimLease, error) {
	if intentIDs == nil {
		intentIDs = []int64{}
	}
	rows, err := s.QueryContext(ctx, `WITH on_host AS (
			SELECT DISTINCT an.node_id
			FROM exploration_anchors an
			JOIN assets a ON a.id = an.asset_id
			WHERE $3 <> '' AND `+assetHostMatches("$3")+`
		)
		SELECT n.id, n.state, COALESCE(n.payload->>'summary', ''), COALESCE(n.owner, ''), n.claim_expires_at,
			COALESCE(EXTRACT(EPOCH FROM n.claim_expires_at - now()), 0)::float8,
			n.id IN (SELECT node_id FROM on_host)
		FROM exploration_nodes n
		WHERE n.exploration_id = $1 AND n.kind = 'intent'
		  AND (n.id = ANY($2) OR (n.state = 'running' AND n.id IN (SELECT node_id FROM on_host)))
		ORDER BY n.id`, explorationID, intentIDs, normalizeHost(host))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []tools.ClaimLease{}
	for rows.Next() {
		var l tools.ClaimLease
		var expires sql.NullTime
		var secs float64
		if err := rows.Scan(&l.IntentID, &l.State, &l.Summary, &l.Owner, &expires, &secs, &l.OnHost); err != nil {
			return nil, err
		}
		if expires.Valid {
			t := expires.Time.UTC()
			l.ExpiresAt = &t
		}
		l.Remaining = time.Duration(secs * float64(time.Second))
		out = append(out, l)
	}
	return out, rows.Err()
}
