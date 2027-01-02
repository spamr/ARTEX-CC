package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type Finding struct {
	ID            int64           `json:"id"`
	TaskID        *int64          `json:"task_id,omitempty"`
	NodeID        *int64          `json:"node_id,omitempty"`
	VulnClass     string          `json:"vulnclass"`
	Name          string          `json:"name"`
	Severity      string          `json:"severity"`
	Summary       string          `json:"summary"`
	Evidence      string          `json:"evidence"`
	Worker        string          `json:"worker"`
	AssetIDs      json.RawMessage `json:"asset_ids"`
	Status        string          `json:"status"`
	Report        string          `json:"report"`
	MergedInto    *int64          `json:"merged_into,omitempty"`
	Dismissed     bool            `json:"dismissed"`
	DismissReason string          `json:"dismiss_reason,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`

	Location tools.FindingLocation `json:"location,omitzero"`
}

const findingSelectCols = `id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report, merged_into, dismissed, dismiss_reason, created_at, method, path, parameter, operation`

func scanFinding(row interface{ Scan(...any) error }) (Finding, error) {
	var f Finding
	err := row.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name,
		&f.Severity, &f.Summary, &f.Evidence, &f.Worker, &f.AssetIDs,
		&f.Status, &f.Report, &f.MergedInto, &f.Dismissed, &f.DismissReason, &f.CreatedAt,
		&f.Location.Method, &f.Location.Path, &f.Location.Parameter, &f.Location.Operation)
	return f, err
}

func (s *Store) AddFinding(ctx context.Context, f tools.FindingInput) (findingID, nodeID int64, err error) {
	assetIDs := "[]"
	if len(f.AssetIDs) > 0 {
		raw, _ := json.Marshal(f.AssetIDs)
		assetIDs = string(raw)
	}
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	if f.IntentID > 0 {
		var kind string
		err = tx.QueryRowContext(ctx,
			`SELECT kind FROM exploration_nodes WHERE id = $1 AND exploration_id = $2`,
			f.IntentID, f.ExplorationID).Scan(&kind)
		if err == sql.ErrNoRows || (err == nil && kind != KindIntent) {
			return 0, 0, fmt.Errorf("intent_id %d is not an intent in this engagement", f.IntentID)
		}
		if err != nil {
			return 0, 0, err
		}
	}
	if err := checkAssetsTx(ctx, tx, f.ExplorationID, f.AssetIDs); err != nil {
		return 0, 0, err
	}

	status := f.Status
	if status == "" {
		status = FindingStatusPending
	}
	for _, p := range []*string{&f.VulnClass, &f.Name, &f.Summary, &f.Evidence, &f.Location.Path, &f.Location.Parameter, &f.Location.Operation} {
		*p = visibleNUL(*p)
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO findings (task_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report,
		                      method, path, parameter, operation, fingerprint)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '', $10, $11, $12, $13, NULLIF($14, ''))
		ON CONFLICT (task_id, fingerprint) WHERE fingerprint IS NOT NULL AND merged_into IS NULL AND dismissed = false
		DO NOTHING
		RETURNING id`,
		nullID(f.TaskID), f.VulnClass, f.Name, f.Severity, f.Summary,
		f.Evidence, f.Worker, assetIDs, status,
		f.Location.Method, f.Location.Path, f.Location.Parameter, f.Location.Operation, f.Fingerprint,
	).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, liveFingerprintHolder(ctx, tx, f.TaskID, f.Fingerprint)
	}
	if err != nil {
		return 0, 0, err
	}

	fields := map[string]any{
		"finding_id": findingID,
		"vulnclass":  f.VulnClass,
		"name":       f.Name,
		"severity":   f.Severity,
		"summary":    f.Summary,
	}
	if f.Location != (tools.FindingLocation{}) {
		fields["location"] = f.Location
	}
	if status == FindingStatusLead {
		// prove_goal reads this off the node: a lead is an unverified import,
		// not proof.
		fields["status"] = FindingStatusLead
	}
	payload, _ := json.Marshal(fields)
	if err = tx.QueryRowContext(ctx, `
		INSERT INTO exploration_nodes (exploration_id, kind, payload, priority, state, origin)
		VALUES ($1, $2, $3, 5, 'confirmed', 'worker')
		RETURNING id`,
		f.ExplorationID, KindFinding, string(payload),
	).Scan(&nodeID); err != nil {
		return 0, 0, fmt.Errorf("add finding node: %w", err)
	}
	for _, a := range f.AssetIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO exploration_anchors (node_id, asset_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			nodeID, a); err != nil {
			return 0, 0, fmt.Errorf("anchor finding node: %w", err)
		}
	}
	if f.IntentID > 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO exploration_edges (exploration_id, src_id, rel, dst_id)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
			f.ExplorationID, f.IntentID, RelYields, nodeID); err != nil {
			return 0, 0, fmt.Errorf("link intent to finding: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET node_id = $1 WHERE id = $2`, nodeID, findingID); err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return findingID, nodeID, nil
}

const duplicateEvidenceExcerpt = 500

// liveFingerprintHolder is the error for an insert the fingerprint index
// refused. The insert waited for the holder to commit, so this statement sees
// it, unless it was merged or dismissed in between.
func liveFingerprintHolder(ctx context.Context, tx *sql.Tx, taskID int64, fingerprint string) error {
	var dup tools.DuplicateFindingError
	f := &dup.Existing
	var nodeID sql.NullInt64
	err := tx.QueryRowContext(ctx, `
		SELECT id, node_id, vulnclass, name, severity, summary, left(evidence, $3), status FROM findings
		WHERE task_id = $1 AND fingerprint = $2 AND merged_into IS NULL AND dismissed = false`,
		taskID, fingerprint, duplicateEvidenceExcerpt,
	).Scan(&f.ID, &nodeID, &f.VulnClass, &dup.Name, &f.Severity, &f.Summary, &dup.Evidence, &f.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("the finding this duplicates was merged or dismissed meanwhile; report it again")
	}
	if err != nil {
		return err
	}
	f.NodeID = nodeID.Int64
	return &dup
}

func (s *Store) ListFindings(ctx context.Context, explorationID int64) ([]tools.Finding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT f.id, f.node_id, f.vulnclass, f.severity, f.summary, COALESCE(f.status,''),
		       f.merged_into, f.dismissed, f.dismiss_reason,
		       COALESCE((n.payload->>'superseded_by_reopen')::bigint, 0),
		       f.method, f.path, f.parameter, f.operation
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		LEFT JOIN exploration_nodes n ON n.id = f.node_id
		WHERE t.exploration_id = $1
		ORDER BY f.created_at DESC`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.Finding
	for rows.Next() {
		var f tools.Finding
		var nodeID, mergedInto sql.NullInt64
		if err := rows.Scan(&f.ID, &nodeID, &f.VulnClass, &f.Severity, &f.Summary, &f.Status,
			&mergedInto, &f.Dismissed, &f.DismissReason, &f.SupersededByReopen,
			&f.Location.Method, &f.Location.Path, &f.Location.Parameter, &f.Location.Operation); err != nil {
			return nil, err
		}
		if nodeID.Valid {
			f.NodeID = nodeID.Int64
		}
		if mergedInto.Valid {
			f.MergedInto = mergedInto.Int64
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) FindingExists(ctx context.Context, taskID, findingID int64) (bool, error) {
	var exists bool
	err := s.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND task_id = $2)", findingID, taskID).Scan(&exists)
	return exists, err
}

func (s *Store) GetFinding(id int64) (*Finding, error) {
	f, err := scanFinding(s.QueryRow("SELECT "+findingSelectCols+" FROM findings WHERE id = $1", id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) SetFindingStatus(id int64, status string) error {
	_, err := s.Exec("UPDATE findings SET status = $1 WHERE id = $2", status, id)
	return err
}

func (s *Store) ListFindingsForReport(ctx context.Context, explorationID int64) ([]tools.ReportFinding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT f.id, f.vulnclass, COALESCE(f.name,''), f.severity, f.summary, COALESCE(f.evidence,''), COALESCE(f.status,''),
		       COALESCE((n.payload->>'superseded_by_reopen')::bigint, 0),
		       f.method, f.path, f.parameter, f.operation
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		LEFT JOIN exploration_nodes n ON n.id = f.node_id
		WHERE t.exploration_id = $1
		  AND f.dismissed = false
		  AND f.merged_into IS NULL
		ORDER BY f.created_at DESC`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.ReportFinding
	for rows.Next() {
		var f tools.ReportFinding
		if err := rows.Scan(&f.ID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence, &f.Status, &f.SupersededByReopen,
			&f.Location.Method, &f.Location.Path, &f.Location.Parameter, &f.Location.Operation); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// bindTrafficSQL locks the finding before inserting, which waits out a merge
// copying bindings onto it; the foreign key check would lock it only after the
// insert, and the merge's copy of the same exchange would then wait on that
// insert.
const bindTrafficSQL = `
	INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, role, note, position)
	SELECT id, $2, $3, $4, $5 FROM findings WHERE id = $1 AND task_id = $6 FOR KEY SHARE
	ON CONFLICT (finding_id, snapshot_id) DO UPDATE
	SET role = EXCLUDED.role, note = EXCLUDED.note, position = EXCLUDED.position`

// BindFindingTraffic binds an exchange or raw TCP stream to a finding. Binding
// it again replaces its role, note and position, except that a role which backs
// a scanner lead is not weakened while a met goal rests on it. The caller holds
// the traffic store's lock, so only a role that can weaken a binding waits for
// the engagement's.
func (s *Store) BindFindingTraffic(ctx context.Context, taskID, findingID int64, snapshotID, role, note string, position int) error {
	note = visibleNUL(note)
	if role != "proof" && role != "verification" {
		return s.bindWeakTraffic(ctx, taskID, findingID, snapshotID, role, note, position)
	}
	res, err := s.ExecContext(ctx, bindTrafficSQL, findingID, snapshotID, role, note, position, taskID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("finding %d not found", findingID)
	}
	return nil
}

func (s *Store) bindWeakTraffic(ctx context.Context, taskID, findingID int64, snapshotID, role, note string, position int) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if err := lockTaskExploration(ctx, tx, taskID); err != nil {
		return err
	}
	// A proof bind takes only a key share lock on the finding. This lock makes
	// it land before the role is read here or after this commits, so none is
	// overwritten unseen.
	if _, err := lockFindingTx(ctx, tx, taskID, findingID); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("finding %d not found", findingID)
	} else if err != nil {
		return fmt.Errorf("lock finding %d: %w", findingID, err)
	}
	var weakens bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM finding_traffic_bindings
			WHERE finding_id = $1 AND snapshot_id = $2 AND role IN ('proof', 'verification'))`,
		findingID, snapshotID).Scan(&weakens); err != nil {
		return fmt.Errorf("current role of traffic %s: %w", snapshotID, err)
	}
	if _, err := tx.ExecContext(ctx, bindTrafficSQL, findingID, snapshotID, role, note, position, taskID); err != nil {
		return err
	}
	if weakens {
		// ProveGoal holds the finding's node from its backing check to its
		// commit, so once this lock is taken either its goal shows as met here
		// or it will see the weaker role.
		if err := lockProofNodesTx(ctx, tx, []int64{findingID}); err != nil {
			return err
		}
		goals, err := goalsRestingOnTx(ctx, tx, findingID, []int64{findingID})
		if err != nil {
			return err
		}
		if len(goals) > 0 {
			return fmt.Errorf("traffic %s was not changed to %s: it is all that backs scanner lead %d, which alone proves met goal %s; "+
				"bind other traffic to the finding as proof or verification first, or its captured output with bind_finding_evidence, "+
				"or dismiss_finding it if it is a false positive, which reopens the goal",
				snapshotID, role, findingID, tools.GoalList(goals))
		}
	}
	return tx.Commit()
}

// goalsRestingOnTx returns the met goals that would have no live proof if lead
// carried the goal proofs and bindings of findingIDs. It returns none when lead
// is not a scanner lead or anything in findingIDs, or bound to lead, backs it.
// The caller holds the exploration row lock and those of lockProofNodesTx.
func goalsRestingOnTx(ctx context.Context, tx *sql.Tx, lead int64, findingIDs []int64) ([]tools.GoalRef, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT g.id, COALESCE(g.payload->>'text', ''), g.state FROM exploration_nodes g
		WHERE g.kind = $4 AND g.state = 'met'
		  AND EXISTS (SELECT 1 FROM findings f WHERE f.id = $1 AND `+unbackedLead+`)
		  AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings WHERE finding_id = ANY($2) AND role IN ('proof', 'verification'))
		  AND NOT EXISTS (SELECT 1 FROM finding_evidence_bindings WHERE finding_id = ANY($2) AND role IN ('proof', 'verification'))
		  AND g.id IN (
			SELECT e.dst_id FROM exploration_edges e JOIN findings p ON p.node_id = e.src_id
			WHERE p.id = ANY($2) AND e.rel = $3)
		  AND NOT EXISTS (
			SELECT 1 FROM exploration_edges pe
			JOIN exploration_nodes src ON src.id = pe.src_id
			WHERE pe.dst_id = g.id AND pe.rel = $3
			  AND pe.src_id NOT IN (SELECT node_id FROM findings WHERE id = ANY($2) AND node_id IS NOT NULL)
			  AND `+liveProofSource+`)
		ORDER BY g.id`,
		lead, findingIDs, RelProves, KindGoal)
	if err != nil {
		return nil, fmt.Errorf("goals resting on lead %d: %w", lead, err)
	}
	defer rows.Close()
	var goals []tools.GoalRef
	for rows.Next() {
		var g tools.GoalRef
		if err := rows.Scan(&g.ID, &g.Text, &g.State); err != nil {
			return nil, err
		}
		goals = append(goals, g)
	}
	return goals, rows.Err()
}

// CitedTraffic returns the ids of the exchanges (seconds and a sequence) and raw
// TCP streams (tcp-, milliseconds and a sequence) that anything cites. It reads
// every engagement, whatever the state of the finding or node, since a dismissed
// one can be restored. A goal is proven by a finding or a fact, so its proof is
// among theirs. Text counts too: coverage evidence is asked for as a traffic id,
// and reports and exports print it as written.
func (s *Store) CitedTraffic(ctx context.Context) ([]string, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT snapshot_id FROM finding_traffic_bindings
		UNION
		SELECT payload->>'verified_traffic_id' FROM exploration_nodes WHERE payload->>'verified_traffic_id' <> ''
		UNION
		SELECT m[1] FROM (
			SELECT concat_ws(' ', evidence, reason) AS text FROM coverage_ledger
			UNION ALL SELECT concat_ws(' ', evidence, reason) FROM coverage_ledger_history
			UNION ALL SELECT concat_ws(' ', name, summary, evidence, report, dismiss_reason) FROM findings
			UNION ALL SELECT note FROM finding_traffic_bindings
			UNION ALL SELECT note FROM finding_oob_bindings
			UNION ALL SELECT concat_ws(' ', payload, blocked_reason, delete_reason) FROM exploration_nodes
			UNION ALL SELECT concat_ws(' ', backup, note) FROM target_changes
			UNION ALL SELECT note FROM task_credentials
			UNION ALL SELECT reason FROM task_scope
			UNION ALL SELECT reason FROM company_scope
			UNION ALL SELECT text FROM task_constraints
		) t, regexp_matches(t.text, '(tcp-[0-9]{12,}-[0-9]{4}|[0-9]{9,}-[0-9]{4})', 'g') m`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ListFindingTraffic(ctx context.Context, findingID int64) ([]tools.TrafficBinding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT id, finding_id, snapshot_id, role, note, position
		FROM finding_traffic_bindings
		WHERE finding_id = $1
		ORDER BY position, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.TrafficBinding
	for rows.Next() {
		var b tools.TrafficBinding
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ListFindingTrafficByFinding(ctx context.Context, findingIDs []int64) (map[int64][]tools.TrafficBinding, error) {
	out := make(map[int64][]tools.TrafficBinding)
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := s.QueryContext(ctx, `
		SELECT id, finding_id, snapshot_id, role, note, position
		FROM finding_traffic_bindings
		WHERE finding_id = ANY($1)
		ORDER BY finding_id, position, id`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b tools.TrafficBinding
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position); err != nil {
			return nil, err
		}
		out[b.FindingID] = append(out[b.FindingID], b)
	}
	return out, rows.Err()
}

func (s *Store) FindingTrafficCount(ctx context.Context, findingID int64) (int, error) {
	var count int
	err := s.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_traffic_bindings WHERE finding_id = $1`, findingID).Scan(&count)
	return count, err
}

// TaskFinding returns the finding taskID holds under the task-scoped id
// findingID, or nil when there is none. The id is the one the finding tools
// take; the node it returns is where the graph keeps the finding's payload.
func (s *Store) TaskFinding(ctx context.Context, taskID, findingID int64) (*tools.TaskFinding, error) {
	f := tools.TaskFinding{ID: findingID}
	err := s.QueryRowContext(ctx, `
		SELECT COALESCE(node_id, 0), COALESCE(status, ''), COALESCE(worker, ''), created_at,
		       dismissed, COALESCE(merged_into, 0)
		FROM findings WHERE id = $1 AND task_id = $2`, findingID, taskID).
		Scan(&f.NodeID, &f.Status, &f.Worker, &f.CreatedAt, &f.Dismissed, &f.MergedInto)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// BindFindingEvidence records that evidenceID backs findingID. The evidence id
// is unique in the table, so two calls running at once cannot both bind one
// capture: the second conflicts, changes nothing because the finding it names
// is not the one holding the capture, and is told which finding holds it.
// Binding the same capture to the same finding again updates its role and
// position, which is how a proof becomes a verification.
//
// The insert locks the finding and rechecks that it is live, so a dismissal or
// a merge that commits between the tool's read and this write cannot leave the
// capture on a finding that backs nothing: the insert waits for the merge and
// then inserts nothing. When it inserts nothing, the finding is read again so
// the error names the dismissal or the finding the merge kept.
func (s *Store) BindFindingEvidence(ctx context.Context, taskID, findingID int64, evidenceID, role string, position int) error {
	res, err := s.ExecContext(ctx, `
		INSERT INTO finding_evidence_bindings (finding_id, evidence_id, role, position)
		SELECT id, $2, $3, $4 FROM findings
		WHERE id = $1 AND task_id = $5 AND merged_into IS NULL AND NOT dismissed
		FOR KEY SHARE
		ON CONFLICT (evidence_id) DO UPDATE
		SET role = EXCLUDED.role, position = EXCLUDED.position
		WHERE finding_evidence_bindings.finding_id = EXCLUDED.finding_id`,
		findingID, evidenceID, role, position, taskID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	finding, err := s.TaskFinding(ctx, taskID, findingID)
	if err != nil {
		return err
	}
	switch {
	case finding == nil:
		return fmt.Errorf("finding %d not found", findingID)
	case finding.Dismissed:
		return tools.FindingDismissedError{FindingID: findingID}
	case finding.MergedInto != 0:
		live, err := s.LiveFinding(ctx, taskID, findingID)
		if err != nil {
			return err
		}
		if live == 0 {
			live = finding.MergedInto
		}
		return tools.FindingMergedError{FindingID: findingID, MergedInto: live}
	}
	holder, err := s.EvidenceBindingFinding(ctx, taskID, evidenceID)
	if err != nil {
		return err
	}
	if holder != 0 {
		return tools.EvidenceAlreadyBoundError{FindingID: holder}
	}
	return fmt.Errorf("finding %d not found", findingID)
}

// LiveFinding returns the finding that stands for findingID now: a finding
// merged into another is followed through merged_into, so a chain of merges
// ends at the finding that was kept. That one need not hold all the evidence,
// since a superseded finding keeps its captures. It returns 0 when taskID has
// no finding findingID.
func (s *Store) LiveFinding(ctx context.Context, taskID, findingID int64) (int64, error) {
	seen := make(map[int64]bool, 4)
	for findingID != 0 {
		if seen[findingID] {
			return 0, fmt.Errorf("finding %d is merged into itself", findingID)
		}
		seen[findingID] = true
		var mergedInto *int64
		err := s.QueryRowContext(ctx, `
			SELECT merged_into FROM findings WHERE id = $1 AND task_id = $2`,
			findingID, taskID).Scan(&mergedInto)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		if mergedInto == nil {
			return findingID, nil
		}
		findingID = *mergedInto
	}
	return 0, nil
}

func (s *Store) ListFindingEvidence(ctx context.Context, findingID int64) ([]tools.EvidenceBinding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT id, finding_id, evidence_id, role, position
		FROM finding_evidence_bindings
		WHERE finding_id = $1
		ORDER BY position, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.EvidenceBinding
	for rows.Next() {
		var b tools.EvidenceBinding
		if err := rows.Scan(&b.ID, &b.FindingID, &b.EvidenceID, &b.Role, &b.Position); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ListFindingEvidenceByFinding(ctx context.Context, findingIDs []int64) (map[int64][]tools.EvidenceBinding, error) {
	out := make(map[int64][]tools.EvidenceBinding)
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := s.QueryContext(ctx, `
		SELECT id, finding_id, evidence_id, role, position
		FROM finding_evidence_bindings
		WHERE finding_id = ANY($1)
		ORDER BY finding_id, position, id`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b tools.EvidenceBinding
		if err := rows.Scan(&b.ID, &b.FindingID, &b.EvidenceID, &b.Role, &b.Position); err != nil {
			return nil, err
		}
		out[b.FindingID] = append(out[b.FindingID], b)
	}
	return out, rows.Err()
}

func (s *Store) FindingEvidenceCount(ctx context.Context, findingID int64) (int, error) {
	var count int
	err := s.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_evidence_bindings WHERE finding_id = $1`, findingID).Scan(&count)
	return count, err
}

// EvidenceBindingFinding returns the finding of taskID that evidenceID is
// already bound to, or 0. A capture backs one finding: two findings claiming
// the same output would let one reproduction prove both.
func (s *Store) EvidenceBindingFinding(ctx context.Context, taskID int64, evidenceID string) (int64, error) {
	var findingID int64
	err := s.QueryRowContext(ctx, `
		SELECT b.finding_id FROM finding_evidence_bindings b
		JOIN findings f ON f.id = b.finding_id
		WHERE b.evidence_id = $1 AND f.task_id = $2
		ORDER BY b.id LIMIT 1`, evidenceID, taskID).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return findingID, nil
}

// FindPotentialDuplicates returns the live findings of an exploration that may
// describe the same issue as a new finding. It is advisory, so it errs on the
// side of listing a candidate rather than missing one.
func (s *Store) FindPotentialDuplicates(ctx context.Context, explorationID int64, vulnclass, severity string, assetIDs []int64) ([]tools.Finding, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT f.id, f.vulnclass, f.severity, f.summary, f.asset_ids,
		       COALESCE((n.payload->>'superseded_by_reopen')::bigint, 0),
		       f.method, f.path, f.parameter, f.operation
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		LEFT JOIN exploration_nodes n ON n.id = f.node_id
		WHERE t.exploration_id = $1
		  AND f.dismissed = false
		  AND f.merged_into IS NULL
		ORDER BY f.created_at DESC`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.Finding
	for rows.Next() {
		var f tools.Finding
		var rawAssets []byte
		if err := rows.Scan(&f.ID, &f.VulnClass, &f.Severity, &f.Summary, &rawAssets, &f.SupersededByReopen,
			&f.Location.Method, &f.Location.Path, &f.Location.Parameter, &f.Location.Operation); err != nil {
			return nil, err
		}
		var assets []int64
		_ = json.Unmarshal(rawAssets, &assets)
		if possibleDuplicate(vulnclass, severity, assetIDs, f.VulnClass, f.Severity, assets) {
			out = append(out, f)
		}
	}
	return out, rows.Err()
}

// possibleDuplicate matches on the normalized vulnclass when the assets
// overlap or either side names none, and on severity alone only when the
// assets overlap.
func possibleDuplicate(vulnclass, severity string, assets []int64, otherClass, otherSeverity string, otherAssets []int64) bool {
	overlap := false
	for _, a := range assets {
		for _, b := range otherAssets {
			if a == b {
				overlap = true
			}
		}
	}
	vc := tools.NormalizeVulnClass(vulnclass)
	if vc != "" && vc == tools.NormalizeVulnClass(otherClass) {
		return overlap || len(assets) == 0 || len(otherAssets) == 0
	}
	return overlap && severity == otherSeverity
}

func lockFindingTx(ctx context.Context, tx *sql.Tx, taskID, id int64) (*Finding, error) {
	f, err := scanFinding(tx.QueryRowContext(ctx,
		"SELECT "+findingSelectCols+" FROM findings WHERE id = $1 AND task_id = $2 FOR UPDATE", id, taskID))
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// MergeFindings folds the secondaries into the live root of primaryID, the
// finding reached by following merged_into. Every finding involved must be
// one of taskID's. Secondaries that are already merged, dismissed or the root
// itself are skipped and reported.
func (s *Store) MergeFindings(ctx context.Context, taskID, primaryID int64, secondaryIDs []int64) (*tools.MergedFinding, error) {
	for range mergeAttempts - 1 {
		out, err := s.mergeFindings(ctx, taskID, primaryID, secondaryIDs)
		if !errors.Is(err, errMergeChainChanged) {
			return out, err
		}
	}
	out, err := s.mergeFindings(ctx, taskID, primaryID, secondaryIDs)
	if errors.Is(err, errMergeChainChanged) {
		return nil, fmt.Errorf("merge chain of finding %d kept changing during %d attempts; retry the merge", primaryID, mergeAttempts)
	}
	return out, err
}

const mergeAttempts = 5

var errMergeChainChanged = errors.New("merge chain changed")

// mergeChain returns the merged_into chain above id, read without locks. It
// stops at a finding that is missing or not taskID's, or at a repeated id,
// leaving those errors to the locked walk.
func mergeChain(ctx context.Context, tx *sql.Tx, taskID, id int64) ([]int64, error) {
	var chain []int64
	seen := map[int64]bool{id: true}
	for {
		var next sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT merged_into FROM findings WHERE id = $1 AND task_id = $2", id, taskID).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (!next.Valid || seen[next.Int64])) {
			return chain, nil
		}
		if err != nil {
			return nil, fmt.Errorf("merge chain of finding %d: %w", id, err)
		}
		id = next.Int64
		seen[id] = true
		chain = append(chain, id)
	}
}

func (s *Store) mergeFindings(ctx context.Context, taskID, primaryID int64, secondaryIDs []int64) (*tools.MergedFinding, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if err := lockTaskExploration(ctx, tx, taskID); err != nil {
		return nil, err
	}
	chain, err := mergeChain(ctx, tx, taskID, primaryID)
	if err != nil {
		return nil, err
	}

	// Locking the requested findings and the primary's chain in one id order
	// serializes concurrent merges over them without deadlocking, so two
	// opposite merges cannot both commit and leave neither live.
	ids := append([]int64{primaryID}, secondaryIDs...)
	ids = append(ids, chain...)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	locked := make(map[int64]*Finding, len(ids))
	for _, id := range ids {
		f, err := lockFindingTx(ctx, tx, taskID, id)
		if err != nil {
			if id == primaryID {
				return nil, fmt.Errorf("primary finding %d: %w", id, err)
			}
			if slices.Contains(secondaryIDs, id) {
				return nil, fmt.Errorf("secondary finding %d: %w", id, err)
			}
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("primary finding %d was merged into finding %d, which is not a finding of this engagement; pick a live finding as primary_id", primaryID, id)
			}
			return nil, fmt.Errorf("finding %d (merge target of %d): %w", id, primaryID, err)
		}
		locked[id] = f
	}

	primary := locked[primaryID]
	seen := map[int64]bool{primaryID: true}
	for primary.MergedInto != nil {
		next := *primary.MergedInto
		if seen[next] {
			return nil, fmt.Errorf("finding %d has a merged_into cycle", primaryID)
		}
		seen[next] = true
		if locked[next] == nil {
			return nil, errMergeChainChanged
		}
		primary = locked[next]
	}
	if primary.Dismissed {
		if primary.ID == primaryID {
			return nil, fmt.Errorf("primary finding %d is dismissed; pick a live finding as primary_id", primaryID)
		}
		return nil, fmt.Errorf("primary finding %d was merged into finding %d, which is dismissed; pick a live finding as primary_id", primaryID, primary.ID)
	}
	rootID := primary.ID
	primaryLive := primary.NodeID != nil

	var primaryAssets []int64
	_ = json.Unmarshal(primary.AssetIDs, &primaryAssets)
	assetSet := map[int64]bool{}
	for _, a := range primaryAssets {
		assetSet[a] = true
	}

	var evidenceParts []string
	if primary.Evidence != "" {
		evidenceParts = append(evidenceParts, primary.Evidence)
	}

	var skipped []tools.SkippedFinding
	var merging []int64
	done := map[int64]bool{}
	for _, secID := range secondaryIDs {
		if secID == primaryID || done[secID] {
			continue
		}
		done[secID] = true
		sec := locked[secID]
		switch {
		case secID == rootID:
			skipped = append(skipped, tools.SkippedFinding{ID: secID, Reason: "is the resolved primary"})
		case sec.MergedInto != nil:
			skipped = append(skipped, tools.SkippedFinding{ID: secID, Reason: fmt.Sprintf("already merged into finding %d", *sec.MergedInto)})
		case sec.Dismissed:
			skipped = append(skipped, tools.SkippedFinding{ID: secID, Reason: "dismissed"})
		default:
			merging = append(merging, secID)
		}
	}
	// The primary's node too: it takes the goal proofs and a location below, and
	// a ProveGoal that cites it holds it while it waits for a goal.
	involved := append(slices.Clone(merging), rootID)
	if err := lockProofNodesTx(ctx, tx, involved); err != nil {
		return nil, err
	}
	// What a finding superseded by a reopen proved has to be shown again, so it
	// gives the primary no goal proof and nothing that could back a scanner lead,
	// now or when the primary is merged into one later.
	superseded, err := supersededFindingsTx(ctx, tx, involved)
	if err != nil {
		return nil, err
	}
	proving := slices.DeleteFunc(slices.Clone(merging), func(id int64) bool { return slices.Contains(superseded, id) })
	if slices.Contains(superseded, rootID) {
		if err := refuseLiveIntoSupersededTx(ctx, tx, rootID, proving); err != nil {
			return nil, err
		}
	}
	if err := checkPreLeadCapturesTx(ctx, tx, primary, proving); err != nil {
		return nil, err
	}
	if primary.Status == FindingStatusLead {
		goals, err := goalsRestingOnTx(ctx, tx, rootID, proving)
		if err != nil {
			return nil, err
		}
		if len(goals) > 0 {
			return nil, fmt.Errorf("finding %d is a scanner lead that nothing backs, so the merge would leave met goal %s without evidence; "+
				"merge with the finding that proves it as primary_id instead, or bind the traffic or captured output that reproduces finding %d as proof or verification first",
				rootID, tools.GoalList(goals), rootID)
		}
	}

	// Every binding moves before any goal proof does, since what backs a lead
	// can come from a different finding than its proofs.
	for _, secID := range merging {
		if err := copyOOBBindingsTx(ctx, tx, secID, rootID); err != nil {
			return nil, err
		}
		if slices.Contains(superseded, secID) {
			// Its captures stay behind, since a capture is only ever bound as
			// proof or verification.
			if primary.Status != FindingStatusLead {
				if err := copyOldTrafficBindingsTx(ctx, tx, secID, rootID); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := copyTrafficBindingsTx(ctx, tx, secID, rootID); err != nil {
			return nil, err
		}
		if err := moveFindingEvidenceTx(ctx, tx, secID, rootID); err != nil {
			return nil, err
		}
	}

	var reopenedGoals []int64
	for _, secID := range merging {
		sec := locked[secID]
		var secAssets []int64
		_ = json.Unmarshal(sec.AssetIDs, &secAssets)
		for _, a := range secAssets {
			if !assetSet[a] {
				assetSet[a] = true
				primaryAssets = append(primaryAssets, a)
			}
		}

		if sec.Evidence != "" {
			evidenceParts = append(evidenceParts, fmt.Sprintf("[merged from #%d]\n%s", secID, sec.Evidence))
		}

		_, err = tx.ExecContext(ctx,
			"UPDATE findings SET merged_into = $1, status = $2 WHERE id = $3",
			rootID, FindingStatusDuplicate, secID)
		if err != nil {
			return nil, fmt.Errorf("mark secondary %d: %w", secID, err)
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE exploration_nodes SET state = 'dismissed'
			 WHERE id = (SELECT node_id FROM findings WHERE id = $1) AND kind = 'finding'`, secID)
		if err != nil {
			return nil, fmt.Errorf("dismiss secondary %d node: %w", secID, err)
		}
		if primaryLive && slices.Contains(proving, secID) {
			if err := moveGoalProofsTx(ctx, tx, secID, *primary.NodeID); err != nil {
				return nil, err
			}
		}
		reopened, err := revokeGoalProofsTx(ctx, tx, secID)
		if err != nil {
			return nil, err
		}
		reopenedGoals = append(reopenedGoals, reopened...)
	}

	slices.Sort(reopenedGoals)

	// A primary without an endpoint of its own takes over the fingerprint of
	// the lowest merged id that has one, so the merge does
	// not let the same issue be filed again. A primary superseded by a reopen
	// does not, as reopening cleared its fingerprint for the redo.
	if len(merging) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings p SET fingerprint = s.fingerprint, method = s.method, path = s.path,
			       parameter = s.parameter, operation = s.operation
			FROM (SELECT fingerprint, method, path, parameter, operation FROM findings
			      WHERE id = ANY($2) AND fingerprint IS NOT NULL
			      ORDER BY id LIMIT 1) s
			WHERE p.id = $1 AND p.fingerprint IS NULL
			  AND p.method = '' AND p.path = '' AND p.parameter = '' AND p.operation = ''
			  AND NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id = p.node_id AND (n.payload->>'superseded_by_reopen') IS NOT NULL)`,
			rootID, merging); err != nil {
			return nil, fmt.Errorf("move fingerprint to primary: %w", err)
		}
		if err := setFindingNodeLocationsTx(ctx, tx, []int64{rootID}); err != nil {
			return nil, err
		}
	}

	mergedAssetJSON, _ := json.Marshal(primaryAssets)
	mergedEvidence := strings.Join(evidenceParts, "\n\n")

	_, err = tx.ExecContext(ctx,
		"UPDATE findings SET asset_ids = $1, evidence = $2 WHERE id = $3",
		string(mergedAssetJSON), mergedEvidence, rootID)
	if err != nil {
		return nil, fmt.Errorf("update primary: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	out := &tools.MergedFinding{
		ID:        rootID,
		VulnClass: primary.VulnClass,
		Name:      primary.Name,
		Severity:  primary.Severity,
		Summary:   primary.Summary,
		Evidence:  mergedEvidence,
		AssetIDs:  primaryAssets,
		Status:    primary.Status,
		Skipped:   skipped,

		Superseded:    slices.DeleteFunc(superseded, func(id int64) bool { return id == rootID }),
		ReopenedGoals: reopenedGoals,
	}
	if rootID != primaryID {
		out.RequestedPrimaryID = primaryID
	}
	return out, nil
}

func (s *Store) DismissFinding(ctx context.Context, taskID, findingID int64, reason string) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if err := lockTaskExploration(ctx, tx, taskID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		"UPDATE findings SET dismissed = true, dismiss_reason = $1, status = $2 WHERE id = $3 AND task_id = $4",
		visibleNUL(reason), FindingStatusFalsePositive, findingID, taskID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("finding %d not found", findingID)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE exploration_nodes SET state = 'dismissed'
		 WHERE id = (SELECT node_id FROM findings WHERE id = $1) AND kind = 'finding'`, findingID); err != nil {
		return err
	}
	if _, err := revokeGoalProofsTx(ctx, tx, findingID); err != nil {
		return err
	}
	return tx.Commit()
}

// lockTaskExploration locks taskID's exploration row before any finding or
// node, as ReopenNode does, since losing a goal proof can reopen the
// engagement. A task that does not exist is left for the caller to report.
func lockTaskExploration(ctx context.Context, tx *sql.Tx, taskID int64) error {
	if _, err := tx.ExecContext(ctx, `
		SELECT id FROM explorations
		WHERE id = (SELECT exploration_id FROM tasks WHERE id = $1) FOR NO KEY UPDATE`, taskID); err != nil {
		return fmt.Errorf("lock exploration of task %d: %w", taskID, err)
	}
	return nil
}

// lockProofNodesTx locks the nodes of findings, then every goal they prove,
// each set in one statement in id order. ProveGoal and DismissFinding also
// lock an evidence node before its goals, so taking all of them up front keeps
// every merge, bind, proof and dismissal in one lock order.
func lockProofNodesTx(ctx context.Context, tx *sql.Tx, findingIDs []int64) error {
	if len(findingIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT n.id FROM exploration_nodes n JOIN findings f ON f.node_id = n.id
		WHERE f.id = ANY($1)
		ORDER BY n.id FOR NO KEY UPDATE OF n`,
		findingIDs); err != nil {
		return fmt.Errorf("lock nodes of findings %v: %w", findingIDs, err)
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT g.id FROM exploration_nodes g
		WHERE g.kind = $3 AND g.id IN (
			SELECT e.dst_id FROM exploration_edges e JOIN findings f ON f.node_id = e.src_id
			WHERE f.id = ANY($1) AND e.rel = $2)
		ORDER BY g.id FOR NO KEY UPDATE`,
		findingIDs, RelProves, KindGoal); err != nil {
		return fmt.Errorf("lock goals proved by findings %v: %w", findingIDs, err)
	}
	return nil
}

// supersededFindingsTx returns those of findingIDs that came from an intent
// reopened since. The caller holds the locks of lockProofNodesTx.
func supersededFindingsTx(ctx context.Context, tx *sql.Tx, findingIDs []int64) ([]int64, error) {
	ids, err := queryIDList(ctx, tx, `
		SELECT f.id FROM findings f JOIN exploration_nodes n ON n.id = f.node_id
		WHERE f.id = ANY($1) AND (n.payload->>'superseded_by_reopen') IS NOT NULL
		ORDER BY f.id`, findingIDs)
	if err != nil {
		return nil, fmt.Errorf("superseded findings of %v: %w", findingIDs, err)
	}
	return ids, nil
}

// refuseLiveIntoSupersededTx refuses a merge into root, which a reopen
// superseded, while any of findingIDs can prove a goal: root cannot, so what
// that finding proves would be lost. A scanner lead that nothing backs proves
// nothing yet, and a finding without a graph node never does.
func refuseLiveIntoSupersededTx(ctx context.Context, tx *sql.Tx, root int64, findingIDs []int64) error {
	live, err := queryIDList(ctx, tx, `
		SELECT f.id FROM findings f WHERE f.id = ANY($1) AND f.node_id IS NOT NULL AND NOT `+unbackedLead+`
		ORDER BY f.status = 'lead', f.id`, findingIDs)
	if err != nil {
		return fmt.Errorf("live findings of %v: %w", findingIDs, err)
	}
	if len(live) == 0 {
		return nil
	}
	return fmt.Errorf("finding %d is superseded, since its intent was reopened, and proves no goal; merged into it, finding %d would prove none either. "+
		"Merge them the other way around: primary_id %d, finding_ids with both %d and %d", root, live[0], live[0], live[0], root)
}

// moveGoalProofsTx copies the proves edges of a finding's node onto toNode.
func moveGoalProofsTx(ctx context.Context, tx *sql.Tx, findingID, toNode int64) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO exploration_edges (exploration_id, src_id, rel, dst_id)
		SELECT e.exploration_id, $2, e.rel, e.dst_id
		FROM exploration_edges e JOIN findings f ON f.node_id = e.src_id
		WHERE f.id = $1 AND e.rel = $3 AND e.dst_id <> $2
		ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
		findingID, toNode, RelProves)
	if err != nil {
		return fmt.Errorf("move goal proofs of finding %d: %w", findingID, err)
	}
	return nil
}

// copyTrafficBindingsTx copies the traffic bindings of a merged finding onto
// toFinding, so a scanner lead whose goal proofs move keeps the traffic that
// backs it.
func copyTrafficBindingsTx(ctx context.Context, tx *sql.Tx, findingID, toFinding int64) error {
	return copyBindingsTx(ctx, tx, "finding_traffic_bindings", "snapshot_id", findingID, toFinding)
}

// copyOldTrafficBindingsTx copies the traffic bindings of a finding superseded
// by a reopen onto toFinding. What was proof or verification becomes
// supporting there, and no binding of toFinding changes.
func copyOldTrafficBindingsTx(ctx context.Context, tx *sql.Tx, findingID, toFinding int64) error {
	return insertBindingsTx(ctx, tx, "finding_traffic_bindings", "snapshot_id",
		"CASE WHEN s.role IN ('proof', 'verification') THEN 'supporting' ELSE s.role END", findingID, toFinding)
}

// copyOOBBindingsTx copies the callbacks bound to a merged finding onto
// toFinding.
func copyOOBBindingsTx(ctx context.Context, tx *sql.Tx, findingID, toFinding int64) error {
	return copyBindingsTx(ctx, tx, "finding_oob_bindings", "interaction_id", findingID, toFinding)
}

// copyBindingsTx copies the rows of findingID in table onto toFinding, after its
// own and in their order. The merged finding keeps its rows, as it keeps its
// evidence and assets. What both bind, by column, stays the primary's binding,
// taking the merged finding's role only when that one is proof or verification
// and the primary's is not.
func copyBindingsTx(ctx context.Context, tx *sql.Tx, table, column string, findingID, toFinding int64) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE `+table+` p SET role = s.role
		FROM `+table+` s
		WHERE p.finding_id = $2 AND s.finding_id = $1 AND s.`+column+` = p.`+column+`
		  AND s.role IN ('proof', 'verification') AND p.role NOT IN ('proof', 'verification')`,
		findingID, toFinding); err != nil {
		return fmt.Errorf("upgrade shared %s of finding %d: %w", table, findingID, err)
	}
	return insertBindingsTx(ctx, tx, table, column, "s.role", findingID, toFinding)
}

// insertBindingsTx is the part of copyBindingsTx that adds what toFinding does
// not bind yet, with the role that the SQL expression role gives for a row s.
func insertBindingsTx(ctx context.Context, tx *sql.Tx, table, column, role string, findingID, toFinding int64) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO `+table+` (finding_id, `+column+`, role, note, position, created_at)
		SELECT $2, s.`+column+`, `+role+`, s.note,
		       (SELECT COALESCE(MAX(position) + 1, 0) FROM `+table+` WHERE finding_id = $2)
		         + ROW_NUMBER() OVER (ORDER BY s.position, s.id) - 1,
		       s.created_at
		FROM `+table+` s
		WHERE s.finding_id = $1
		  AND NOT EXISTS (SELECT 1 FROM `+table+` p WHERE p.finding_id = $2 AND p.`+column+` = s.`+column+`)`,
		findingID, toFinding); err != nil {
		return fmt.Errorf("copy %s of finding %d: %w", table, findingID, err)
	}
	return nil
}

// checkPreLeadCapturesTx refuses a merge into a scanner lead when any
// secondary holds a capture that started before the lead was imported, the
// same rule bind_finding_evidence enforces.
func checkPreLeadCapturesTx(ctx context.Context, tx *sql.Tx, primary *Finding, secondaries []int64) error {
	if primary.Status != FindingStatusLead || len(secondaries) == 0 {
		return nil
	}
	var secID int64
	var evidenceID string
	var startedAt time.Time
	err := tx.QueryRowContext(ctx, `
		SELECT feb.finding_id, feb.evidence_id, c.started_at
		FROM finding_evidence_bindings feb
		JOIN command_captures c ON c.evidence_id = feb.evidence_id
		JOIN findings p ON p.id = $1
		WHERE feb.finding_id = ANY($2)
		  AND c.started_at < p.created_at
		ORDER BY feb.finding_id, feb.position, feb.id
		LIMIT 1`,
		primary.ID, secondaries).Scan(&secID, &evidenceID, &startedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check capture bindings for lead %d: %w", primary.ID, err)
	}
	return fmt.Errorf(
		"finding %d holds capture %s, which started at %s, before lead finding %d was imported at %s; "+
			"merge with finding %d as primary_id instead",
		secID, evidenceID, startedAt.UTC().Format(time.RFC3339Nano),
		primary.ID, primary.CreatedAt.UTC().Format(time.RFC3339Nano), secID,
	)
}

// moveFindingEvidenceTx moves the capture bindings of a merged finding to
// toFinding, after its own and in their order, so a scanner lead whose goal
// proofs move keeps the capture that backs it. One capture backs one finding,
// so the rows move rather than being copied and the merged finding keeps none.
func moveFindingEvidenceTx(ctx context.Context, tx *sql.Tx, findingID, toFinding int64) error {
	// Postgres refuses a window function in an UPDATE's SET clause, so the
	// rows are numbered in a subquery and the kept finding's next position is
	// read in another, both from the statement's snapshot.
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_evidence_bindings b
		SET finding_id = $2, position = base.next + s.ord - 1
		FROM (SELECT id, ROW_NUMBER() OVER (ORDER BY position, id) AS ord
		      FROM finding_evidence_bindings WHERE finding_id = $1) s,
		     (SELECT COALESCE(MAX(position) + 1, 0) AS next
		      FROM finding_evidence_bindings WHERE finding_id = $2) base
		WHERE b.id = s.id`, findingID, toFinding); err != nil {
		return fmt.Errorf("move capture bindings of finding %d: %w", findingID, err)
	}
	return nil
}

// revokeGoalProofsTx removes the proves edges of a finding's node and reopens
// each met goal it proved that has no other proof from a live node, and with
// it an achieved engagement. It returns the goals it reopened. The caller holds
// the exploration row lock.
func revokeGoalProofsTx(ctx context.Context, tx *sql.Tx, findingID int64) ([]int64, error) {
	// Locking the goals first serializes concurrent revocations of different
	// proofs of one goal: the later one waits, then its fresh READ COMMITTED
	// snapshot sees the earlier one's deleted edge and dismissed node.
	if _, err := tx.ExecContext(ctx, `
		SELECT g.id FROM exploration_nodes g
		WHERE g.kind = $3 AND g.id IN (
			SELECT e.dst_id FROM exploration_edges e JOIN findings f ON f.node_id = e.src_id
			WHERE f.id = $1 AND e.rel = $2)
		ORDER BY g.id FOR NO KEY UPDATE`,
		findingID, RelProves, KindGoal); err != nil {
		return nil, fmt.Errorf("lock goals proved by finding %d: %w", findingID, err)
	}
	reopened, err := queryIDList(ctx, tx, `
		WITH revoked AS (
			DELETE FROM exploration_edges e USING findings f
			WHERE f.id = $1 AND e.src_id = f.node_id AND e.rel = $2
			RETURNING e.src_id, e.dst_id
		)
		UPDATE exploration_nodes g SET state = 'open'
		FROM revoked r
		WHERE g.id = r.dst_id AND g.kind = $3 AND g.state = 'met'
		  AND NOT EXISTS (
			SELECT 1 FROM exploration_edges pe
			JOIN exploration_nodes src ON src.id = pe.src_id
			WHERE pe.dst_id = g.id AND pe.rel = $2
			  AND pe.src_id <> r.src_id AND `+liveProofSource+`)
		RETURNING g.id`,
		findingID, RelProves, KindGoal)
	if err != nil {
		return nil, fmt.Errorf("revoke goal proofs of finding %d: %w", findingID, err)
	}
	if len(reopened) == 0 {
		return nil, nil
	}
	var explorationID int64
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM exploration_nodes WHERE id = $1`, reopened[0]).Scan(&explorationID); err != nil {
		return nil, fmt.Errorf("exploration of goal %d: %w", reopened[0], err)
	}
	return reopened, reopenEngagementTx(ctx, tx, explorationID)
}

// setFindingNodeLocationsTx copies the location of each of the findings that
// has one into its node's payload, where graph_overview and node_detail show
// it.
func setFindingNodeLocationsTx(ctx context.Context, tx *sql.Tx, findingIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE exploration_nodes n SET payload = n.payload || jsonb_build_object('location', jsonb_strip_nulls(jsonb_build_object(
		       'method', NULLIF(f.method, ''), 'path', NULLIF(f.path, ''),
		       'parameter', NULLIF(f.parameter, ''), 'operation', NULLIF(f.operation, ''))))
		FROM findings f
		WHERE n.id = f.node_id AND f.id = ANY($1)
		  AND (f.method <> '' OR f.path <> '' OR f.parameter <> '' OR f.operation <> '')`,
		findingIDs); err != nil {
		return fmt.Errorf("set finding node location: %w", err)
	}
	return nil
}
