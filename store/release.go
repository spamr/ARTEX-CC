package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const maxReleaseHistory = 5

// ReleaseIntent hands a running intent back to open when holder has its
// claim, live or lapsed but not taken over. note becomes the payload resume_note for the next claimant, beside
// released_by and released_at, and the release is appended to the payload
// history, which keeps at most maxReleaseHistory release entries. Its
// unrestored target changes are unowned from released_at until the next
// claim, so for a lapsed claim released_at is when it lapsed, which keeps
// one unowned window from the lapse to the next claim. The exploration row is locked first, as reopening and target change
// adoption lock it.
func (s *Store) ReleaseIntent(ctx context.Context, explorationID, nodeID int64, holder, by, note string) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if err := lockExploration(ctx, tx, explorationID); err != nil {
		return err
	}
	var kind, state, owner string
	var expires sql.NullTime
	var live bool
	var raw []byte
	var now time.Time
	err = tx.QueryRowContext(ctx,
		`SELECT kind, state, COALESCE(owner, ''), claim_expires_at, COALESCE(claim_expires_at > now(), false), payload, now()
		 FROM exploration_nodes WHERE id = $1 AND exploration_id = $2 FOR NO KEY UPDATE`,
		nodeID, explorationID).Scan(&kind, &state, &owner, &expires, &live, &raw, &now)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("node %d: %w", nodeID, tools.ErrNodeNotFound)
	case err != nil:
		return err
	case kind != KindIntent:
		return fmt.Errorf("node %d is a %s, not an intent", nodeID, kind)
	case state != "running":
		return fmt.Errorf("intent %d is %q, not running: %w", nodeID, state, tools.ErrNotClaimHolder)
	case live && owner != holder:
		return fmt.Errorf("intent %d is claimed by %s until %s: %w",
			nodeID, tools.OwnerLabel(owner), expires.Time.UTC().Format(time.RFC3339), tools.ErrNotClaimHolder)
	case owner != holder:
		return fmt.Errorf("intent %d has no claim of yours: %w", nodeID, tools.ErrNotClaimHolder)
	}

	payload := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("payload of intent %d: %w", nodeID, err)
	}
	if payload == nil {
		// A stored JSON null payload, as an older import could leave.
		payload = map[string]json.RawMessage{}
	}
	var history []json.RawMessage
	if h, ok := payload["history"]; ok {
		if err := json.Unmarshal(h, &history); err != nil {
			return fmt.Errorf("history of intent %d: %w", nodeID, err)
		}
	}
	at := now.UTC().Format(time.RFC3339Nano)
	releasedAt := at
	if !live && expires.Valid {
		releasedAt = expires.Time.UTC().Format(time.RFC3339Nano)
	}
	entry, err := json.Marshal(map[string]string{"released_by": by, "resume_note": note, "at": at})
	if err != nil {
		return err
	}
	history = append(history, entry)
	isRelease := func(e json.RawMessage) bool {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) != nil {
			return false
		}
		_, ok := m["released_by"]
		return ok
	}
	releases := 0
	for _, e := range history {
		if isRelease(e) {
			releases++
		}
	}
	kept := make([]json.RawMessage, 0, len(history))
	for _, e := range history {
		if releases > maxReleaseHistory && isRelease(e) {
			releases--
			continue
		}
		kept = append(kept, e)
	}
	for k, v := range map[string]any{"history": kept, "resume_note": note, "released_by": by, "released_at": releasedAt} {
		if payload[k], err = json.Marshal(v); err != nil {
			return err
		}
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE exploration_nodes SET state = 'open', owner = NULL, claim_expires_at = NULL, payload = $2 WHERE id = $1`,
		nodeID, string(jsonbVisibleNUL(out))); err != nil {
		return fmt.Errorf("release intent %d: %w", nodeID, err)
	}
	return tx.Commit()
}
