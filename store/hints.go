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

var consumeKeys = []string{"consumed_by", "consumed_at", "consume_note"}

// hintExpired reports whether a hint's expires_at is at or before now. A
// missing or unparsable expires_at never expires.
func hintExpired(expiresAt string, now time.Time) bool {
	if expiresAt == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && !now.Before(at)
}

// hintQueuedAt orders active hints in graph_overview: a reactivated hint
// re-enters the queue when it was reactivated, any other at its creation.
func hintQueuedAt(payload map[string]any, created time.Time) time.Time {
	if s, _ := payload["reactivated_at"].(string); s != "" {
		if at, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return at
		}
	}
	return created
}

// ListHints returns every hint of the exploration in id order, with Expired
// set from the database clock.
func (s *Store) ListHints(ctx context.Context, explorationID int64) ([]tools.Hint, error) {
	var now time.Time
	if err := s.QueryRowContext(ctx, `SELECT now()`).Scan(&now); err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx, explorationID, KindHint, 0)
	if err != nil {
		return nil, err
	}
	out := make([]tools.Hint, len(nodes))
	for i, n := range nodes {
		exp, _ := n.Payload["expires_at"].(string)
		out[i] = tools.Hint{Node: n, Expired: n.State == tools.StateHintActive && hintExpired(exp, now)}
	}
	return out, nil
}

type hintPayload map[string]json.RawMessage

func (p hintPayload) str(k string) string {
	var s string
	_ = json.Unmarshal(p[k], &s)
	return s
}

func (p hintPayload) set(k, v string) {
	b, _ := json.Marshal(v)
	p[k] = b
}

// ConsumeHint marks an active hint consumed by by, with an optional note, so
// graph_overview stops listing it.
func (s *Store) ConsumeHint(ctx context.Context, explorationID, nodeID int64, by, note string) error {
	return s.updateHint(ctx, explorationID, nodeID, tools.StateHintConsumed, func(state string, p hintPayload, now time.Time, _ bool) error {
		at := now.UTC().Format(time.RFC3339)
		if state == tools.StateHintConsumed {
			return fmt.Errorf("hint %d was consumed by %s at %s: %w", nodeID, p.str("consumed_by"), p.str("consumed_at"), tools.ErrHintConsumed)
		}
		for _, k := range []string{"consume_note", "reactivated_by", "reactivated_at", "reactivate_reason"} {
			delete(p, k)
		}
		p.set("consumed_by", by)
		p.set("consumed_at", at)
		if note != "" {
			p.set("consume_note", note)
		}
		return nil
	})
}

// ReactivateHint makes a consumed or expired hint active again and drops its
// expiry. The consumption or expiry it undoes moves into a payload history
// entry.
func (s *Store) ReactivateHint(ctx context.Context, explorationID, nodeID int64, by, reason string) error {
	return s.updateHint(ctx, explorationID, nodeID, tools.StateHintActive, func(state string, p hintPayload, now time.Time, expired bool) error {
		at := now.UTC().Format(time.RFC3339)
		if state != tools.StateHintConsumed && !expired {
			return fmt.Errorf("hint %d: %w", nodeID, tools.ErrHintActive)
		}
		entry := hintPayload{}
		entry.set("state", state)
		entry.set("reactivated_by", by)
		entry.set("at", at)
		if reason != "" {
			entry.set("reason", reason)
		}
		if expired {
			entry["expires_at"] = p["expires_at"]
		}
		for _, k := range consumeKeys {
			if v, ok := p[k]; ok {
				entry[k] = v
			}
		}
		var history []json.RawMessage
		if h, ok := p["history"]; ok {
			if err := json.Unmarshal(h, &history); err != nil {
				return fmt.Errorf("history of hint %d: %w", nodeID, err)
			}
		}
		e, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if p["history"], err = json.Marshal(append(history, e)); err != nil {
			return err
		}
		for _, k := range append(consumeKeys, "expires_at", "reactivate_reason") {
			delete(p, k)
		}
		p.set("reactivated_by", by)
		p.set("reactivated_at", now.UTC().Format(time.RFC3339Nano))
		if reason != "" {
			p.set("reactivate_reason", reason)
		}
		return nil
	})
}

func (s *Store) updateHint(ctx context.Context, explorationID, nodeID int64, newState string,
	apply func(state string, p hintPayload, now time.Time, expired bool) error) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var kind, state string
	var raw []byte
	var now time.Time
	err = tx.QueryRowContext(ctx,
		`SELECT kind, state, payload, now() FROM exploration_nodes
		 WHERE id = $1 AND exploration_id = $2 FOR NO KEY UPDATE`,
		nodeID, explorationID).Scan(&kind, &state, &raw, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("node %d: %w", nodeID, tools.ErrNodeNotFound)
	}
	if err != nil {
		return err
	}
	if kind != KindHint {
		return fmt.Errorf("node %d is a %s: %w", nodeID, kind, tools.ErrNotHint)
	}
	p := hintPayload{}
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("payload of hint %d: %w", nodeID, err)
	}
	if err := apply(state, p, now, hintExpired(p.str("expires_at"), now)); err != nil {
		return err
	}
	out, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE exploration_nodes SET state = $2, payload = $3 WHERE id = $1`,
		nodeID, newState, string(jsonbVisibleNUL(out))); err != nil {
		return fmt.Errorf("update hint %d: %w", nodeID, err)
	}
	return tx.Commit()
}
