package tools

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// ClaimLease is an intent's claim as lease_status reports it. Remaining is
// measured on the database clock and is negative once the claim lapsed.
// OnHost means the intent is anchored to an asset at the host asked about.
type ClaimLease struct {
	IntentID  int64
	State     string
	Summary   string
	Owner     string
	ExpiresAt *time.Time
	Remaining time.Duration
	OnHost    bool
}

func (l ClaimLease) live() bool {
	return l.State == "running" && l.ExpiresAt != nil && l.Remaining > 0
}

func RegisterLeaseTools(reg *Registry, store Store, explorationID int64) {
	reg.Register(makeLeaseStatus(store, explorationID))
}

func makeLeaseStatus(store Store, explorationID int64) Tool {
	return Tool{
		Name:     "lease_status",
		Category: CategoryExploration,
		Description: "Check who holds a claim and how long it has left before you start work that could collide with it, such as changing a host another agent is working on. " +
			"Pass intent_ids to look up those intents, host to list the running intents anchored to an asset at that host (domain, IP or URL host) together with the unrestored target changes recorded on it, or both. " +
			"Each lease shows the holder label, claim_expires_at, seconds_remaining, whether the claim is live and whether you hold it. " +
			"If another holder's claim is live, pick other work or do read-only work on that host; do not wait for it to lapse, since the claim renews while its holder records results and sends traffic to the host. " +
			"Pass the same owner you pass to start_intent, if any, so yours is set correctly.",
		ReadOnly: true,
		Schema: obj(map[string]any{
			"intent_ids": arr(map[string]any{"type": "integer"}, "intents to look up"),
			"host":       str("host to check, e.g. app.example.com or 10.0.0.5, written as in record_target_change"),
			"owner":      str(ownerArgDesc),
		}),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				IntentIDs []json.RawMessage `json:"intent_ids"`
				Host      string            `json:"host"`
				Owner     string            `json:"owner"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			ids := pidList(a.IntentIDs)
			host := strings.TrimSpace(a.Host)
			if len(ids) == 0 && host == "" {
				return errResult("pass intent_ids, host, or both"), nil
			}

			leases, err := store.IntentLeases(ctx, explorationID, ids, host)
			if err != nil {
				return errResult(err.Error()), nil
			}
			holder, ownerErr := ClaimOwner(ctx, a.Owner)

			out := map[string]any{"lease_minutes": int(IntentLease.Minutes())}
			if ownerErr != nil {
				out["claims_error"] = ownerErr.Error()
			} else {
				out["you"] = OwnerLabel(holder)
			}

			found := map[int64]bool{}
			list := make([]map[string]any, 0, len(leases))
			othersLive := 0
			for _, l := range leases {
				found[l.IntentID] = true
				m := map[string]any{"intent_id": l.IntentID, "state": l.State}
				if l.Summary != "" {
					m["summary"] = truncRunes(l.Summary, maxHandoffText)
				}
				if host != "" {
					m["on_host"] = l.OnHost
				}
				if l.State == "running" && l.Owner != "" {
					m["holder"] = OwnerLabel(l.Owner)
					m["live"] = l.live()
					if l.ExpiresAt != nil {
						m["claim_expires_at"] = l.ExpiresAt.UTC().Format(time.RFC3339)
						m["seconds_remaining"] = max(int(l.Remaining.Seconds()), 0)
					}
					yours := ownerErr == nil && l.Owner == holder
					m["yours"] = yours
					if l.live() && !yours {
						othersLive++
					}
				}
				list = append(list, m)
			}
			out["leases"] = list

			var missing []int64
			for _, id := range ids {
				if !found[id] {
					missing = append(missing, id)
				}
			}
			if len(missing) > 0 {
				out["not_found"] = missing
			}

			unrestored, err := store.ListTargetChanges(ctx, explorationID, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			wanted := map[int64]bool{}
			for _, id := range ids {
				wanted[id] = true
			}
			want := normalizeLeaseHost(host)
			var changes []map[string]any
			for _, c := range unrestored {
				if (want != "" && normalizeLeaseHost(c.Target) == want) || (c.IntentID != 0 && wanted[c.IntentID]) {
					changes = append(changes, c.Summary())
				}
			}
			if len(changes) > 0 {
				out["unrestored_target_changes"] = changes
			}

			if othersLive > 0 {
				out["advice"] = "another holder has a live claim here: pick other work or stay read-only on this host"
			}
			if len(changes) > 0 {
				return notedResult("unrestored_target_changes", out)
			}
			return jsonResult(out)
		},
	}
}

func normalizeLeaseHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), ".")
}
