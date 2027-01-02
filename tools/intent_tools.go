package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func RegisterIntentTools(reg *Registry, store Store, explorationID int64) {
	reg.Register(makeStartIntent(store, explorationID))
	reg.Register(makeCompleteIntent(store, explorationID))
	reg.Register(makeCancelIntent(store, explorationID))
	reg.Register(makeReleaseIntent(store, explorationID))
}

func makeStartIntent(store Store, explorationID int64) Tool {
	minuteUnit := "minutes"
	if IntentLease == time.Minute {
		minuteUnit = "minute"
	}
	return Tool{
		Name:     "start_intent",
		Category: CategoryExploration,
		Description: "Claim an open intent for this session and mark it running. Call this when you begin working on an intent. " +
			fmt.Sprintf("The claim is exclusive for %d %s and renews whenever you pass this intent as intent_id to record_fact, report_finding or record_coverage, with the same owner if you claimed with one. ", int(IntentLease.Minutes()), minuteUnit) +
			"If you go that long without recording anything for it, call start_intent again to renew it, or the intent reopens for other sessions. " +
			"Proxy traffic to an asset the intent is anchored to also keeps a live claim alive while you are the only holder on that host, but for at most one more lease. " +
			"Fails if another session holds a live claim, so pick a different intent. " +
			"When you take over an intent whose holder's claim lapsed, the result lists the unrestored target changes you inherit with their baselines: restoring them is now your job. " +
			"Pass adopt_changes with ids from unowned_target_changes to make this claim own their restoration too. " +
			"Pass the same owner on every claim call if you use one. " +
			"Refused while the engagement is wrapping up at level hard (see request_wrapup)." + identityRequiredDesc(),
		Schema: obj(map[string]any{
			"node_id":       intp("intent node id"),
			"owner":         str(ownerArgDesc),
			"adopt_changes": arr(map[string]any{"type": "integer"}, "ids of unrestored target changes with no live owner to move under this intent"),
		}, "node_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				NodeID       json.RawMessage   `json:"node_id"`
				Owner        string            `json:"owner"`
				AdoptChanges []json.RawMessage `json:"adopt_changes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			id := pid(a.NodeID)
			if id <= 0 {
				return errResult("node_id is required"), nil
			}
			if r, refused := refuseAtHard(ctx, store, explorationID); refused {
				return r, nil
			}

			node, err := store.ExplorationNode(ctx, explorationID, id)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if node == nil {
				return errResult(fmt.Sprintf("node %d not found", id)), nil
			}
			if node.Kind != KindIntent {
				return errResult(fmt.Sprintf("node %d is a %s, not an intent", id, node.Kind)), nil
			}
			if node.State != "open" && node.State != "running" {
				return errResult(fmt.Sprintf("intent %d is %q, must be open to start", id, node.State)), nil
			}
			owner, err := ClaimOwner(ctx, a.Owner)
			if err != nil {
				return errResult(err.Error()), nil
			}

			claim, err := store.ClaimIntent(ctx, explorationID, id, owner, IntentLease)
			if err != nil {
				return errResult(err.Error()), nil
			}
			verb := "claimed"
			if claim.Renewed {
				verb = "renewed"
			}
			msg := fmt.Sprintf("intent %d is now running; %s by %s until %s",
				id, verb, OwnerLabel(claim.Owner), claim.ExpiresAt.UTC().Format(time.RFC3339))
			extra := map[string]any{}
			if reason, _ := node.Payload["reopen_reason"].(string); reason != "" {
				extra["reopen_reason"] = reason
			}
			if note, _ := node.Payload["resume_note"].(string); note != "" && !claim.Renewed {
				extra["resume_note"] = note
				for _, k := range []string{"released_by", "released_at"} {
					if v, ok := node.Payload[k]; ok {
						extra[k] = v
					}
				}
			}
			if !claim.Renewed && claim.PreviousOwner != claim.Owner {
				inheritChanges(ctx, store, explorationID, id, claim.PreviousOwner, extra)
			}
			if ids := pidList(a.AdoptChanges); len(ids) > 0 {
				adoptChanges(ctx, store, explorationID, id, owner, ids, extra)
			}
			if len(extra) == 0 {
				return textResult(msg), nil
			}
			r, err := jsonResult(extra)
			if extra["inherited_target_changes"] != nil || extra["adopted_changes"] != nil {
				r, err = notedResult("inherited_target_changes and adopted_changes", extra)
			}
			if err != nil || r.IsError {
				return r, err
			}
			return textResult(msg + "\n" + r.Content), nil
		},
	}
}

// inheritChanges lists the unrestored changes a new holder of the intent
// takes on, whether it took a lapsed claim over or claimed an open intent
// that already had changes. The claim is already taken, so a failure here is
// reported, not returned.
func inheritChanges(ctx context.Context, store Store, explorationID, intentID int64, previous string, out map[string]any) {
	live, err := store.ListTargetChanges(ctx, explorationID, true)
	if err != nil {
		out["handoff_error"] = err.Error()
		return
	}
	var mine []TargetChange
	for _, c := range live {
		if c.IntentID == intentID {
			mine = append(mine, c)
		}
	}
	if len(mine) == 0 {
		return
	}
	out["inherited_target_changes"] = handoffList(mine)
	if len(mine) > maxWarningIDs {
		out["inherited_total"] = len(mine)
	}
	from := "This intent already had"
	if previous != "" {
		from = fmt.Sprintf("You took this intent over from %s, whose claim lapsed with", OwnerLabel(previous))
	}
	out["handoff"] = fmt.Sprintf("%s %d unrestored target change(s). "+
		"Restoring them is now yours: put each resource back to its baseline (not a later change's original_fingerprint), "+
		"using the backup where one was kept, then call record_target_restore. last_observed and restore_attempts show earlier failed attempts.",
		from, len(mine))
}

// handoffList is the handoff form of at most maxWarningIDs changes.
func handoffList(changes []TargetChange) []map[string]any {
	out := make([]map[string]any, 0, min(len(changes), maxWarningIDs))
	for _, c := range changes[:min(len(changes), maxWarningIDs)] {
		out = append(out, c.Handoff())
	}
	return out
}

// changeIDList names at most maxWarningIDs changes, then how many more.
func changeIDList(ids []int64) string {
	parts := make([]string, 0, min(len(ids), maxWarningIDs)+1)
	for _, id := range ids[:min(len(ids), maxWarningIDs)] {
		parts = append(parts, fmt.Sprintf("#%d", id))
	}
	if len(ids) > maxWarningIDs {
		parts = append(parts, fmt.Sprintf("and %d more", len(ids)-maxWarningIDs))
	}
	return strings.Join(parts, ", ")
}

func adoptChanges(ctx context.Context, store Store, explorationID, intentID int64, holder string, ids []int64, out map[string]any) {
	res, err := store.AdoptTargetChanges(ctx, explorationID, intentID, holder, ids)
	if err != nil {
		out["adopt_error"] = err.Error()
		return
	}
	out["adopted_changes"] = handoffList(res.Adopted)
	if len(res.Adopted) > maxWarningIDs {
		out["adopted_total"] = len(res.Adopted)
	}
	if len(res.Refused) > 0 {
		refused := map[string]string{}
		for id, why := range res.Refused {
			refused[strconv.FormatInt(id, 10)] = why
		}
		out["not_adopted"] = refused
	}
}

func makeCompleteIntent(store Store, explorationID int64) Tool {
	return Tool{
		Name:     "complete_intent",
		Category: CategoryExploration,
		Description: "Mark a running intent as done with a result summary. " +
			"Call this when you have finished working on an intent and recorded all facts/findings. " +
			"Refused while another session holds a live claim on the intent. " +
			"An open intent you never started is claimed and completed in one step, but start_intent it before working on it so other agents skip it. " +
			"Restore the target changes you recorded for it first: closing it with changes unrestored succeeds with a warning, and they stay listed as unowned until someone restores them.",
		Schema: obj(map[string]any{
			"node_id": intp("intent node id"),
			"result":  str("brief result summary"),
			"owner":   str(ownerArgDesc),
		}, "node_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				NodeID json.RawMessage `json:"node_id"`
				Result string          `json:"result"`
				Owner  string          `json:"owner"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			id := pid(a.NodeID)
			if id <= 0 {
				return errResult("node_id is required"), nil
			}

			node, err := store.ExplorationNode(ctx, explorationID, id)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if node == nil {
				return errResult(fmt.Sprintf("node %d not found", id)), nil
			}
			if node.Kind != KindIntent {
				return errResult(fmt.Sprintf("node %d is a %s, not an intent", id, node.Kind)), nil
			}
			if node.State != "running" && node.State != "open" {
				return errResult(fmt.Sprintf("intent %d is %q, must be running or open to complete", id, node.State)), nil
			}
			neverStarted := node.State == "open"
			holder, res, ok := claimToClose(ctx, store, explorationID, node, a.Owner)
			if !ok {
				return res, nil
			}

			merge := map[string]any{"completed_by": OwnerLabel(holder)}
			clearHandoffFields(merge)
			if result := strings.TrimSpace(a.Result); result != "" {
				merge["result"] = result
			}

			if err := store.UpdateNodeFields(ctx, explorationID, id, "done", merge); err != nil {
				return errResult(err.Error()), nil
			}
			msg := fmt.Sprintf("intent %d marked done", id)
			if neverStarted {
				msg += "; it was never started, so it was claimed and completed in one step. " +
					"Call start_intent before working an intent so other agents skip it."
			}
			return textResult(msg + closedWithChangesWarning(ctx, store, explorationID, id)), nil
		},
	}
}

func makeCancelIntent(store Store, explorationID int64) Tool {
	return Tool{
		Name:     "cancel_intent",
		Category: CategoryExploration,
		Description: "Cancel an intent that is no longer needed. " +
			"Use this when an intent is redundant, no longer applicable, or was created in error. " +
			"Refused while another session holds a live claim on the intent.",
		Schema: obj(map[string]any{
			"node_id": intp("intent node id"),
			"reason":  str("why this intent is being cancelled"),
			"owner":   str(ownerArgDesc),
		}, "node_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				NodeID json.RawMessage `json:"node_id"`
				Reason string          `json:"reason"`
				Owner  string          `json:"owner"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			id := pid(a.NodeID)
			if id <= 0 {
				return errResult("node_id is required"), nil
			}

			node, err := store.ExplorationNode(ctx, explorationID, id)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if node == nil {
				return errResult(fmt.Sprintf("node %d not found", id)), nil
			}
			if node.Kind != KindIntent {
				return errResult(fmt.Sprintf("node %d is a %s, not an intent", id, node.Kind)), nil
			}
			terminalStates := map[string]bool{"done": true, "stopped": true, "deleted": true}
			if terminalStates[node.State] {
				return errResult(fmt.Sprintf("intent %d is already %q", id, node.State)), nil
			}
			holder, res, ok := claimToClose(ctx, store, explorationID, node, a.Owner)
			if !ok {
				return res, nil
			}

			merge := map[string]any{"cancelled_by": OwnerLabel(holder)}
			clearHandoffFields(merge)
			if reason := strings.TrimSpace(a.Reason); reason != "" {
				merge["cancel_reason"] = reason
			}

			if err := store.UpdateNodeFields(ctx, explorationID, id, "stopped", merge); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("intent %d cancelled", id) + closedWithChangesWarning(ctx, store, explorationID, id)), nil
		},
	}
}

// maxResumeNote caps release_intent's note, like the web UI's reopen reason.
const maxResumeNote = 2000

func makeReleaseIntent(store Store, explorationID int64) Tool {
	return Tool{
		Name:     "release_intent",
		Category: CategoryExploration,
		Description: "Hand a running intent you hold back to open, with a note for whoever claims it next. " +
			"Call this when you must stop before finishing (usage limit, context running out, the user stops you, shutdown) instead of canceling it, which ends it for good, or leaving the claim to lapse, which blocks the intent until the lease runs out and reopens it with no note. " +
			"The note should say what you did, what is left and where you stopped; the next start_intent prints it as resume_note, and graph_overview and list_changes show it until the intent is completed or canceled. " +
			"Refused unless you hold the intent's claim, with the same owner if you claimed with one; a claim of yours that lapsed counts until someone else takes the intent over. " +
			"Target changes you recorded and did not restore pass to the next claimant of the intent, which inherits them.",
		Schema: obj(map[string]any{
			"node_id": intp("intent node id"),
			"note":    str(fmt.Sprintf("resume note for the next claimant: what is done, what is left, where you stopped (at most %d characters)", maxResumeNote)),
			"owner":   str("the owner you passed to start_intent, if you claimed with one"),
		}, "node_id", "note"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				NodeID json.RawMessage `json:"node_id"`
				Note   string          `json:"note"`
				Owner  string          `json:"owner"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			id := pid(a.NodeID)
			if id <= 0 {
				return errResult("node_id is required"), nil
			}
			note := strings.TrimSpace(a.Note)
			if note == "" {
				return errResult("note is required: say what is done, what is left and where you stopped"), nil
			}
			if utf8.RuneCountInString(note) > maxResumeNote {
				return errResult(fmt.Sprintf("note is longer than %d characters", maxResumeNote)), nil
			}
			holder, err := ClaimOwner(ctx, a.Owner)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := store.ReleaseIntent(ctx, explorationID, id, holder, OwnerLabel(holder), note); err != nil {
				return errResult(err.Error()), nil
			}
			msg := fmt.Sprintf("intent %d released; it is open again and its next claimant sees your note", id)
			return textResult(msg + releasedWithChangesNote(ctx, store, explorationID, id)), nil
		},
	}
}

// releasedWithChangesNote tells the releaser which unrestored changes now
// wait, unowned, for the intent's next claimant.
func releasedWithChangesNote(ctx context.Context, store Store, explorationID, intentID int64) string {
	ids := unrestoredChangeIDs(ctx, store, explorationID, intentID)
	if len(ids) == 0 {
		return ""
	}
	return fmt.Sprintf("\nIts %d unrestored target change(s) (%s) have no live owner until the intent is claimed again; the next claimant inherits them.",
		len(ids), changeIDList(ids))
}

// closedWithChangesWarning is said once, to whoever closes an intent with
// unrestored changes. Nothing depends on it being heeded: the changes stay
// in unowned_target_changes and the report until they are restored.
func closedWithChangesWarning(ctx context.Context, store Store, explorationID, intentID int64) string {
	ids := unrestoredChangeIDs(ctx, store, explorationID, intentID)
	if len(ids) == 0 {
		return ""
	}
	return fmt.Sprintf("\nWARNING: intent %d closed with %d unrestored target change(s) (%s), which now have no live owner. "+
		"Restore each to its baseline and call record_target_restore, or start_intent another intent with adopt_changes to keep owning them. "+
		"They stay listed in unowned_target_changes until restored.",
		intentID, len(ids), changeIDList(ids))
}

// unrestoredChangeIDs lists the intent's unrestored target changes, or none
// when they cannot be read.
func unrestoredChangeIDs(ctx context.Context, store Store, explorationID, intentID int64) []int64 {
	live, err := store.ListTargetChanges(ctx, explorationID, true)
	if err != nil {
		return nil
	}
	var ids []int64
	for _, c := range live {
		if c.IntentID == intentID {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// clearHandoffFields drops the reopen reason and resume note an intent
// carries for its next worker; their history entries keep them.
func clearHandoffFields(merge map[string]any) {
	for _, k := range []string{"reopened_by", "reopen_reason", "reopened_at", "closed_at", "resume_note", "released_by", "released_at"} {
		merge[k] = nil
	}
}

func identityRequiredDesc() string {
	if !RequireIdentity {
		return ""
	}
	return " This server requires a verified X-Artex-Identity header for claims; without one, start_intent, complete_intent, cancel_intent, release_intent and ack_hint are refused."
}

// claimToClose takes the claim on an open or running intent before it is
// closed, so the caller is its holder when it closes and the ownership check
// is atomic: it fails only while another holder has a live lease, including
// one taken on an open intent since the caller last looked.
func claimToClose(ctx context.Context, store Store, explorationID int64, node *Node, owner string) (string, Result, bool) {
	holder, err := ClaimOwner(ctx, owner)
	if err != nil {
		return "", errResult(err.Error()), false
	}
	if node.State != "open" && node.State != "running" {
		return holder, Result{}, true
	}
	if _, err := store.ClaimIntent(ctx, explorationID, node.ID, holder, IntentLease); err != nil {
		return "", errResult(err.Error()), false
	}
	return holder, Result{}, true
}
