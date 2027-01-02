package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

// findingEvidenceRoles are the roles that back a finding. A capture is bound
// as one of these, and the table holds nothing else, so a binding is always
// proof or verification of the finding it names.
var findingEvidenceRoles = map[string]bool{"proof": true, "verification": true}

func makeBindFindingEvidence(es *evidence.Store, store Store, taskID int64) Tool {
	return Tool{
		Name:     "bind_finding_evidence",
		Category: CategoryEvidence,
		Description: "Bind captured command output to a finding as its proof, for sessions the recording proxy does not cover. " +
			"Run the command with capture_command_output, then call this with the finding id and the evidence_id it returned. " +
			"finding_id is the same finding id capture_command_output, bind_finding_traffic and dismiss_finding take, not the graph node id. " +
			"It records that the output was captured and bound to the finding; it does not judge whether the output shows the issue, which is yours to check. " +
			"It refuses an evidence id that is not a capture recorded in this engagement, a file that changed after capture, a capture recorded for a finding that did not merge into this one, a capture already bound to another finding, " +
			"and, for a scanner lead, a capture that started before the lead existed. " +
			"Use role proof for the capture that demonstrates the issue, or verification for a repeat. " +
			"A lead finding from scanner output proves a goal only once a proof or verification binding exists, by this tool or by bind_finding_traffic.",
		Schema: obj(map[string]any{
			"finding_id":  intp("finding id, as the other finding tools take it (not the graph node id)"),
			"evidence_id": str("evidence_id capture_command_output returned for the command whose output backs the finding"),
			"role":        enm([]string{"proof", "verification"}, "proof for the capture that demonstrates the issue (default), verification for a repeat"),
		}, "finding_id", "evidence_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				EvidenceID string          `json:"evidence_id"`
				Role       string          `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			findingID := pid(a.FindingID)
			evidenceID := strings.TrimSpace(a.EvidenceID)
			if findingID <= 0 || evidenceID == "" {
				return errResult("finding_id and evidence_id are required"), nil
			}
			role := strings.ToLower(strings.TrimSpace(a.Role))
			if role == "" {
				role = "proof"
			}
			if !findingEvidenceRoles[role] {
				return errResult(fmt.Sprintf("role %q does not back a finding: use proof for the capture that demonstrates the issue, or verification for a repeat", role)), nil
			}

			finding, err := store.TaskFinding(ctx, taskID, findingID)
			if err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			if finding == nil {
				return errResult(fmt.Sprintf("finding %d is not a finding of this engagement", findingID)), nil
			}
			if finding.NodeID == 0 {
				return errResult(fmt.Sprintf("finding %d has no graph node to record the binding on", findingID)), nil
			}
			capture, err := store.CommandCapture(ctx, taskID, evidenceID)
			if err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			if capture == nil || es == nil {
				return errResult(fmt.Sprintf("evidence %q is not output capture_command_output recorded in this engagement", evidenceID)), nil
			}
			recorded, err := es.Get(ctx, evidenceID)
			if err != nil {
				return errResult(fmt.Sprintf("evidence %s: %s", evidenceID, err.Error())), nil
			}
			// A dismissed or merged finding is refused before the capture is
			// judged: it is the finding that cannot take a binding, whatever
			// the capture was recorded for, and a merged one names the finding
			// that holds its evidence now rather than sending the operator to
			// capture again for a finding that cannot take it.
			if finding.Dismissed {
				return errResult(fmt.Sprintf("finding %d is dismissed as a false positive, so a capture bound to it would back nothing; bind the capture to the finding that stands", findingID)), nil
			}
			if finding.MergedInto != 0 {
				live, err := store.LiveFinding(ctx, taskID, findingID)
				if err != nil {
					return errResult("bind_finding_evidence failed: " + err.Error()), nil
				}
				if live == 0 {
					live = finding.MergedInto
				}
				return errResult(fmt.Sprintf("finding %d was merged into finding %d; bind the capture to finding %d, which stands for both now", findingID, live, live)), nil
			}
			if recorded.FindingID != 0 && recorded.FindingID != findingID {
				live, err := store.LiveFinding(ctx, taskID, recorded.FindingID)
				if err != nil {
					return errResult("bind_finding_evidence failed: " + err.Error()), nil
				}
				if live != findingID {
					return errResult(fmt.Sprintf("evidence %s was captured for finding %d, not finding %d; capture the reproduction for finding %d and bind that", evidenceID, recorded.FindingID, findingID, findingID)), nil
				}
			}
			boundTo, err := store.EvidenceBindingFinding(ctx, taskID, evidenceID)
			if err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			if boundTo != 0 && boundTo != findingID {
				return errResult(fmt.Sprintf("evidence %s is already bound to finding %d; a capture backs one finding, so capture the reproduction for finding %d and bind that", evidenceID, boundTo, findingID)), nil
			}
			if finding.Status == FindingStatusLead && capture.StartedAt.Before(finding.CreatedAt) {
				return errResult(fmt.Sprintf("evidence %s started at %s, before finding %d was imported at %s; a lead is proved by reproducing it after it is imported, so capture the reproduction and bind that",
					evidenceID, capture.StartedAt.UTC().Format(time.RFC3339Nano), findingID, finding.CreatedAt.UTC().Format(time.RFC3339Nano))), nil
			}

			output, err := capturedOutput(ctx, es, capture)
			if err != nil {
				return errResult(fmt.Sprintf("evidence %s: %s", evidenceID, err.Error())), nil
			}
			if strings.TrimSpace(stripANSI(output)) == "" {
				return errResult(fmt.Sprintf("evidence %s holds no output; a capture that printed nothing does not back a finding", evidenceID)), nil
			}

			existing, err := store.ListFindingEvidence(ctx, findingID)
			if err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			err = store.BindFindingEvidence(ctx, taskID, findingID, evidenceID, role, len(existing))
			var (
				boundElsewhere EvidenceAlreadyBoundError
				dismissed      FindingDismissedError
				merged         FindingMergedError
			)
			switch {
			case errors.As(err, &boundElsewhere):
				return errResult(fmt.Sprintf("evidence %s is already bound to finding %d; a capture backs one finding, so capture the reproduction for finding %d and bind that", evidenceID, boundElsewhere.FindingID, findingID)), nil
			case errors.As(err, &dismissed):
				return errResult(fmt.Sprintf("finding %d is dismissed as a false positive, so a capture bound to it would back nothing; bind the capture to the finding that stands", findingID)), nil
			case errors.As(err, &merged):
				return errResult(fmt.Sprintf("finding %d was merged into finding %d; bind the capture to finding %d, which stands for both now", findingID, merged.MergedInto, merged.MergedInto)), nil
			case err != nil:
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			msg := fmt.Sprintf("finding %d (node %d) is backed by the output of evidence %s (role %s)", findingID, finding.NodeID, evidenceID, role)
			if header, err := captureHeader(ctx, es, capture); err == nil {
				if ending := captureEnding(header, capture.Command); ending != "" {
					msg += "; " + ending
				}
			}
			if finding.Status == FindingStatusLead {
				msg += "; it came from scanner output, and prove_goal will take it now"
			}
			return textResult(msg), nil
		},
	}
}
