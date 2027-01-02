package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func RegisterFindingTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeReportFinding(store, taskID, explorationID))
	reg.Register(makeListFindings(store, explorationID))
	reg.Register(makeMergeFindings(store, taskID))
	reg.Register(makeDismissFinding(store, taskID))
}

func makeReportFinding(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "report_finding",
		Category: CategoryFindings,
		Description: "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs. " +
			"Report only an issue you reproduced, not a bare scanner match or version banner. Quote evidence exactly as recorded, never paraphrased, " +
			"and never invent traffic ids, quotes, versions or output. " +
			"Pass the current intent_id when in a task context; it also renews your claim on that intent (pass owner too if you claimed with one). " +
			"After reporting, the coordinator sees this in graph_overview and can use it as evidence for prove_goal.\n" +
			"Before reporting, especially when other agents work the same engagement, call list_findings (or list_changes) and check for " +
			"an existing finding with the same vulnclass on the same asset; if it is the same issue, add to it instead of filing a new one. " +
			"Pass asset_ids so duplicates can be detected. If the response has possible_duplicates, compare them and call merge_findings for " +
			"any that are the same issue rather than leaving both.\n" +
			"Say where the issue is: method and path of the vulnerable request as sent (ids in the path are folded to {id} for you), parameter (the one input, " +
			"header or cookie that carries it) and, on a GraphQL or RPC endpoint, operation. File one finding per vulnerable parameter, and use a vulnclass " +
			"that names the specific weakness (stored-xss, jwt-none-alg, cookie-missing-httponly) rather than a broad class. With asset_ids, method and path set, " +
			"a finding whose vulnclass, asset_ids, method, path, parameter and operation all equal a live finding's is not recorded: the response has duplicate_of " +
			"with that finding's id and node_id instead of finding_id, what matched (matched_on) and the existing finding's name, summary and evidence. " +
			"If it is the same issue, build on that finding. If it is a different one, report again with distinct: true.",
		Schema: obj(map[string]any{
			"vulnclass": str("vulnerability class"),
			"name":      str("vulnerability name"),
			"severity":  enm([]string{"critical", "high", "medium", "low"}, "severity level"),
			"summary":   str("finding summary"),
			"intent_id": intp("the current task's intent id"),
			"asset_ids": arr(map[string]any{"type": "integer"}, "affected asset ids"),
			"evidence":  str("evidence/PoC text"),
			"owner":     str(renewOwnerArgDesc),
			"method":    str("HTTP method of the vulnerable request: an HTTP method token such as GET or POST, up to 32 characters"),
			"path":      str("path of the vulnerable request as sent, e.g. /api/users/12; a full URL is reduced to its path, which is lowercased, and numeric, UUID, hex (16+ characters) and digit-bearing token (24+ characters) segments count as {id}, as do placeholders such as {id} in a traffic_patterns url_template"),
			"parameter": str("the one input the issue is in: a query or body parameter, header or cookie name, e.g. q, id, Authorization"),
			"operation": str("GraphQL operation or field, or RPC method, when one endpoint serves several, e.g. user"),
			"distinct":  map[string]any{"type": "boolean", "description": "record even though a live finding has the same vulnclass, asset_ids and endpoint (only after a duplicate_of response, for a different issue)"},
		}, "vulnclass", "severity", "summary"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				VulnClass string            `json:"vulnclass"`
				Name      string            `json:"name"`
				Severity  string            `json:"severity"`
				Summary   string            `json:"summary"`
				Evidence  string            `json:"evidence"`
				IntentID  json.RawMessage   `json:"intent_id"`
				AssetIDs  []json.RawMessage `json:"asset_ids"`
				Owner     string            `json:"owner"`
				Distinct  bool              `json:"distinct"`
				FindingLocation
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.VulnClass) == "" {
				return errResult("vulnclass is required"), nil
			}
			if err := validateTextLen("vulnclass", a.VulnClass); err != nil {
				return errResult(err.Error()), nil
			}
			sev, ok := NormalizeSeverity(a.Severity)
			if !ok {
				return errResult(fmt.Sprintf("severity %q is not valid (use critical/high/medium/low)", a.Severity)), nil
			}
			a.Severity = sev
			if strings.TrimSpace(a.Summary) == "" {
				return errResult("summary is required"), nil
			}
			if err := validateTextLen("summary", a.Summary); err != nil {
				return errResult(err.Error()), nil
			}
			if err := validateTextLen("evidence", a.Evidence); err != nil {
				return errResult(err.Error()), nil
			}
			for _, f := range [][2]string{{"method", a.Method}, {"path", a.Path}, {"parameter", a.Parameter}, {"operation", a.Operation}} {
				if err := validateTextLen(f[0], f[1]); err != nil {
					return errResult(err.Error()), nil
				}
			}
			loc := a.Normalized()
			if loc.Method != "" && !httpMethod.MatchString(loc.Method) {
				return errResult("method must be an HTTP method such as GET or POST: at most 32 letters, digits or !#$%&'*+-.^_`|~"), nil
			}

			if id := pid(a.IntentID); id > 0 {
				node, err := findNode(ctx, store, explorationID, id)
				if err != nil {
					return errResult("check intent_id: " + err.Error()), nil
				}
				if node == nil || node.Kind != KindIntent {
					return errResult("intent_id must be an intent of this task"), nil
				}
			}

			input := FindingInput{
				TaskID:        taskID,
				ExplorationID: explorationID,
				IntentID:      pid(a.IntentID),
				VulnClass:     a.VulnClass,
				Name:          a.Name,
				Severity:      a.Severity,
				Summary:       a.Summary,
				Evidence:      a.Evidence,
				AssetIDs:      pidList(a.AssetIDs),
				Location:      loc,
			}
			if !a.Distinct {
				input.Fingerprint = FindingFingerprint(input.VulnClass, input.AssetIDs, input.Location)
			}

			dupes, _ := store.FindPotentialDuplicates(ctx, explorationID, input.VulnClass, input.Severity, input.AssetIDs)

			findingID, nodeID, err := store.AddFinding(ctx, input)
			var dup *DuplicateFindingError
			if errors.As(err, &dup) {
				renewHeldIntents(ctx, store, explorationID, a.Owner, []int64{input.IntentID})
				assets := slices.Compact(slices.Sorted(slices.Values(input.AssetIDs)))
				return jsonResult(map[string]any{
					"duplicate_of": dup.Existing.ID,
					"node_id":      dup.Existing.NodeID,
					"matched_on": map[string]any{
						"vulnclass": fingerprintVulnClass(input.VulnClass), "asset_ids": assets, "method": input.Location.Method,
						"path": input.Location.Path, "parameter": input.Location.Parameter, "operation": input.Location.Operation,
					},
					"existing": map[string]any{
						"id": dup.Existing.ID, "node_id": dup.Existing.NodeID, "vulnclass": dup.Existing.VulnClass,
						"name": dup.Name, "severity": dup.Existing.Severity, "summary": dup.Existing.Summary,
						"status": dup.Existing.Status, "evidence_excerpt": dup.Evidence,
					},
					"duplicate_note": fmt.Sprintf("Not recorded: finding %d has the same vulnclass, asset_ids and endpoint (matched_on). "+
						"If it is the same issue, build on it: use node_id %d as evidence_id for prove_goal, and bind_finding_traffic where the traffic tools are registered. "+
						"If its summary and evidence show a different issue, call report_finding again with distinct: true.", dup.Existing.ID, dup.Existing.NodeID),
				})
			}
			if err != nil {
				return errResult(err.Error()), nil
			}
			renewHeldIntents(ctx, store, explorationID, a.Owner, []int64{input.IntentID})

			resp := map[string]any{"finding_id": findingID, "node_id": nodeID}
			if len(dupes) > 0 {
				resp["possible_duplicates"] = dupes
				resp["duplicate_note"] = fmt.Sprintf("Open findings that may be the same issue: same vulnclass, or same severity on an overlapping asset. "+
					"If one is the same issue, call merge_findings with finding_ids including %d and primary_id set to the best-evidenced one; "+
					"if they are distinct issues, leave them.", findingID)
				for _, d := range dupes {
					if d.SupersededByReopen != 0 {
						resp["duplicate_note"] = resp["duplicate_note"].(string) +
							" A match with superseded_by_reopen came from an intent the user reopened for a redo; pass the new finding as primary_id."
						break
					}
				}
			}
			return jsonResult(resp)
		},
	}
}

func makeListFindings(store Store, explorationID int64) Tool {
	return Tool{
		Name:        "list_findings",
		Category:    CategoryFindings,
		Description: "List the confirmed findings of this task (compact: id+vulnclass+severity+summary+location+state+status+traffic_count+evidence_count+oob_count, how many exchanges or streams, captures and out-of-band callbacks are bound to it; location is the method, path, parameter and operation it was reported with, if any).",
		ReadOnly:    true,
		Schema:      obj(map[string]any{}),
		Run: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			findings, err := store.ListFindings(ctx, explorationID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(findings))
			for _, f := range findings {
				m := map[string]any{
					"id":      f.ID,
					"summary": f.Summary,
				}
				if f.VulnClass != "" {
					m["vulnclass"] = f.VulnClass
				}
				if f.Severity != "" {
					m["severity"] = f.Severity
				}
				if f.Location != (FindingLocation{}) {
					m["location"] = f.Location
				}
				if f.State != "" {
					m["state"] = f.State
				}
				if f.Status != "" {
					m["status"] = f.Status
				}
				if f.Dismissed {
					m["dismissed"] = true
					m["dismiss_reason"] = f.DismissReason
				}
				if f.MergedInto > 0 {
					m["merged_into"] = f.MergedInto
				}
				if tc, err := store.FindingTrafficCount(ctx, f.ID); err == nil && tc > 0 {
					m["traffic_count"] = tc
				}
				if ec, err := store.FindingEvidenceCount(ctx, f.ID); err == nil && ec > 0 {
					m["evidence_count"] = ec
				}
				if oc, err := store.FindingOOBCount(ctx, f.ID); err == nil && oc > 0 {
					m["oob_count"] = oc
				}
				out = append(out, m)
			}
			return jsonResult(out)
		},
	}
}

// citeFunc is traffic.Cite: it runs record while the exchange or TCP stream
// cannot be deleted.
type citeFunc func(id string, record func() error) error

var errStreamNoAnswer = errors.New("holds no bytes from the target, so it demonstrates nothing; bind it as baseline or supporting, or bind the stream the target answered in")

func makeBindFindingTraffic(store Store, taskID int64, cite citeFunc, stream func(id string) (*traffic.RawTCPStream, error)) Tool {
	return Tool{
		Name:     "bind_finding_traffic",
		Category: CategoryFindings,
		Description: "Link a traffic exchange (snapshot) or a raw TCP stream to a finding as evidence. " +
			"Use traffic_search to find the snapshot_id, read it with traffic_get, then bind it here with a role describing how it supports the finding: " +
			"proof for the exchange that demonstrates the issue, verification for a repeat of it, baseline for the normal behavior it differs from, supporting for context. " +
			"An id that was never recorded is refused, and so is a stream the target sent nothing in as proof or verification, but whether the traffic shows the issue is for you to check. " +
			"Binding the same id again replaces its role and note. That is refused when it would take away the last proof or verification of a scanner lead that alone proves a met goal: bind other proof first, or dismiss_finding a false positive.",
		Schema: obj(map[string]any{
			"finding_id":  intp("finding id"),
			"snapshot_id": str("exchange or TCP stream id from traffic_search or traffic_get, or the exchange_id of a traffic_replay"),
			"role":        enm([]string{"baseline", "proof", "verification", "supporting"}, "how this traffic supports the finding (default: supporting)"),
			"note":        str("optional note about this traffic evidence"),
		}, "finding_id", "snapshot_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				SnapshotID string          `json:"snapshot_id"`
				Role       string          `json:"role"`
				Note       string          `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return errResult("finding_id is required"), nil
			}
			snapshotID := strings.TrimSpace(a.SnapshotID)
			if snapshotID == "" {
				return errResult("snapshot_id is required"), nil
			}
			role := strings.ToLower(strings.TrimSpace(a.Role))
			if role == "" {
				role = "supporting"
			}
			validRoles := map[string]bool{"baseline": true, "proof": true, "verification": true, "supporting": true}
			if !validRoles[role] {
				return errResult(fmt.Sprintf("role %q is not valid (use baseline/proof/verification/supporting)", a.Role)), nil
			}
			truncated := false
			err := cite(snapshotID, func() error {
				s, err := stream(snapshotID)
				if err != nil {
					return err
				}
				if s != nil {
					if len(s.S2CPreview) == 0 && (role == "proof" || role == "verification") {
						return errStreamNoAnswer
					}
					truncated = s.Truncated
				}
				existing, err := store.ListFindingTraffic(ctx, findingID)
				if err != nil {
					return err
				}
				return store.BindFindingTraffic(ctx, taskID, findingID, snapshotID, role, a.Note, len(existing))
			})
			if errors.Is(err, traffic.ErrNotRecorded) {
				return errResult(fmt.Sprintf("snapshot %q not found in captured traffic; use traffic_search to find a valid id", snapshotID)), nil
			}
			if errors.Is(err, errStreamNoAnswer) {
				return errResult(fmt.Sprintf("TCP stream %s %s", snapshotID, err)), nil
			}
			if err != nil {
				return errResult(err.Error()), nil
			}
			msg := fmt.Sprintf("traffic %s bound to finding %d as %s", snapshotID, findingID, role)
			if truncated {
				msg += "; the stream is truncated, so check that the part recorded shows what you cite it for"
			}
			return textResult(msg), nil
		},
	}
}

func makeMergeFindings(store Store, taskID int64) Tool {
	return Tool{
		Name:     "merge_findings",
		Category: CategoryFindings,
		Description: "Merge two or more findings into a single primary finding. " +
			"Evidence, bound traffic, bound callbacks, bound captures and assets from secondary findings are folded into the primary: " +
			"traffic and callback bindings are copied and capture bindings move, since one capture backs one finding. " +
			"A merge into a scanner lead is refused if any secondary not marked superseded_by_reopen holds a capture that started before the lead was imported; use that finding as primary_id instead. " +
			"So is one that would leave a met goal resting on a scanner lead with nothing bound as proof or verification. A secondary marked superseded_by_reopen keeps its captures and gives the primary none of its goal proofs; its traffic is copied as supporting at most, and not at all to a scanner lead, even what was bound after the reopen. " +
			"A merge into a finding marked superseded_by_reopen is refused while another of finding_ids can prove a goal; use that one as primary_id instead. " +
			"Secondary findings are marked as duplicates with a pointer to the primary. " +
			"If primary_id was already merged, the merge goes to the live finding it now points to: " +
			"the result's id is that finding and requested_primary_id is the one you passed. " +
			"Secondaries that are already merged or dismissed are left alone and listed in skipped with a reason. " +
			"superseded lists the merged findings marked superseded_by_reopen, and reopened_goals the goals the merge reopened.",
		Schema: obj(map[string]any{
			"finding_ids": arr(map[string]any{"type": "integer"}, "all finding ids to merge (must include primary_id)"),
			"primary_id":  intp("the finding to keep as the merged result"),
		}, "finding_ids", "primary_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingIDs []json.RawMessage `json:"finding_ids"`
				PrimaryID  json.RawMessage   `json:"primary_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			primaryID := pid(a.PrimaryID)
			if primaryID <= 0 {
				return errResult("primary_id is required"), nil
			}
			ids := pidList(a.FindingIDs)
			if len(ids) < 2 {
				return errResult("finding_ids must contain at least two findings"), nil
			}
			hasPrimary := false
			var secondaryIDs []int64
			for _, id := range ids {
				if id == primaryID {
					hasPrimary = true
				} else {
					secondaryIDs = append(secondaryIDs, id)
				}
			}
			if !hasPrimary {
				return errResult("finding_ids must include primary_id"), nil
			}
			if len(secondaryIDs) == 0 {
				return errResult("finding_ids must contain at least one secondary finding"), nil
			}

			merged, err := store.MergeFindings(ctx, taskID, primaryID, secondaryIDs)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(merged)
		},
	}
}

func makeDismissFinding(store Store, taskID int64) Tool {
	return Tool{
		Name:     "dismiss_finding",
		Category: CategoryFindings,
		Description: "Mark a finding as dismissed (false positive). " +
			"Dismissed findings are excluded from generate_report output, and goals they alone proved reopen. " +
			"Do not dismiss a duplicate of another finding: use merge_findings so its evidence and goal proofs move to the kept finding.",
		Schema: obj(map[string]any{
			"finding_id": intp("the finding to dismiss"),
			"reason":     str("why this finding is a false positive"),
		}, "finding_id", "reason"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
				Reason    string          `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return errResult("finding_id is required"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return errResult("reason is required"), nil
			}
			if err := store.DismissFinding(ctx, taskID, findingID, reason); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("finding %d dismissed: %s", findingID, reason)), nil
		},
	}
}

var vulnClassAliases = map[string]string{
	"insecuredirectobjectreference":  "idor",
	"insecuredirectobjectreferences": "idor",
	"brokenobjectlevelauthorization": "idor",
	"bola":                           "idor",
	"sqlinjection":                   "sqli",
	"crosssitescripting":             "xss",
	"crosssiterequestforgery":        "csrf",
	"serversiderequestforgery":       "ssrf",
	"remotecodeexecution":            "rce",
	"localfileinclusion":             "lfi",
	"xmlexternalentity":              "xxe",
	"xmlexternalentities":            "xxe",
	"servertemplateinjection":        "ssti",
	"serversidetemplateinjection":    "ssti",
}

// NormalizeVulnClass maps spelling variants of a vulnerability class to one
// key: case, spaces, punctuation and parenthesized parts are ignored and
// common long forms map to their acronym, so "IDOR" and "Insecure Direct
// Object Reference (IDOR)" match.
func NormalizeVulnClass(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range strings.ToLower(s) {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0 && ((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')):
			b.WriteRune(r)
		}
	}
	key := b.String()
	if alias, ok := vulnClassAliases[key]; ok {
		return alias
	}
	return key
}
