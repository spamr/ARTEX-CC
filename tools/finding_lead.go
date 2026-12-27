package tools

import (
	"context"
	"strings"
)

// findingLead reports whether node is a finding a scanner import created, and
// the finding id it stands for. A lead is a match nobody has reproduced, so it
// is not evidence of anything yet.
func findingLead(node *Node) (bool, int64) {
	if node == nil || node.Kind != KindFinding {
		return false, 0
	}
	if status, _ := node.Payload["status"].(string); status != FindingStatusLead {
		return false, 0
	}
	return true, payloadID(node.Payload["finding_id"])
}

// payloadID reads an id from a node payload, which decodes through JSON and so
// carries numbers as float64.
func payloadID(v any) int64 {
	if n, ok := v.(float64); ok {
		return int64(n)
	}
	return 0
}

// leadFindingBacked reports whether a lead finding has recorded evidence behind
// it and, when it has not, what is missing.
func leadFindingBacked(ctx context.Context, store Store, findingID int64) (bool, string, error) {
	if findingID <= 0 {
		return false, "the node does not name the finding it stands for", nil
	}
	backing, err := leadFindingsBacking(ctx, store, []int64{findingID})
	if err != nil {
		return false, "", err
	}
	b := backing[findingID]
	return b.backed, b.why, nil
}

// leadBacking is whether a lead finding has recorded evidence behind it, which
// route that evidence came by, and, when nothing backs it, what is missing.
type leadBacking struct {
	backed bool
	by     string
	why    string
}

// leadFindingsBacking reports, for each lead finding, whether it has at least
// one traffic binding or captured-output binding whose role is proof or
// verification. Traffic is an exchange or a raw TCP stream. A baseline or
// supporting binding does not count, since neither claims the traffic shows the
// issue, nor does an out-of-band callback in any role, since anyone who learns
// the name can call it. prove_goal and generate_report both read it, so the two
// agree on what backs a lead.
func leadFindingsBacking(ctx context.Context, store Store, findingIDs []int64) (map[int64]leadBacking, error) {
	out := make(map[int64]leadBacking, len(findingIDs))
	if len(findingIDs) == 0 {
		return out, nil
	}
	traffic, err := store.ListFindingTrafficByFinding(ctx, findingIDs)
	if err != nil {
		return nil, err
	}
	captures, err := store.ListFindingEvidenceByFinding(ctx, findingIDs)
	if err != nil {
		return nil, err
	}
	for _, id := range findingIDs {
		out[id] = evidenceBacking(captures[id], traffic[id])
	}
	return out, nil
}

// evidenceBacking reads both routes a lead can be backed by: captured command
// output bound to it, and traffic bound to it.
func evidenceBacking(captures []EvidenceBinding, bindings []TrafficBinding) leadBacking {
	byTraffic, byCapture := false, false
	for _, b := range captures {
		if findingEvidenceRoles[strings.ToLower(strings.TrimSpace(b.Role))] {
			byCapture = true
		}
	}
	for _, b := range bindings {
		switch strings.ToLower(strings.TrimSpace(b.Role)) {
		case "proof", "verification":
			byTraffic = true
		}
	}
	switch {
	case byTraffic && byCapture:
		return leadBacking{backed: true, by: "recorded traffic and a bound capture as proof or verification"}
	case byTraffic:
		return leadBacking{backed: true, by: "recorded traffic bound as proof or verification"}
	case byCapture:
		return leadBacking{backed: true, by: "a bound capture as proof or verification"}
	}
	if len(bindings) == 0 && len(captures) == 0 {
		return leadBacking{why: "neither traffic nor captured output is bound to it, and an out-of-band callback alone does not count; reproduce the match through the recording proxy, or its SOCKS5 listener when it is not HTTP, and bind that exchange or TCP stream with bind_finding_traffic using role proof or verification, or run the reproduction with capture_command_output and bind its output with bind_finding_evidence, or dismiss_finding it as a false positive"}
	}
	return leadBacking{why: "the traffic bound to it is only baseline or supporting; bind the exchange or TCP stream that demonstrates the issue with bind_finding_traffic using role proof or verification, or run the reproduction with capture_command_output and bind its output with bind_finding_evidence, or dismiss_finding it as a false positive"}
}
