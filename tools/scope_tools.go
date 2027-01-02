package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ExecEgress is the ARTEX_EXEC_EGRESS mode that confines executors' commands.
// serve sets it before any tool runs.
var ExecEgress string

// execEgressNotes tell an agent what a target being in scope does not say:
// whether its commands can connect to it.
var execEgressNotes = map[string]string{
	"proxy": "Commands ARTEX runs (a chat agent's Bash, capture_command_output) reach this target only through the recording proxy, since ARTEX_EXEC_EGRESS=proxy rejects every direct connection. " + rejectedNote,
	"scope": "Commands ARTEX runs (a chat agent's Bash, capture_command_output) connect directly only to in-scope IPs and CIDRs and to the addresses in-scope domain names themselves resolve to. " +
		"Any other subdomain is reached only through the recording proxy until its address or range is in scope. " + rejectedNote,
}

const rejectedNote = "A rejected connection (host unreachable, permission denied, filtered or host down in nmap) is not a closed port: the target was never reached, so do not record it as clean."

func RegisterScopeTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeRecordCoverage(reg, store, taskID, explorationID))
	reg.Register(makeCheckScope(store, taskID))
}

func makeCheckScope(store Store, taskID int64) Tool {
	return Tool{
		Name:        "check_scope",
		Category:    CategoryAssets,
		Description: "Check whether a target (domain, IP, or URL) is within the engagement's scope rules.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"target": str("domain, IP address, or URL to check"),
		}, "target"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Target) == "" {
				return errResult("target is required"), nil
			}
			ok, reason, rule, err := store.IsInScope(ctx, taskID, a.Target)
			if err != nil {
				return errResult("scope check failed: " + err.Error()), nil
			}
			out := map[string]any{
				"in_scope":      ok,
				"reason":        reason,
				"matching_rule": rule,
			}
			if note := execEgressNotes[ExecEgress]; ok && note != "" {
				out["egress_note"] = note
			}
			return jsonResult(out)
		},
	}
}

// minDiscoveryEntries is the smallest wordlist run that counts toward a
// discovery checklist, so a handful of guessed paths cannot close a route space.
const minDiscoveryEntries = 50

type discoveryChecklist struct {
	Wordlist         string   `json:"wordlist"`
	EntriesTested    int      `json:"entries_tested"`
	NestedPaths      []string `json:"nested_paths"`
	ParametersTested []string `json:"parameters_tested"`
	MethodsTested    []string `json:"methods_tested"`
	StaticReviewed   []string `json:"static_reviewed"`
}

func (c discoveryChecklist) Missing() []string {
	var missing []string
	if strings.TrimSpace(c.Wordlist) == "" || c.EntriesTested < minDiscoveryEntries {
		missing = append(missing, fmt.Sprintf("wordlist and entries_tested of at least %d (a real wordlist run, such as /opt/wordlists/common.txt)", minDiscoveryEntries))
	}
	if len(nonBlank(c.NestedPaths)) == 0 {
		missing = append(missing, "nested_paths (discovery below the routes found)")
	}
	if len(nonBlank(c.ParametersTested)) == 0 {
		missing = append(missing, "parameters_tested (parameter discovery)")
	}
	if len(nonBlank(c.MethodsTested)) == 0 {
		missing = append(missing, "methods_tested (HTTP method matrix)")
	}
	if len(nonBlank(c.StaticReviewed)) == 0 {
		missing = append(missing, "static_reviewed (static docs and JavaScript reviewed for routes)")
	}
	return missing
}

func nonBlank(items []string) []string {
	var out []string
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// isDiscoveryRiskArea reports whether a coverage risk area is content or route
// discovery, where no_issue_found or ruled_out claims the route space explored.
func isDiscoveryRiskArea(riskArea string) bool {
	r := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(riskArea)))
	switch r {
	case "routes", "endpoints", "api_routes", "directories", "forced_browsing":
		return true
	}
	for _, k := range []string{"content_discovery", "route_discovery", "endpoint_discovery", "surface_discovery", "directory_discovery",
		"path_discovery", "api_discovery", "route_enumeration", "endpoint_enumeration", "directory_enumeration", "directory_bruteforce", "dir_bruteforce", "path_bruteforce"} {
		if strings.Contains(r, k) {
			return true
		}
	}
	return false
}

var discoveryChecklistGuide = fmt.Sprintf("a wordlist run of at least %d entries (wordlist, entries_tested), nested_paths below the routes found, "+
	"parameters_tested, methods_tested (the HTTP method matrix) and static_reviewed (docs and JavaScript read for routes)", minDiscoveryEntries)

const discoveryFallback = "Until those are done, record needs_follow_up, or not_applicable with a reason when discovery is out of scope or not permitted."

const (
	evidenceFileID     = `ev[0-9a-f]{16}`
	evidenceExchangeID = `(?:tcp-\d{12,}|\d{9,})-\d{4}`
)

var (
	// evidenceIDsOnly matches evidence that holds ids and the words that label
	// them, and nothing else.
	evidenceIDsOnly = regexp.MustCompile(`(?i)^(?:(?:fact|finding|intent|node|exchange|stream|capture|id)s?|traffic|evidence|and|` +
		evidenceFileID + `|(?:tcp-)?\d+-\d+|\d+|[\s,;:=#&+()_-])+\.?$`)
	evidenceIDToken = regexp.MustCompile(`(?i)(fact|finding|intent|node|exchange|stream|traffic|capture|evidence)|(` +
		evidenceFileID + `)|((?:tcp-)?\d+-\d+)|(\d+)`)
	// evidenceInProse leaves out "fact: 12", since "finding: 3 hosts" reads alike.
	evidenceInProse = regexp.MustCompile(`(?i)\b(?:(` + evidenceFileID + `)|(` + evidenceExchangeID + `)|` +
		`(fact|finding|intent)s?(?:[ _-]?ids?[ :=]*|[ :=-]?)#?(\d+))\b`)
)

// evidenceRef is a record that coverage evidence names. kind is a node kind,
// "traffic", "evidence", or empty for a number without a label.
type evidenceRef struct{ kind, id string }

func (r evidenceRef) String() string { return strings.TrimSpace(r.kind + " " + r.id) }

// evidenceRefs returns what evidence names, and whether it holds nothing else.
func evidenceRefs(evidence string) (refs []evidenceRef, only bool) {
	evidence = strings.TrimSpace(evidence)
	if evidenceIDsOnly.MatchString(evidence) {
		kind := ""
		for _, m := range evidenceIDToken.FindAllStringSubmatch(evidence, -1) {
			switch {
			case m[1] != "":
				switch kind = strings.ToLower(m[1]); kind {
				case "exchange", "stream":
					kind = "traffic"
				case "node", "capture", "evidence":
					kind = ""
				}
			case m[2] != "":
				refs = append(refs, evidenceRef{"evidence", m[2]})
			case m[3] != "":
				refs = append(refs, evidenceRef{"traffic", m[3]})
			default:
				refs = append(refs, evidenceRef{kind, m[4]})
			}
		}
		return refs, len(refs) > 0
	}
	for _, m := range evidenceInProse.FindAllStringSubmatch(evidence, -1) {
		switch {
		case m[1] != "":
			refs = append(refs, evidenceRef{"evidence", m[1]})
		case m[2] != "":
			refs = append(refs, evidenceRef{"traffic", m[2]})
		default:
			refs = append(refs, evidenceRef{strings.ToLower(m[3]), m[4]})
		}
	}
	return refs, false
}

// recorded reports whether the engagement has what r names. Traffic is not kept
// per engagement, so an exchange only has to be in the recorded traffic.
func (r evidenceRef) recorded(ctx context.Context, reg *Registry, store Store, taskID, explorationID int64) (bool, error) {
	switch r.kind {
	case "traffic":
		return reg.trafficExists(r.id)
	case "evidence":
		id := strings.ToLower(r.id)
		c, err := store.CommandCapture(ctx, taskID, id)
		if c != nil || err != nil || reg.evidenceSaved == nil {
			return c != nil, err
		}
		return reg.evidenceSaved(ctx, id)
	}
	id, err := strconv.ParseInt(r.id, 10, 64)
	if err != nil {
		return false, nil //nolint:nilerr // no record has an id that long
	}
	node, err := findNode(ctx, store, explorationID, id)
	if err != nil {
		return false, err
	}
	if node != nil && (node.Kind == r.kind || r.kind == "" && (node.Kind == KindFact || node.Kind == KindIntent || node.Kind == KindFinding)) {
		return true, nil
	}
	if r.kind == "" || r.kind == KindFinding {
		return store.FindingExists(ctx, taskID, id)
	}
	return false, nil
}

func makeRecordCoverage(reg *Registry, store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "record_coverage",
		Category: CategoryAssets,
		Description: "Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), " +
			"including negative results, so an absent finding is never read as a clean target. " +
			"Content and route discovery (risk_area content_discovery, route_discovery, endpoint_discovery and the like) counts as explored " +
			"only after real discovery: recording it no_issue_found or ruled_out needs discovery_checklist with " + discoveryChecklistGuide + ". " +
			"ffuf wordlists (common.txt, api.txt, params.txt, subdomains.txt) are in /opt/wordlists in the Docker image and /usr/share/artex-cc/wordlists from the .deb. " +
			"A 404 on a few guessed paths is not exhaustive. " + discoveryFallback + " " +
			"If every path answers the same JSON or 404, the host may be a catch-all or a secondary virtual host: find the main host before recording.",
		Schema: obj(map[string]any{
			"surface":   str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area": str("risk class, e.g. sqli, xss, idor, content_discovery"),
			"outcome":   enm([]string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}, "result for this surface and risk class"),
			"evidence":  str(`required for no_issue_found: what shows the test, named as "fact 12", "finding 3", "intent 7", by its traffic id or by the evidence id capture_command_output or save_evidence returned. Ids alone are refused when none of them is recorded in this engagement; anything else is stored, with a note naming ids that were not found and saying when nothing recorded backs it`),
			"reason":    str("required for ruled_out and not_applicable: why"),
			"discovery_checklist": obj(map[string]any{
				"wordlist":          str("wordlist run against the surface, e.g. /opt/wordlists/common.txt"),
				"entries_tested":    intp(fmt.Sprintf("entries of that wordlist sent, at least %d", minDiscoveryEntries)),
				"nested_paths":      arr(map[string]any{"type": "string"}, "paths fuzzed below routes found, e.g. /api/v1/FUZZ"),
				"parameters_tested": arr(map[string]any{"type": "string"}, "parameter names tried or discovered"),
				"methods_tested":    arr(map[string]any{"type": "string"}, "HTTP methods tried on the routes found, e.g. GET, POST, PUT, DELETE, OPTIONS"),
				"static_reviewed":   arr(map[string]any{"type": "string"}, "docs, JavaScript bundles, robots.txt, sitemaps or API specs read for routes"),
			}),
			"intent_id": intp("the intent you are working; renews your claim on it"),
			"owner":     str(renewOwnerArgDesc),
		}, "surface", "risk_area", "outcome"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("record_coverage requires a task context"), nil
			}
			var a struct {
				CoverageEntry
				Owner     string              `json:"owner"`
				Checklist *discoveryChecklist `json:"discovery_checklist"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			e := a.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			if isDiscoveryRiskArea(e.RiskArea) && (e.Outcome == "no_issue_found" || e.Outcome == "ruled_out") {
				if a.Checklist == nil {
					return errResult("recording " + e.RiskArea + " as " + e.Outcome + " says the route space is explored, which needs discovery_checklist: " +
						discoveryChecklistGuide + ". " + discoveryFallback), nil
				}
				if missing := a.Checklist.Missing(); len(missing) > 0 {
					return errResult("discovery_checklist incomplete, missing: " + strings.Join(missing, "; ") + ". " + discoveryFallback), nil
				}
			}
			refs, only := evidenceRefs(e.Evidence)
			var missing []string
			backed, unchecked := false, false
			for _, ref := range refs {
				if ref.kind == "traffic" && reg.trafficExists == nil {
					unchecked = true
					continue
				}
				found, err := ref.recorded(ctx, reg, store, taskID, explorationID)
				if err != nil {
					return errResult("check evidence: " + err.Error()), nil
				}
				if found {
					backed = true
				} else {
					missing = append(missing, ref.String())
				}
			}
			result := "recorded"
			if len(missing) > 0 {
				notFound := "evidence names " + strings.Join(missing, ", ") + ", not found among this engagement's facts, findings, intents and saved evidence or in the recorded traffic"
				if only && !backed && !unchecked {
					return errResult(notFound + "; name one that is recorded, or describe the test"), nil
				}
				result += "; the " + notFound
			}
			if unchecked {
				result += "; the traffic id in the evidence was not checked, since this server runs without the recording proxy"
			} else if !backed && strings.TrimSpace(e.Evidence) != "" {
				result += `; the evidence names no recorded fact, finding, intent, exchange or evidence file, so nothing recorded backs this entry. Record it again with one, such as "fact 12", to back it`
			}
			if err := store.RecordCoverage(ctx, taskID, e); err != nil {
				return errResult(err.Error()), nil
			}
			renewHeldIntents(ctx, store, explorationID, a.Owner, []int64{e.IntentID})
			return textResult(result), nil
		},
	}
}
