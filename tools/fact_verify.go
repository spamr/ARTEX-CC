package tools

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// FactVerifiedTraffic is the fact payload key bind_fact_traffic sets to the
// recorded exchange that contains the fact's evidence quote. Only the server
// writes it: record_fact builds its payload from named fields.
const FactVerifiedTraffic = "verified_traffic_id"

// FactVerifiedEvidence is the fact payload key bind_fact_evidence sets to the
// capture_command_output evidence whose output contains the fact's evidence
// quote. Like FactVerifiedTraffic, only the server writes it.
const FactVerifiedEvidence = "verified_evidence_id"

// minEvidenceQuote is the shortest normalized evidence quote bind_fact_traffic
// accepts, so a fragment such as "200" or "admin" cannot match by chance.
const minEvidenceQuote = 12

// visibleNUL is how the store writes a NUL byte, which PostgreSQL refuses.
const visibleNUL = `\x00`

func normalizeQuote(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// findQuote reports whether text holds a fact's evidence. byNUL is set when it
// does only with each \x00 in the evidence read as a NUL byte. The text is not
// rewritten, so that no quote matches a part of \x00.
func findQuote(text, evidence string) (found, byNUL bool) {
	text, quote := normalizeQuote(text), normalizeQuote(evidence)
	if strings.Contains(text, quote) {
		return true, false
	}
	byNUL = strings.Contains(quote, visibleNUL) && strings.Contains(text, strings.ReplaceAll(quote, visibleNUL, "\x00"))
	return byNUL, byNUL
}

// unreadable is how a byte that is not text shows in a tool result. In a quote
// it matches any such byte, so it does not count toward minEvidenceQuote.
const unreadable = "\uFFFD"

func withoutUnreadable(evidence string) string {
	return normalizeQuote(strings.ReplaceAll(evidence, unreadable, ""))
}

func withoutNUL(evidence string) string {
	return strings.ReplaceAll(withoutUnreadable(evidence), visibleNUL, "")
}

var writtenOut = regexp.MustCompile(`\\x\{[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2})*\}`)

// readBack returns quote with what printableBytes wrote out as the bytes it
// stands for, in the form of exactText.
func readBack(quote string) string {
	return exactText(writtenOut.ReplaceAllStringFunc(quote, func(m string) string {
		b, _ := hex.DecodeString(strings.ReplaceAll(m[3:len(m)-1], " ", ""))
		return string(b)
	}))
}

// exactText is normalizeQuote with the case of ASCII letters only and every
// other byte kept, so that a part of a character matches no other character.
func exactText(s string) string {
	b := []byte(strings.Join(strings.Fields(s), " "))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// factVerified reports whether a fact may prove a goal: its evidence quote was
// found in a recorded exchange or in captured command output, or it is
// operator input whose summary an operator's web UI hint contains. why says
// how to verify it otherwise.
func factVerified(ctx context.Context, store Store, explorationID int64, fact *Node) (ok bool, why string, err error) {
	if id, _ := fact.Payload[FactVerifiedTraffic].(string); id != "" {
		return true, "", nil
	}
	if id, _ := fact.Payload[FactVerifiedEvidence].(string); id != "" {
		return true, "", nil
	}
	source, _ := fact.Payload["source"].(string)
	if source == "operator_input" {
		summary, _ := fact.Payload["summary"].(string)
		if want := normalizeQuote(summary); want != "" {
			hints, err := store.ListHints(ctx, explorationID)
			if err != nil {
				return false, "", err
			}
			for _, h := range hints {
				if h.Origin != OriginWebUI {
					continue
				}
				text, _ := h.Payload["text"].(string)
				// \x00 is one character here too, so that no summary matches a part of it.
				if strings.Contains(strings.ReplaceAll(normalizeQuote(text), visibleNUL, "\x00"), strings.ReplaceAll(want, visibleNUL, "\x00")) {
					return true, "", nil
				}
			}
		}
		return false, "its summary is not contained in any operator hint from the web UI", nil
	}
	return false, "bind it to the recorded exchange its evidence quotes with bind_fact_traffic, or to the capture_command_output evidence it quotes with bind_fact_evidence, or prove the goal with a finding", nil
}

// verifiedFields is the payload merge that marks fact verified under key. A
// tool_output or target_response fact that left its confidence unset is
// labeled observed: the server has now seen its quote, so the label is all
// prove_goal would still be missing.
func verifiedFields(fact *Node, key, id string) (merge map[string]any, observed bool) {
	merge = map[string]any{key: id}
	confidence, _ := fact.Payload["confidence"].(string)
	source, _ := fact.Payload["source"].(string)
	if strings.TrimSpace(confidence) == "" && (source == "tool_output" || source == "target_response") {
		merge["confidence"] = "observed"
		observed = true
	}
	return merge, observed
}

func verifiedMessage(factID int64, against string, observed bool) string {
	msg := fmt.Sprintf("fact %d verified against %s", factID, against)
	if observed {
		msg += "; its confidence was unset and is now observed"
	}
	return msg
}

func makeBindFactTraffic(store Store, explorationID int64, exchangeText func(id string) (string, error), cite citeFunc) Tool {
	return Tool{
		Name:     "bind_fact_traffic",
		Category: CategoryExploration,
		Description: "Verify a fact against captured traffic so it can prove a goal. " +
			"The server reads the exchange and checks that the fact's evidence line appears in its request or response " +
			"(case and whitespace ignored; decoded body; at least " + fmt.Sprint(minEvidenceQuote) + " characters, not counting �). " +
			"On a match the fact is marked verified, and a tool_output or target_response fact with no confidence becomes observed; " +
			"prove_goal accepts a fact only when it is verified this way or with bind_fact_evidence, " +
			"or when it is operator_input whose summary an operator hint contains. " +
			"Quote the exchange exactly in record_fact's evidence, then call this with the traffic_search id. " +
			"A raw TCP stream (tcp- id) cannot verify a fact: run the session with capture_command_output and use bind_fact_evidence, or report a finding and bind the stream to it.",
		Schema: obj(map[string]any{
			"fact_id":    intp("fact node id"),
			"traffic_id": str("exchange id from traffic_search, traffic_get or traffic_replay whose request or response contains the fact's evidence"),
		}, "fact_id", "traffic_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FactID    json.RawMessage `json:"fact_id"`
				TrafficID string          `json:"traffic_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			factID := pid(a.FactID)
			trafficID := strings.TrimSpace(a.TrafficID)
			if factID <= 0 || trafficID == "" {
				return errResult("fact_id and traffic_id are required"), nil
			}
			if strings.HasPrefix(trafficID, traffic.RawTCPIDPrefix) {
				return errResult(fmt.Sprintf("%s is a raw TCP stream, which cannot verify a fact: a service such as a shell sends back what the client typed. Run the session with capture_command_output and verify the fact with bind_fact_evidence, or report a finding and bind the stream to it with bind_finding_traffic", trafficID)), nil
			}
			node, err := findNode(ctx, store, explorationID, factID)
			if err != nil {
				return errResult("check fact_id: " + err.Error()), nil
			}
			if node == nil || node.Kind != KindFact {
				return errResult("fact_id must be a fact node"), nil
			}
			evidence, _ := node.Payload["evidence"].(string)
			tooShort := fmt.Sprintf("fact %d needs an evidence line of at least %d characters, not counting �, quoted from the exchange; record a new fact with one", factID, minEvidenceQuote)
			if strings.Contains(evidence, unreadable) {
				tooShort += `. � stands for a byte that is not text: write the byte itself as traffic_get shows it, such as \x{E9}, and it counts`
			}
			if len(withoutUnreadable(evidence)) < minEvidenceQuote {
				return errResult(tooShort), nil
			}
			text, err := exchangeText(trafficID)
			if err != nil {
				return errResult(fmt.Sprintf("traffic %q: %s", trafficID, err.Error())), nil
			}
			found, byNUL := findQuote(text, evidence)
			if !found && writtenOut.MatchString(evidence) {
				// The quote may hold characters as traffic_get writes them out.
				exact, whole := readBack(evidence), exactText(text)
				if len(strings.NewReplacer(visibleNUL, "", "\x00", "", unreadable, "").Replace(exact)) < minEvidenceQuote {
					return errResult(tooShort), nil
				}
				found = strings.Contains(whole, exact) || strings.Contains(whole, strings.ReplaceAll(exact, visibleNUL, "\x00"))
			}
			if !found {
				return errResult(fmt.Sprintf("fact %d not verified: its evidence does not appear in exchange %s (each body is searched up to its first 4 MiB)", factID, trafficID)), nil
			}
			if byNUL && len(withoutNUL(evidence)) < minEvidenceQuote {
				return errResult(tooShort), nil
			}
			merge, observed := verifiedFields(node, FactVerifiedTraffic, trafficID)
			err = cite(trafficID, func() error {
				return store.UpdateNodeFields(ctx, explorationID, factID, "", merge)
			})
			if err != nil {
				return errResult("bind_fact_traffic failed: " + err.Error()), nil
			}
			return textResult(verifiedMessage(factID, "exchange "+trafficID, observed)), nil
		},
	}
}
