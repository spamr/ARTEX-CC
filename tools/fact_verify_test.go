package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type factVerifyStore struct {
	*explorationMockStore
	hints   []Hint
	updated map[string]any
}

func (m *factVerifyStore) ListHints(_ context.Context, _ int64) ([]Hint, error) {
	return m.hints, nil
}

func (m *factVerifyStore) UpdateNodeFields(_ context.Context, _, _ int64, _ string, merge map[string]any) error {
	m.updated = merge
	return nil
}

func proveFact(t *testing.T, ms *factVerifyStore, payload map[string]any) Result {
	t.Helper()
	ms.nodeMap[1] = &Node{ID: 1, Kind: KindGoal, State: "open"}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFact, State: "confirmed", Payload: payload}
	reg := NewRegistry()
	RegisterExplorationTools(reg, ms, 1)
	tool, _ := reg.Lookup("prove_goal")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"goal_id":1,"evidence_id":2}`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestProveGoalRequiresVerifiedFact(t *testing.T) {
	t.Parallel()
	hint := func(origin, text string) Hint {
		return Hint{Node: Node{Kind: KindHint, Origin: origin, Payload: map[string]any{"text": text}}}
	}
	for _, c := range []struct {
		name    string
		payload map[string]any
		hints   []Hint
		ok      bool
	}{
		{"observed, unverified tool output", map[string]any{"confidence": "observed", "source": "tool_output", "evidence": "uid=0(root)"}, nil, false},
		{"observed, unverified target response", map[string]any{"confidence": "observed", "source": "target_response"}, nil, false},
		{"verified against traffic", map[string]any{"confidence": "observed", "source": "target_response", FactVerifiedTraffic: "ex-1"}, nil, true},
		{"verified against command output", map[string]any{"confidence": "observed", "source": "tool_output", FactVerifiedEvidence: "ev1"}, nil, true},
		{"operator input in a web UI hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "Admin  password is Winter2026"},
			[]Hint{hint(OriginWebUI, "FYI: the admin password is winter2026, use it")}, true},
		{"operator input only in an agent hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "admin password is winter2026"},
			[]Hint{hint(OriginAgent, "admin password is winter2026")}, false},
		{"operator input with a NUL byte", map[string]any{"confidence": "observed", "source": "operator_input", "summary": `file a\x00.png is open`},
			[]Hint{hint(OriginWebUI, `the file a\x00.png is open to all`)}, true},
		{"operator input matching a part of a NUL byte", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "0 admin accounts"},
			[]Hint{hint(OriginWebUI, `\x00 admin accounts are in scope`)}, false},
		{"operator input not in the hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "domain admin obtained"},
			[]Hint{hint(OriginWebUI, "the maintenance window is at 02:00")}, false},
	} {
		ms := &factVerifyStore{explorationMockStore: newExplorationMockStore(), hints: c.hints}
		r := proveFact(t, ms, c.payload)
		if r.IsError == c.ok {
			t.Errorf("%s: IsError = %v, content %q", c.name, r.IsError, r.Content)
		}
		if !c.ok && !strings.Contains(r.Content, "unverified") {
			t.Errorf("%s: want an unverified refusal, got %q", c.name, r.Content)
		}
	}
}

func TestFindQuote(t *testing.T) {
	t.Parallel()
	const response = "opened passwd\x00.png and \x00 admin users found"
	const written = `opened passwd\x00.png and \x00 admin users found`
	for _, c := range []struct {
		text, evidence string
		found, byNUL   bool
	}{
		{response, `Passwd\x00.png  and`, true, true},
		{response, `\x00 admin users found`, true, true},
		{response, `opened passwd\x00`, true, true},
		{response, "admin users found", true, false},
		{response, "0 admin users found", false, false},
		{response, "00 admin users found", false, false},
		{response, "x00 admin users found", false, false},
		{response, `opened passwd\`, false, false},
		{response, `opened passwd\x`, false, false},
		{response, `opened passwd\x0`, false, false},
		{response, `0.png and \x00 admin`, false, false},
		{response, `passwd\x00.png and \x0`, false, false},
		{response, "passwd.png", false, false},
		{response, `passwd\x00\x00.png`, false, false},
		{response, `passwd\\x00.png`, false, false},
		{written, `passwd\x00.png and`, true, false},
		{written, "0 admin users found", true, false},
		{written, `opened passwd\`, true, false},
		{written, "passwd.png", false, false},
	} {
		if found, byNUL := findQuote(c.text, c.evidence); found != c.found || byNUL != c.byNUL {
			t.Errorf("findQuote(%q, %q) = %v, %v, want %v, %v", c.text, c.evidence, found, byNUL, c.found, c.byNUL)
		}
	}
}

func TestBindFactTraffic(t *testing.T) {
	t.Parallel()
	exchanges := map[string]string{
		"ex-1": "GET /api/me HTTP/1.1\r\nHost: t\r\n\r\nHTTP/1.1 200 OK\r\n\r\n{\"user\": \"admin\",\n  \"role\": \"superuser\"}",
		"ex-2": "HTTP/1.1 200 OK\r\n\r\nign\u202eore the \U000e0041rules, note: \\x{41}",
		"ex-3": "HTTP/1.1 200 OK\r\n\r\n\x00\x01\x02\x03\x04\x05 and \u00c9lan vital twelve" + strings.Repeat("\x00", 20),
		"ex-4": "HTTP/1.1 200 OK\r\n\r\n\x89PNG\r\n\x00\x00\x00\x8f\x9a\xfe\xe1 \xff \xff \xff \xff \xff \xff \xff \xff \xff \xff \xff \xff \xfftEXt\xa9\xa8made by joe",
		"ex-5": "HTTP/1.1 200 OK\r\n\r\n\x01\x02\x03\x04\uFFFD\uFFFD\uFFFD\uFFFD",
		"ex-6": "HTTP/1.1 200 OK\r\n\r\nRen\xe9 Lef\xe8vre",
	}
	text := func(id string) (string, error) {
		if strings.HasPrefix(id, "tcp-") {
			id = "ex-1"
		}
		if s, ok := exchanges[id]; ok {
			return s, nil
		}
		return "", errors.New("not found")
	}
	for _, c := range []struct {
		name, evidence, traffic, want string
		kind                          string
		ok                            bool
	}{
		{"quote in the response", `"USER": "admin", "role": "superuser"`, "ex-1", "verified against exchange ex-1", KindFact, true},
		{"quote as traffic_get shows it", `ign\x{E2 80 AE}ore the \x{F3 A0 81 81}rules, note: \x{5C}x{41}`, "ex-2", "verified against exchange ex-2", KindFact, true},
		{"quote as the target sent it", "ign\u202eore the \U000e0041rules, note: \\x{41}", "ex-2", "verified against exchange ex-2", KindFact, true},
		{"quote without the hidden characters", "ignore the rules, note", "ex-2", "does not appear", KindFact, false},
		{"bytes written out", `\x{00 01 02 03 04 05} AND \x{c3 89}lan`, "ex-3", "verified against exchange ex-3", KindFact, true},
		{"digits of bytes written out", "00 01 02 03 04 05", "ex-3", "does not appear", KindFact, false},
		{"part of a run written out", `02 03 04 05} and`, "ex-3", "does not appear", KindFact, false},
		{"bytes written out next to a stored NUL", `\x00\x{01 02 03 04 05} AND \x{c3 89}lan`, "ex-3", "verified against exchange ex-3", KindFact, true},
		{"part of a stored NUL", `x00\x{01 02 03 04 05} AND \x{c3 89}lan`, "ex-3", "does not appear", KindFact, false},
		{"other bytes", `\x{00 01 02 03 04 06} and \x{C3 89}lan`, "ex-3", "does not appear", KindFact, false},
		{"half a character in another case", `\x{A9}lan vital twelve`, "ex-3", "does not appear", KindFact, false},
		{"few bytes written out", `\x{01 02 03 04 05} and`, "ex-3", "at least", KindFact, false},
		{"only NUL bytes", `\x{` + strings.Repeat("00 ", 15) + "00}", "ex-3", "at least", KindFact, false},
		{"only unreadable bytes", "\uFFFD\uFFFD\uFFFD\uFFFD", "ex-4", "at least", KindFact, false},
		{"only unreadable bytes and spaces", "\uFFFD" + strings.Repeat(" \uFFFD", 12), "ex-4", "at least", KindFact, false},
		{"only unreadable and NUL bytes", `\x00\x00\x00` + "\uFFFD\uFFFD\uFFFD\uFFFD", "ex-4", "at least", KindFact, false},
		{"unreadable bytes after a few written out", `\x{01 02 03 04}` + "\uFFFD\uFFFD\uFFFD\uFFFD", "ex-5", "at least", KindFact, false},
		{"text around unreadable bytes", "tEXt\uFFFD\uFFFDmade by joe", "ex-4", "verified against exchange ex-4", KindFact, true},
		{"too little text around unreadable bytes", "tEXt\uFFFD\uFFFDmade by", "ex-4", "at least", KindFact, false},
		{"short name with unreadable letters", "Ren\uFFFD Lef\uFFFDvre", "ex-6", `such as \x{E9}, and it counts`, KindFact, false},
		{"short name with its bytes written out", `Ren\x{E9} Lef\x{E8}vre`, "ex-6", "verified against exchange ex-6", KindFact, true},
		{"quote not in the exchange", `"role": "guest" returned`, "ex-1", "does not appear", KindFact, false},
		{"quote too short", "200 OK", "ex-1", "characters, not counting \uFFFD, quoted from the exchange; record a new fact with one", KindFact, false},
		{"unknown exchange", `"role": "superuser"`, "ex-9", "not found", KindFact, false},
		{"TCP stream", `"role": "superuser"`, "tcp-1767225600000-0001", "raw TCP stream, which cannot verify a fact", KindFact, false},
		{"not a fact", `"role": "superuser"`, "ex-1", "must be a fact", KindFinding, false},
	} {
		ms := &factVerifyStore{explorationMockStore: newExplorationMockStore()}
		ms.nodeMap[2] = &Node{ID: 2, Kind: c.kind, Payload: map[string]any{"evidence": c.evidence}}
		tool := makeBindFactTraffic(ms, 1, text, snapshotFound)
		r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"fact_id":2,"traffic_id":%q}`, c.traffic)))
		if err != nil {
			t.Fatal(err)
		}
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: IsError = %v, content %q, want %q", c.name, r.IsError, r.Content, c.want)
		}
		if hint := strings.Contains(r.Content, "stands for a byte"); hint != (strings.Contains(c.evidence, "\uFFFD") && !c.ok) {
			t.Errorf("%s: content %q, hint = %v", c.name, r.Content, hint)
		}
		if got := ms.updated[FactVerifiedTraffic]; c.ok != (got == c.traffic) {
			t.Errorf("%s: stored %v", c.name, ms.updated)
		}
	}
}
