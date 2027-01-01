package redact

import (
	"context"
	"math/rand"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// applyOneByOne settles each span against all earlier ones. apply must give
// the same result.
func applyOneByOne(e *Engine, mask, allow []*compiled, value string) (string, bool, Report) {
	var allowed, hits []span
	for _, c := range allow {
		allowed = append(allowed, c.spans(value, nil)...)
	}
	for _, c := range mask {
		for _, s := range c.spans(value, nil) {
			pieces := subtractOneByOne(s, append(allowed[:len(allowed):len(allowed)], hits...))
			if len(pieces) == 0 {
				continue
			}
			if c.action == ActionDrop {
				return "", true, Report{Redacted: 1}
			}
			hits = append(hits, pieces...)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	var b strings.Builder
	last := 0
	for _, h := range hits {
		b.WriteString(value[last:h.start])
		b.WriteString(e.replace(h.rule, value[h.start:h.end]))
		last = h.end
	}
	b.WriteString(value[last:])
	return b.String(), false, Report{Redacted: len(hits)}
}

func subtractOneByOne(s span, covers []span) []span {
	var cut []span
	for _, o := range covers {
		if o.start < s.end && s.start < o.end {
			cut = append(cut, o)
		}
	}
	sort.Slice(cut, func(i, j int) bool { return cut[i].start < cut[j].start })
	var out []span
	pos := s.start
	for _, o := range cut {
		if o.start > pos {
			out = append(out, span{pos, o.start, s.rule})
		}
		pos = max(pos, o.end)
	}
	if pos < s.end {
		out = append(out, span{pos, s.end, s.rule})
	}
	return out
}

func TestApplyMatchesSettlingOneByOne(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1)) //nolint:gosec // repeatable test input
	parts := []string{"a", "b", "ab", "ba", "!", " ", "_", "é", "密", "aaaa", "abab!"}
	regexes := []string{"a+", "ab", "b.", "(a)b", "a*", "[^ ]+", "!", "a.*b", "(b)|a!", "密."}
	actions := []string{ActionMask, ActionMask, ActionMask, ActionLength, ActionPartial, ActionDrop}
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		return b.String()
	}
	e := &Engine{maxBody: MaxBodySize}
	masked, dropped, allowed := 0, 0, 0
	for range 100_000 {
		var values []string
		for range 1 + r.Intn(4) {
			values = append(values, text(1+r.Intn(4)))
		}
		v := values[0]
		values = append(values, v+v, v[:1+r.Intn(len(v))], v[r.Intn(len(v)):])
		var mask, allow []*compiled
		for i := range 1 + r.Intn(4) {
			rule := Rule{ID: string(rune('a' + i)), In: []string{"body"}, Marker: "[{rule}{len}]"}
			switch r.Intn(4) {
			case 0:
				rule.Regex = regexes[r.Intn(len(regexes))]
				rule.Group = strings.Count(rule.Regex, "(")
			case 1:
				if r.Intn(4) == 0 {
					break // the whole value
				}
				fallthrough
			default:
				rule.Values = values[r.Intn(len(values)):]
			}
			if rule.Allow = r.Intn(4) == 0; rule.Allow {
				rule.Marker = ""
			} else if rule.Action = actions[r.Intn(len(actions))]; rule.Action == ActionLength || rule.Action == ActionDrop {
				rule.Marker = ""
			}
			c, err := compileRule(rule)
			if err != nil {
				t.Fatal(err)
			}
			if c.allow {
				allow = append(allow, c)
			} else {
				mask = append(mask, c)
			}
		}
		value := text(r.Intn(8))
		for range r.Intn(6) {
			value += values[r.Intn(len(values))] + text(r.Intn(3))
		}
		out, drop, rep := e.apply(mask, allow, value)
		wantOut, wantDrop, wantRep := applyOneByOne(e, mask, allow, value)
		if out != wantOut || drop != wantDrop || rep != wantRep {
			t.Fatalf("mask %+v, allow %+v in %q:\n got %q %v %v\nwant %q %v %v", mask, allow, value, out, drop, rep, wantOut, wantDrop, wantRep)
		}
		if rep.Redacted > 1 {
			masked++
			if len(allow) > 0 {
				allowed++
			}
		}
		if drop {
			dropped++
		}
	}
	if masked < 20_000 || dropped < 10_000 || allowed < 5_000 {
		t.Errorf("only %d inputs with several masked parts, %d of them with an allow rule, and %d dropped", masked, allowed, dropped)
	}
}

// TestStartsBeforeCutsAreMasked compares cutSpans with a search for every
// start of every value.
func TestStartsBeforeCutsAreMasked(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1)) //nolint:gosec // repeatable test input
	parts := []string{"a", "b", "ab", "aab", "!", " ", "_", "é", "密"}
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		return b.String()
	}
	found := 0
	for range 50_000 {
		values := []string{text(1 + r.Intn(8)), text(1 + r.Intn(8))}
		c, err := compileRule(Rule{ID: "v", In: []string{"body"}, Values: values})
		if err != nil {
			t.Fatal(err)
		}
		value := text(r.Intn(4)) + values[0][:r.Intn(len(values[0])+1)]
		end := len(value)
		value += "|" + text(2)
		var want []span
		for _, v := range c.values {
			for k := min(len(v)-1, end); k > 0; k-- {
				if strings.HasSuffix(value[:end], v[:k]) && atBoundary(value, end-k, end) {
					want = append(want, span{end - k, end, c})
					break
				}
			}
		}
		if got := c.cutSpans(value, []int{end}, nil); !slices.Equal(got, want) {
			t.Fatalf("values %q in %q before %d: got %v, want %v", c.values, value, end, got, want)
		}
		found += len(want)
	}
	if found < 10_000 {
		t.Errorf("only %d starts found", found)
	}
}

func passwordEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := Compile([]Rule{{ID: "v", In: []string{"body", "body:json"}, Values: []string{"Secret123!", "Secret123!x"}}}, Options{MaxBodySize: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestMaskingTakesLinearTime(t *testing.T) {
	e := passwordEngine(t)
	for name, run := range map[string]func(n int) (string, Report){
		"one text": func(n int) (string, Report) { return e.Text(strings.Repeat("Secret123! ", n)) },
		"deep document": func(n int) (string, Report) {
			depth := n / 20 // the parser takes up to 10,000 levels
			out, rep := e.JSON([]byte(strings.Repeat("[", depth) + strings.Repeat(`"Secret123!",`, n) + "1" + strings.Repeat("]", depth)))
			return string(out), rep
		},
	} {
		took := func(n int) time.Duration {
			start := time.Now()
			if out, rep := run(n); rep.Redacted != n || strings.Contains(out, "Secret") {
				t.Fatalf("%s: masked %d of %d", name, rep.Redacted, n)
			}
			return time.Since(start)
		}
		var small, large time.Duration
		for range 3 { // a busy machine can slow one attempt down
			if small, large = took(48_000), took(4*48_000); large < 9*small {
				break
			}
		}
		if large >= 9*small {
			t.Errorf("%s: %v, and %v for four times as much", name, small, large)
		}
	}
}

func TestEngineStopsWithItsContext(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("Secret123! ", 400_000)
	docs := map[string]string{"one value": `{"a":"` + text + `"}`, "many values": `[` + strings.Repeat(`"Secret123!",`, 200_000) + `1]`}
	ctx, cancel := context.WithCancel(t.Context())
	e := passwordEngine(t).WithContext(ctx)
	if out, rep := e.Text("pw Secret123!"); out != "pw [REDACTED:secret]" || rep.Failed() {
		t.Fatalf("before the end: %q, %+v", out, rep)
	}
	cancel()
	start := time.Now()
	if out, rep := e.Text(text); out != SkippedMarker || !rep.Failed() {
		t.Errorf("text after the end: %.80q, %+v", out, rep)
	}
	for name, doc := range docs {
		if out, rep := e.JSON([]byte(doc)); string(out) != SkippedMarker || !rep.Failed() {
			t.Errorf("%s after the end: %.80q, %+v", name, out, rep)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v after the end", d)
	}

	for name, doc := range docs {
		for _, after := range []time.Duration{time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond} {
			ctx, cancel := context.WithTimeout(t.Context(), after)
			out, _ := passwordEngine(t).WithContext(ctx).JSON([]byte(doc))
			cancel()
			if strings.Contains(string(out), "Secret") {
				t.Errorf("%s, ended after %v: a password is left", name, after)
			}
		}
	}
}

// TestPageHidesValuesAtItsEdges compares Page with a search for the whole
// values in the text around the page.
func TestPageHidesValuesAtItsEdges(t *testing.T) {
	t.Parallel()
	e, err := Compile([]Rule{{ID: "v", In: []string{"body"}, Values: []string{"Secret!", "!-Horse", "密码 1"}, Marker: "#"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	hidden := regexp.MustCompile("#+")
	for body, want := range map[string]string{ // hidden bytes as #
		"a Secret! b":       "a ####### b",
		"Secret!Secret!":    "##############",
		"a Secret!-Horse b": "a ############# b",
		"a xSecret! !-Hor":  "a xSecret! !-Hor",
		"密码 1.":             "########.",
		"none":              "none",
	} {
		for from := 0; from <= len(body); from++ {
			for to := from + 1; to <= len(body); to++ {
				got := e.Page(body, from, to)
				out := hidden.ReplaceAllString(want[from:to], "#")
				if got != out {
					t.Fatalf("Page(%q, %d, %d) = %q, want %q", body, from, to, got, out)
				}
			}
		}
	}
}
