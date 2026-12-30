package redact

import (
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// valueSpansOneByOne searches for each value on its own. valueSpans must
// return the same spans in the same order.
func valueSpansOneByOne(c *compiled, value string) []span {
	var out []span
	for _, v := range c.values {
		for from := 0; from <= len(value)-len(v); {
			i := strings.Index(value[from:], v)
			if i < 0 {
				break
			}
			s, e := from+i, from+i+len(v)
			if atBoundary(value, s, e) {
				out = append(out, span{s, e, c})
				from = e
			} else {
				_, size := utf8.DecodeRuneInString(value[s:])
				from = s + size
			}
		}
	}
	return out
}

func TestValueSpansMatchSearchingOneByOne(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1)) //nolint:gosec // repeatable test input
	parts := []string{"a", "b", "ab", "!", "!a", " ", "_", "1", "é", "密", "码", "น", "%3D", `\n`, "\x80", "\xe5", "aaaaaaaa", "abababab!"}
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		return b.String()
	}
	matched, overlapping := 0, 0
	for range 50_000 {
		var values []string
		for range 1 + r.Intn(8) {
			values = append(values, text(1+r.Intn(5)))
		}
		// Prefixes, suffixes, repeats and duplicates of other values overlap
		// them in the text.
		v := values[0]
		values = append(values, v, v+v, v[:1+r.Intn(len(v))], v[r.Intn(len(v)):])
		c, err := compileRule(Rule{ID: "v", In: []string{"body"}, Values: values})
		if err != nil {
			t.Fatal(err)
		}
		value := text(r.Intn(8))
		for range r.Intn(6) {
			value += values[r.Intn(len(values))] + text(r.Intn(3))
		}
		got, want := c.valueSpans(value, nil), valueSpansOneByOne(c, value)
		if !slices.Equal(got, want) {
			t.Fatalf("values %q in %q: got %v, want %v", c.values, value, got, want)
		}
		if len(want) > 0 {
			matched++
		}
		if slices.ContainsFunc(want, func(a span) bool {
			return slices.ContainsFunc(want, func(b span) bool { return a != b && a.start < b.end && b.start < a.end })
		}) {
			overlapping++
		}
	}
	if matched < 10_000 || overlapping < 10_000 {
		t.Errorf("only %d inputs matched and %d had overlapping matches", matched, overlapping)
	}
}

func BenchmarkKnownValues(b *testing.B) {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // repeatable benchmark input
	word := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%"
		w := make([]byte, n)
		for i := range w {
			w[i] = chars[r.Intn(len(chars))]
		}
		return string(w)
	}
	var rows []string
	for range 10_000 {
		rows = append(rows, `{"url":"/`+word(20)+`","body":"`+word(9)+" "+word(9)+" "+word(9)+`"}`)
	}
	doc := "[" + strings.Join(rows, ",") + "]"
	for _, n := range []int{5, 100, 1000} {
		values := make([]string, n)
		for i := range values {
			values[i] = word(12)
		}
		e, err := Compile([]Rule{{ID: "v", In: []string{"body", "body:json"}, Values: values}}, Options{})
		if err != nil {
			b.Fatal(err)
		}
		b.Run("json/"+strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(len(doc)))
			for b.Loop() {
				e.JSON([]byte(doc))
			}
		})
		b.Run("text/"+strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(len(doc)))
			for b.Loop() {
				e.Text(doc)
			}
		})
	}
}
