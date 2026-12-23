package oob

import (
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func setPollLimits(t *testing.T, item, total, items int) {
	t.Helper()
	oldItem, oldTotal, oldItems := maxPollItem, maxPollBytes, maxPollItems
	maxPollItem, maxPollBytes, maxPollItems = item, total, items
	t.Cleanup(func() { maxPollItem, maxPollBytes, maxPollItems = oldItem, oldTotal, oldItems })
}

func TestDecodePoll(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		items   []string
		skipped int
	}{
		"as sent":            {`{"data":["ab","cd"],"extra":["x"],"aes_key":"KEY"}`, []string{"ab", "cd"}, 0},
		"empty":              {`{"data":null,"extra":null,"aes_key":"KEY"}`, nil, 0},
		"empty array":        {`{"data":[],"aes_key":"KEY"}`, nil, 0},
		"key first":          {`{"aes_key":"KEY","data":["ab"]}`, []string{"ab"}, 0},
		"white space":        {" {\n \"data\" : [ \"ab\" ,\t\"cd\" ] , \"aes_key\" : \"KEY\" } ", []string{"ab", "cd"}, 0},
		"unknown fields":     {`{"n":-1.5e3,"b":true,"o":{"a":[1,{"b":"]}"}],"c":"\\\""},"data":["ab"],"z":null,"aes_key":"KEY"}`, []string{"ab"}, 0},
		"escapes":            {`{"data":["a\/b\u002b","\\","\"","\\\""],"aes_key":"KEY"}`, []string{"a/b+", `\`, `"`, `\"`}, 0},
		"not strings":        {`{"data":[1,{"a":"b"},null,"ab",["c"]],"aes_key":"KEY"}`, []string{"ab"}, 4},
		"unused rest broken": {`{"data":["ab"],"aes_key":"KEY","tlddata":["cut of`, []string{"ab"}, 0},
	} {
		got, err := decodePoll(strings.NewReader(tc.body))
		if err != nil || got.aesKey != "KEY" || got.skipped != tc.skipped || !slices.Equal(got.items, tc.items) {
			t.Errorf("%s: %+v, %v; want %q, %d skipped", name, got, err, tc.items, tc.skipped)
		}
	}
}

func TestDecodePollRefusesBrokenReplies(t *testing.T) {
	whole := `{"data":["ab","c\"d"],"extra":[{"a":1}],"aes_key":"KEY"`
	for n := range whole {
		if _, err := decodePoll(strings.NewReader(whole[:n])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut to %q: err = %v, want an unexpected EOF", whole[:n], err)
		}
	}
	for _, body := range []string{`[]`, `"x"`, `{"data":"x"}`, `{"data":["a" "b"]}`, `{"data" ["a"]}`, `{"a":]}`, `{"a":,}`, `{"aes_key":1}`, `{"data":["\q"],"aes_key":"K"}`, `{,}`, `{"a":1 "b":2}`, `{}`, `{"data":["ab"]}`, `{"error":"maintenance"}`} {
		if got, err := decodePoll(strings.NewReader(body)); err == nil {
			t.Errorf("%s: accepted as %+v", body, got)
		}
	}
}

// A string is read in pieces of the buffer's size, so quotes and backslashes
// that fall on the edge of one are the ones to get wrong.
func TestDecodePollAcrossBufferEdges(t *testing.T) {
	const buffer = 64 << 10
	for pad := buffer - 24; pad < buffer+4; pad++ {
		want := []string{strings.Repeat("x", pad) + `\"\\"` + strings.Repeat(`\`, 5), "next"}
		body, err := json.Marshal(map[string]any{"data": want, "aes_key": "KEY"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodePoll(strings.NewReader(string(body)))
		if err != nil || !slices.Equal(got.items, want) {
			t.Fatalf("pad %d: err %v, items differ", pad, err)
		}
	}
	slashes := []string{strings.Repeat(`\`, buffer+3), strings.Repeat(`"`, buffer+3)}
	body, _ := json.Marshal(map[string]any{"data": slashes, "aes_key": "KEY"})
	if got, err := decodePoll(strings.NewReader(string(body))); err != nil || !slices.Equal(got.items, slashes) {
		t.Fatalf("runs of escapes: err %v, items differ", err)
	}
}

func TestDecodePollKeepsWhatFitsAndReadsOn(t *testing.T) {
	body := `{"data":["aaaa","toolong","bbbb","cccc","dd","e"],"aes_key":"KEY"}`
	for name, tc := range map[string]struct {
		item, total, items int
		want               []string
		skipped            int
	}{
		"one too large":    {4, 100, 100, []string{"aaaa", "bbbb", "cccc", "dd", "e"}, 1},
		"too much in all":  {4, 10, 100, []string{"aaaa", "bbbb", "dd"}, 3},
		"too many":         {100, 100, 2, []string{"aaaa", "toolong"}, 4},
		"nothing accepted": {0, 100, 100, nil, 6},
	} {
		t.Run(name, func(t *testing.T) {
			setPollLimits(t, tc.item, tc.total, tc.items)
			got, err := decodePoll(strings.NewReader(body))
			if err != nil || got.aesKey != "KEY" || got.skipped != tc.skipped || !slices.Equal(got.items, tc.want) {
				t.Errorf("%+v, %v; want %q, %d skipped", got, err, tc.want, tc.skipped)
			}
		})
	}
}

// repeat yields n copies of 'A' without holding them.
type repeat struct{ n int }

func (r *repeat) Read(b []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	n := min(len(b), r.n)
	for i := range b[:n] {
		b[i] = 'A'
	}
	r.n -= n
	return n, nil
}

// The callback of a 100 MiB request is over 128 MiB of base64, with the aes_key
// behind it.
func TestDecodePollSkipsAHugeCallbackWithoutHoldingIt(t *testing.T) {
	body := io.MultiReader(strings.NewReader(`{"data":["ab","`), &repeat{200 << 20}, strings.NewReader(`","cd"],"aes_key":"KEY"}`))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := decodePoll(body)
	runtime.ReadMemStats(&after)
	if err != nil || got.aesKey != "KEY" || got.skipped != 1 || !slices.Equal(got.items, []string{"ab", "cd"}) {
		t.Fatalf("%+v, %v; want ab and cd kept, 1 skipped", got, err)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 32<<20 {
		t.Errorf("allocated %d MiB to skip one callback", used>>20)
	}
}
