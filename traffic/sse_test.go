package traffic

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// feedAll parses stream in chunks of at most chunk bytes.
func feedAll(p *sseParser, stream string, chunk int) []sseEvent {
	var events []sseEvent
	for b := range slices.Chunk([]byte(stream), chunk) {
		events = append(events, p.feed(b)...)
	}
	return append(events, p.finish()...)
}

func eventText(e sseEvent) string {
	return fmt.Sprintf("event=%q id=%q retry=%d data=%q size=%d raw=%d truncated=%v", e.event, e.id, e.retry, e.data, e.dataSize, e.size, e.truncated)
}

// libraryEvents reads a whole stream as go-mitmproxy v1.9.6 does.
func libraryEvents(stream string) []string {
	var out []string
	for stream != "" {
		raw, rest, _ := strings.Cut(stream, "\n\n")
		stream = rest
		e := sseEvent{event: "message", size: len(raw)}
		var data string
		for line := range strings.SplitSeq(raw, "\n") {
			field, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok || field == "" {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(field) {
			case "data":
				if data != "" {
					data += "\n"
				}
				data += value
			case "event":
				e.event = value
			case "id":
				e.id = value
			case "retry":
				if n, err := strconv.Atoi(value); err == nil {
					e.retry = n
				}
			}
		}
		if e.data, e.dataSize = []byte(data), len(data); data != "" {
			out = append(out, eventText(e))
		}
	}
	return out
}

func TestSSEParserReadsEventsAsTheLibrary(t *testing.T) {
	t.Parallel()
	parts := []string{"data: a", "data:b", "data", "data:", " data : c ", ":ping", "event: e", "event:", "id: 7", "retry: 5", "retry: x", "\u00a0data: d\u00a0", "x: y", " ", "\n", "\n", "\n", "\n\n", "\n\n"}
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable input, not a secret
	for range 5000 {
		var stream string
		for range rnd.IntN(14) {
			stream += parts[rnd.IntN(len(parts))]
		}
		want := libraryEvents(stream)
		for _, chunk := range []int{1, 3, 4096} {
			var got []string
			for _, e := range feedAll(newSSEParser(4096, false), stream, chunk) {
				got = append(got, eventText(e))
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%q in chunks of %d:\n got %q\nwant %q", stream, chunk, got, want)
			}
		}
	}
}

func TestSSEParserLimits(t *testing.T) {
	t.Parallel()
	const limit = 4096
	long := strings.Repeat("x", 3*limit)
	const next = "\n\nid: 2\ndata: next\n\n"
	for _, tc := range []struct {
		name, stream string
		size         int // of the first event's data
		truncated    bool
	}{
		{"at the limit", "data: " + long[:limit] + next, limit, false},
		{"over the limit", "data: " + long[:limit+1] + next, limit + 1, true},
		{"far over the limit", "event: e\ndata: " + long + " \t" + next, len(long), true},
		{"many data lines", strings.Repeat("data: xxx\n", 4000) + next[1:], 4*4000 - 1, true},
		{"long field, short data", "data: x\nid: " + long + next, 1, true},
		{"spaces past the limit", "data: x" + strings.Repeat(" ", 3*limit) + next, 1, false},
		{"spaces before the data", "data:" + strings.Repeat(" ", 3*limit) + "x" + next, 3*limit + 1, true},
		{"CRLF", "data: " + long + "\r\n\r\ndata: next\r\nid: 2\r\n\r\n", len(long), true},
	} {
		for _, chunk := range []int{1, 1000, 1 << 20} {
			p := newSSEParser(limit, false)
			events := feedAll(p, tc.stream, chunk)
			if len(events) != 2 {
				t.Fatalf("%s, chunks of %d: %d events, want 2", tc.name, chunk, len(events))
			}
			e := events[0]
			if e.dataSize != tc.size || e.truncated != tc.truncated || len(e.data) != min(tc.size, limit) {
				t.Errorf("%s, chunks of %d: size %d, kept %d, truncated %v; want size %d, truncated %v", tc.name, chunk, e.dataSize, len(e.data), e.truncated, tc.size, tc.truncated)
			}
			if e = events[1]; string(e.data) != "next" || e.id != "2" || e.truncated {
				t.Errorf("%s, chunks of %d: the next event is %s", tc.name, chunk, eventText(e))
			}
		}
	}
}

// An event that never ends, in the smallest pieces, costs a bounded buffer and
// one look at each byte.
func TestSSEParserUnfinishedEvent(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"data: x", "data: x\n", "x", ":\n", "\r"} {
		p := newSSEParser(maxStreamPayload, false)
		start := time.Now()
		piece := []byte(line)
		for n := 0; n < 8<<20; n += len(piece) {
			for i := range piece {
				if e := p.feed(piece[i : i+1]); len(e) != 0 {
					t.Fatalf("%q: an event before its end: %s", line, eventText(e[0]))
				}
			}
		}
		if held := cap(p.line) + cap(p.ev.data); held > 3*maxStreamPayload {
			t.Errorf("%q: %d bytes held of an unfinished event", line, held)
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%q: 8 MiB in single bytes took %v", line, d)
		}
	}
}

func TestSSEParserKeepsRaw(t *testing.T) {
	t.Parallel()
	const stream = "event: a\ndata: 1\n\n: ping\n\nid: 3\n\ndata: 2\n\n"
	const want = "event: a\ndata: 1\n\ndata: 2\n\n"
	for _, chunk := range []int{1, 7, 100} {
		p := newSSEParser(1000, true)
		feedAll(p, stream, chunk)
		if string(p.raw) != want || p.rawCut {
			t.Errorf("chunks of %d: raw %q, cut %v; want %q", chunk, p.raw, p.rawCut, want)
		}
		p = newSSEParser(10, true)
		feedAll(p, stream, chunk)
		if !bytes.Equal(p.raw, []byte(want[:10])) || !p.rawCut {
			t.Errorf("chunks of %d: raw %q, cut %v; want the first 10 bytes, cut", chunk, p.raw, p.rawCut)
		}
	}
	p := newSSEParser(1000, true)
	feedAll(p, "data: 1\n\ndata: unfinished", 5)
	if string(p.raw) != "data: 1\n\ndata: unfinished\n\n" {
		t.Errorf("raw of a cut stream %q", p.raw)
	}
}
