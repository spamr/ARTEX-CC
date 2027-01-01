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

// onlyEvents leaves out what was part of no event.
func onlyEvents(all []sseEvent) []sseEvent {
	return slices.DeleteFunc(all, func(e sseEvent) bool { return e.stray })
}

func eventText(e sseEvent) string {
	return fmt.Sprintf("event=%q id=%q retry=%d data=%q size=%d raw=%d truncated=%v", e.event, e.id, e.retry, e.data, e.dataSize, e.size, e.truncated)
}

// browserEvents reads a whole stream as the HTML standard does, except that an
// event with empty data is none and lines end in LF or CRLF only.
func browserEvents(stream string) []string {
	var out []string
	for stream != "" {
		raw, rest, _ := strings.Cut(stream, "\n\n")
		stream = rest
		e := sseEvent{event: "message", size: len(raw)}
		var data string
		for line := range strings.SplitSeq(raw, "\n") {
			field, value, _ := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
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

func TestSSEParserReadsEventsAsBrowsers(t *testing.T) {
	t.Parallel()
	parts := []string{"data: a", "data:b", "data:", " data : c ", "data:   d ", ":ping", "event: e", "event:", "id: 7", "retry: 5", "retry: x", "\u00a0data: d", "data: d\u00a0", "x: y", " ", "\n", "\n", "\n", "\n\n", "\n\n"}
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable input, not a secret
	for range 5000 {
		var stream string
		for range rnd.IntN(14) {
			stream += parts[rnd.IntN(len(parts))]
		}
		want := browserEvents(stream)
		for _, chunk := range []int{1, 3, 4096} {
			var got []string
			for _, e := range onlyEvents(feedAll(newSSEParser(4096, false), stream, chunk)) {
				got = append(got, eventText(e))
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%q in chunks of %d:\n got %q\nwant %q", stream, chunk, got, want)
			}
		}
	}
}

// Every line a client gets is in an event, with all of its value, or beside the
// events as it is.
func TestSSEParserLosesNoLine(t *testing.T) {
	t.Parallel()
	rnd := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // repeatable input, not a secret
	pick := func(s ...string) string { return s[rnd.IntN(len(s))] }
	for range 20000 {
		var lines []string
		for range 1 + rnd.IntN(12) {
			line := pick("", "", "", "", " ", "\ufeff") +
				pick("data", "data", "event", "event", "id", "id", "retry", "", "foo", "data ", "Event") + pick(":", ": ", ":  ", "::", "") +
				pick("", strconv.Itoa(rnd.IntN(1e6)), "0"+strconv.Itoa(rnd.IntN(1e6)), fmt.Sprintf("w%dq", rnd.IntN(1e6))) + pick("", "", " ", "\t", "\u00a0", "\r", strings.Repeat("x", 1100))
			lines = append(lines, line)
			if rnd.IntN(3) == 0 { // the end of an event
				lines = append(lines, pick("", "\n")+pick("", "\r"))
			}
		}
		stream := strings.Join(lines, "\n") + "\n"
		events := feedAll(newSSEParser(maxStreamPayload, false), stream, 1+rnd.IntN(len(stream)))
		var beside string
		inEvents := map[string]bool{}
		for _, e := range events {
			if e.stray {
				beside += "\n" + string(e.data)
				continue
			}
			inEvents["event:"+e.event], inEvents["id:"+e.id], inEvents[fmt.Sprintf("retry:%d", e.retry)] = true, true, true
			for value := range strings.SplitSeq(string(e.data), "\n") {
				inEvents["data:"+value] = true
			}
		}
		for line := range strings.SplitSeq(stream, "\n") {
			text := strings.TrimSuffix(line, "\r")
			field, value, _ := strings.Cut(text, ":")
			value = strings.TrimPrefix(value, " ")
			if text == "" || value == "" && (field == "" || field == "data") || inEvents[field+":"+value] || strings.Contains(beside+"\n", "\n"+line+"\n") {
				continue
			}
			t.Fatalf("%q of %q is not in the record", line, stream)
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
		{"far over the limit", "event: e\ndata: " + long + " \t" + next, len(long) + 2, true},
		{"many data lines", strings.Repeat("data: xxx\n", 4000) + next[1:], 4*4000 - 1, true},
		{"long field, short data", "data: x\nid: " + long + next, 1, true},
		{"spaces past the limit", "data: x" + strings.Repeat(" ", 3*limit) + next, 3*limit + 1, true},
		{"spaces before the data", "data:" + strings.Repeat(" ", 3*limit) + "x" + next, 3 * limit, true},
		{"CRLF", "data: " + long + "\r\n\r\ndata: next\r\nid: 2\r\n\r\n", len(long), true},
	} {
		for _, chunk := range []int{1, 1000, 1 << 20} {
			p := newSSEParser(limit, false)
			events := onlyEvents(feedAll(p, tc.stream, chunk))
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

// Whatever a target sends as an event stream is in the events or beside them.
func TestSSEParserKeepsWhatIsNoEvent(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("y", 2*maxStreamName)
	for stream, want := range map[string][]string{
		"<html>\n<a href=\"http://x\">secret</a>\n\n</html>": {"<html>\n<a href=\"http://x\">secret</a>\n</html>"},
		": ping\n\n: ping\n\ndata: 1\n\n:\n\n\n":             {": ping\n: ping\n", "=1"},
		"event: secret\nid: 5\nretry: 7\n\ndata: 2\n\n":      {"event: secret\nid: 5\nretry: 7\n", "=2"},
		"event: a\nevent: b\nretry: no\ndata: 3\n\n":         {"event: a\nretry: no\n", "=3"},
		"id: a\nevent: c\nid: b\nid: b\ndata: 3\n\n":         {"id: a\nevent: c\nid: b\n", "=3"},
		"retry: 007\n data: x\ndata:  y \n\n":                {"retry: 007\n data: x\n", "= y "},
		"id: " + long + "\ndata: 4\n\n":                      {"id: " + long + "\n", "=4"},
		"id: a\nid: " + long + "\ndata: 4\n\n":               {"id: a\nid: " + long + "\n", "=4"},
		"event: a\n:\nretry: 5\nretry: 07\ndata: 4\n\n":      {"event: a\nretry: 5\nretry: 07\n", "=4"},
		"data\n x: y\r\ndata: 5\n\n":                         {"data\n x: y\r\n", "=5"},
	} {
		for _, chunk := range []int{1, 7, 4096} {
			var got []string
			for _, e := range feedAll(newSSEParser(maxStreamPayload, false), stream, chunk) {
				text := string(e.data)
				if !e.stray {
					text = "=" + text
				}
				got = append(got, text)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%.60q in chunks of %d: %.200q, want %.200q", stream, chunk, got, want)
			}
		}
	}
	line := "<p>" + strings.Repeat("z", 1000) + "</p>\n"
	p, kept := newSSEParser(maxStreamPayload, false), 0
	for _, e := range feedAll(p, strings.Repeat(line, 1000), 4096) {
		if kept += len(e.data); !e.stray || len(e.data) > strayPiece+len(line) {
			t.Fatalf("piece of %d bytes", len(e.data))
		}
	}
	if kept != 1000*len(line) {
		t.Errorf("kept %d of %d bytes", kept, 1000*len(line))
	}
	events := feedAll(newSSEParser(4096, false), strings.Repeat("z", 9000), 4096)
	if len(events) != 1 || len(events[0].data) != 4096 || events[0].dataSize != 9000 || !events[0].truncated {
		t.Errorf("one long line: %d events", len(events))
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
