package tools

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// maxStreamRead is how many bytes of each direction of a raw TCP stream
// traffic_get returns, the limit traffic_blob has.
const maxStreamRead = 8192

func parseStreamTime(name, s string) (time.Time, error) {
	if s = strings.TrimSpace(s); s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be an RFC 3339 time such as 2026-01-31T15:04:05Z, got %q", name, s)
	}
	return t, nil
}

func searchTCPStreams(t *traffic.Traffic, f traffic.RawTCPFilter) (Result, error) {
	streams, total, err := t.ListRawTCPStreams(f)
	if err != nil {
		return errResult(err.Error()), nil
	}
	type row struct {
		ID         string `json:"id"`
		Host       string `json:"host"`
		Port       int    `json:"port"`
		StartedAt  string `json:"started_at"`
		DurationMs int64  `json:"duration_ms"`
		C2SBytes   int64  `json:"c2s_bytes"`
		S2CBytes   int64  `json:"s2c_bytes"`
		Truncated  bool   `json:"truncated,omitempty"`
		traffic.Attribution
	}
	out := make([]row, len(streams))
	for i, s := range streams {
		out[i] = row{s.ID, s.Host, s.Port, streamTime(s.StartedAt), s.DurationMs, s.C2SBytes, s.S2CBytes, s.Truncated, s.Attribution}
	}
	return jsonResult(map[string]any{"count": len(out), "total": total, "results": out})
}

func streamTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func readTCPStream(ctx context.Context, t *traffic.Traffic, s *traffic.RawTCPStream, direction string, offset, limit int64) (Result, error) {
	if limit <= 0 || limit > maxStreamRead {
		limit = maxStreamRead
	}
	offset = max(offset, 0)
	var head, content strings.Builder
	fmt.Fprintf(&head, "TCP STREAM %s to %q port %d, started %s, open for %d ms\n", s.ID, s.Host, s.Port, streamTime(s.StartedAt), s.DurationMs)
	for _, d := range []struct {
		name, title string
		total       int64
	}{
		{traffic.RawTCPClientToServer, "CLIENT TO SERVER", s.C2SBytes},
		{traffic.RawTCPServerToClient, "SERVER TO CLIENT", s.S2CBytes},
	} {
		if direction != "" && direction != d.name {
			continue
		}
		data, kept, err := t.RawTCPRange(s, d.name, offset, limit)
		if err != nil {
			return errResult(err.Error()), nil
		}
		fmt.Fprintf(&head, "%s: %d bytes", d.name, d.total)
		if kept < d.total {
			fmt.Fprintf(&head, ", only the first %d recorded", kept)
		}
		end := offset + int64(len(data))
		switch {
		case len(data) == 0:
			fmt.Fprintf(&head, "; nothing at offset %d", offset)
		case end < kept:
			fmt.Fprintf(&head, "; showing %d to %d, continue at offset %d", offset, end-1, end)
		default:
			fmt.Fprintf(&head, "; showing %d to %d, the last", offset, end-1)
		}
		head.WriteByte('\n')
		if content.Len() > 0 {
			content.WriteString("\n\n")
		}
		shown, err := maskPage(ctx, data, offset, func(offset, length int64) ([]byte, error) {
			b, _, err := t.RawTCPRange(s, d.name, offset, length)
			return b, err
		})
		if err != nil {
			return errResult("mask the stored passwords in it: " + err.Error()), nil
		}
		content.WriteString("--- " + d.title + " ---\n" + printableBytes(shown))
	}
	if content.Len() == 0 {
		return errResult(fmt.Sprintf("direction %q is not valid (use c2s or s2c)", direction)), nil
	}
	head.WriteString(attributionLine(s.Attribution))
	return textResult(head.String() + FrameTargetData(content.String())), nil
}

// printableBytes renders raw bytes as text. Readable text, spaces and line ends
// stay as they are, so a stored password in them is still masked, and each run
// of other bytes, invisible characters included, becomes \x{NN NN}. The
// backslash of a literal \x{ becomes one too, so the original bytes can always
// be recovered. textDump in web/src/lib/bytes.ts does the same.
func printableBytes(b []byte) string {
	var sb strings.Builder
	escaping := false
	prev := utf8.RuneError
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		next, _ := utf8.DecodeRune(b[n:])
		switch {
		case r == utf8.RuneError && n == 1,
			unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t',
			bytes.HasPrefix(b, []byte(`\x{`)),
			variation(r) && variation(prev),
			invisible(r) && (r != 0x200C && r != 0x200D || !joins(prev) || !joins(next)):
			if escaping {
				sb.WriteByte(' ')
			} else {
				sb.WriteString(`\x{`)
				escaping = true
			}
			fmt.Fprintf(&sb, "% X", b[:n])
		default:
			if escaping {
				sb.WriteByte('}')
				escaping = false
			}
			sb.Write(b[:n])
		}
		prev = r
		b = b[n:]
	}
	if escaping {
		sb.WriteByte('}')
	}
	return sb.String()
}

// invisible reports whether r shows as nothing or changes the direction of the
// text around it, and so can hide or disguise text.
func invisible(r rune) bool {
	switch {
	case r == 0xAD, r == 0x34F, r == 0x61C, r == 0xFEFF,
		r >= 0x200B && r <= 0x200F,
		r >= 0x202A && r <= 0x202E,
		r >= 0x2060 && r <= 0x206F,
		r >= 0xFFF9 && r <= 0xFFFB,
		r >= 0xE0000 && r <= 0xE007F,
		r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return false
}

// variation reports whether r picks a form of the character before it, as in
// emoji. Text needs one at a time; a run of them can carry hidden bytes.
func variation(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F }

// joins reports whether r can need a zero-width joiner or non-joiner beside it.
// Arabic, the Indic scripts and emoji, which do, all start at U+0600; Latin,
// Greek and Cyrillic text, where one only hides something, is below.
func joins(r rune) bool {
	return r >= 0x600 && r != utf8.RuneError && !invisible(r)
}
