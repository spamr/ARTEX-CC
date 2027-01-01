package report

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// autolinked matches what Markdown viewers make links of without markup,
	// but not inside a code span.
	autolinked = regexp.MustCompile(`(?i)://|//[^\s/]|www\.|[\w.+-]@[\w-]`)
	entity     = regexp.MustCompile(`^&#?\w+;`)
	listItem   = regexp.MustCompile(`^(?:[-+*]|\d{1,9}[.)])(?:[ \t]+|$)`)
	ruleLine   = regexp.MustCompile(`^[-=:+| \t]+$`)
	openFence  = regexp.MustCompile("^(`{3,}[^`]*|~{3,}.*)$")
)

// escapeInline makes s one line that a Markdown viewer shows as it is, with
// URLs as code, as escapeInline in web/src/lib/markdown.ts does for the reports
// of the web UI: it can form no link, image, HTML, heading or other markup.
func escapeInline(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		words[i] = escapeWord(w)
	}
	s = strings.Join(words, " ")
	if m := listItem.FindString(s); m != "" {
		mark := len(strings.TrimRight(m, " ")) - 1
		return s[:mark] + `\` + s[mark:]
	}
	if s != "" && strings.Contains("#>", s[:1]) || ruleLine.MatchString(s) {
		return `\` + s
	}
	return s
}

func escapeWord(w string) string {
	if strings.Trim(w, "#") == "" {
		return `\` + w // a heading, or the end of one
	}
	if autolinked.MatchString(w) {
		start := len(w) - len(strings.TrimLeft(w, `("'`))
		end := max(start, len(strings.TrimRight(w, `)"'.,;:!?`)))
		return w[:start] + inlineCode(w[start:end]) + w[end:]
	}
	var b strings.Builder
	for i, r := range w {
		switch r {
		case '<':
			b.WriteString("&lt;") // Python-Markdown has no \<
			continue
		case '\\', '`', '*', '[', ']', '~', '|':
			b.WriteByte('\\')
		case '_':
			before, _ := utf8.DecodeLastRuneInString(w[:i])
			after, _ := utf8.DecodeRuneInString(w[i+1:])
			if !wordRune(before) || !wordRune(after) {
				b.WriteByte('\\')
			}
		case '&':
			if entity.MatchString(w[i:]) {
				b.WriteByte('\\')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

func wordRune(r rune) bool {
	return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r))
}

// escapeText is escapeInline for text of several lines. It keeps paragraphs,
// lists and fenced code blocks, and closes a block that s leaves open.
func escapeText(s string) string {
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s), "\n")
	var b strings.Builder
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if openFence.MatchString(line) {
			fence := line[:len(line)-len(strings.TrimLeft(line, line[:1]))]
			end := i + 1
			for end < len(lines) && !closesFence(strings.TrimSpace(lines[end]), fence) {
				end++
			}
			b.WriteString(fencedBlock(strings.Join(lines[i+1:end], "\n")))
			i = end
			continue
		}
		item := listItem.FindString(line)
		if item == line { // an empty item, which can make a heading of the line before
			item = ""
		}
		b.WriteString(item + escapeInline(line[len(item):]) + "\n")
	}
	return strings.TrimSpace(b.String())
}

func closesFence(line, fence string) bool {
	return strings.HasPrefix(line, fence) && strings.Trim(line, fence[:1]) == ""
}
