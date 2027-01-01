package report

import (
	"strings"
	"unicode/utf8"
)

// CSVCell keeps a spreadsheet from reading s as a formula by quoting a
// leading character on OWASP's CSV injection list: =, +, -, @, tab, carriage
// return, line feed or the full-width ＝, ＋, －, ＠.
func CSVCell(s string) string {
	r, _ := utf8.DecodeRuneInString(s)
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠':
		return "'" + s
	}
	return s
}

// inlineCode is fencedBlock for a code span on one line.
func inlineCode(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// fencedBlock wraps s in a code fence longer than any backtick run inside it,
// so target-controlled evidence cannot close the block and render as Markdown.
func fencedBlock(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + "\n" + s + "\n" + fence + "\n"
}
