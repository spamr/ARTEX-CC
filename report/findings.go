package report

import (
	"strings"
)

// csvFormulaStart is a character that can start a spreadsheet formula
// (OWASP's list: =, +, -, @, tab, carriage return, line feed, and the
// full-width ＝, ＋, －, ＠).
func csvFormulaStart(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠':
		return true
	}
	return false
}

// csvCellTrigger is a formula start that matters after a boundary in the
// middle of a cell. Tab and line breaks are boundaries themselves.
func csvCellTrigger(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '＝', '＋', '－', '＠':
		return true
	}
	return false
}

// csvCellBoundary starts a new cell or row in a CSV read with a semicolon or
// tab as separator, or after a line break. A comma is not one: a cell holding
// a comma is double-quoted.
func csvCellBoundary(r rune) bool {
	return r == ';' || r == '\t' || r == '\r' || r == '\n'
}

// CSVCell puts a ' before a formula start at the beginning of s and before one
// after a semicolon, tab or line break, looking past spaces and double quotes.
func CSVCell(s string) string {
	rs := []rune(s)
	skip := func(from int) int {
		for from < len(rs) && (rs[from] == ' ' || rs[from] == '"') {
			from++
		}
		return from
	}
	if len(rs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	if i := skip(0); i < len(rs) && csvFormulaStart(rs[i]) {
		b.WriteByte('\'')
	}
	for i, r := range rs {
		b.WriteRune(r)
		if csvCellBoundary(r) {
			if j := skip(i + 1); j < len(rs) && csvCellTrigger(rs[j]) {
				b.WriteByte('\'')
			}
		}
	}
	return b.String()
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
