package report

import (
	"strings"
)

// csvFormulaStart is a character that can start a spreadsheet formula:
// OWASP's CSV injection list of =, +, -, @, tab, carriage return, line feed
// and the full-width ＝, ＋, －, ＠.
func csvFormulaStart(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠':
		return true
	}
	return false
}

// csvCellBoundary is a character a CSV reader can take as the start of a new
// cell or row: the comma, the semicolon and tab that spreadsheet programs in
// many locales use as their list separator, and carriage return and line feed.
func csvCellBoundary(r rune) bool {
	return r == ',' || r == ';' || r == '\t' || r == '\r' || r == '\n'
}

// CSVCell keeps a spreadsheet from reading s, or any part of it after a
// separator it might use instead of the comma (semicolon or tab) or a line
// break, as a formula. It quotes a formula start at the beginning of s and
// after every boundary, looking past spaces and double quotes as a reader
// that strips them would.
func CSVCell(s string) string {
	rs := []rune(s)
	// startsFormula reports whether a formula start follows position from,
	// once leading spaces and double quotes are skipped.
	startsFormula := func(from int) bool {
		for from < len(rs) && (rs[from] == ' ' || rs[from] == '"') {
			from++
		}
		return from < len(rs) && csvFormulaStart(rs[from])
	}
	if len(rs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	if startsFormula(0) {
		b.WriteByte('\'')
	}
	for i, r := range rs {
		b.WriteRune(r)
		if csvCellBoundary(r) && startsFormula(i+1) {
			b.WriteByte('\'')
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
