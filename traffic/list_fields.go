package traffic

import (
	"strconv"
	"unicode/utf8"
)

// maxListField is how many bytes of a text field of an exchange a list of
// exchanges, hosts or routes shows. The request and response text of the
// exchange, which one is read at a time, have every field in full.
const maxListField = 2048

const cutMark = "…"

// listColumn is SQL for col as a list reads it: cut already in the database,
// and still long enough for cutField to notice.
func listColumn(col string) string {
	return "substr(" + col + ",1," + strconv.Itoa(maxListField+1) + ")"
}

// cutField returns s as a list shows it, ending in cutMark when it was cut.
func cutField(s string) (field string, cut bool) {
	if len(s) <= maxListField {
		return s, false
	}
	return truncateUTF8([]byte(s), maxListField) + cutMark, true
}

// storedField is what the index keeps of a field that the response head has
// too, long enough for cutField to notice.
func storedField(s string) string {
	if len(s) <= maxListField {
		return s
	}
	return truncateUTF8([]byte(s), maxListField+utf8.UTFMax)
}
