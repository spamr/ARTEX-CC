// Package jsonl appends to files of one JSON record per line.
package jsonl

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

// OpenAppend opens the file at path for Append, creating it with perm. One that
// may only be written, or that is no regular file, such as a FIFO, is opened
// write-only, and Append cannot see a cut line in it.
func OpenAppend(path string, perm os.FileMode) (*os.File, error) {
	const flags = os.O_CREATE | os.O_APPEND
	if st, err := os.Stat(path); err != nil || st.Mode().IsRegular() {
		f, err := os.OpenFile(path, flags|os.O_RDWR, perm)
		if !errors.Is(err, fs.ErrPermission) {
			return f, err
		}
	}
	return os.OpenFile(path, flags|os.O_WRONLY, perm)
}

// Append writes line, which ends in a newline, to the end of f, a file from
// OpenAppend. Where a full disk or a crash left the
// start of a line there, a newline comes first in the same write, so only the
// cut line is lost. It looks at the file each time, since the cut can be from
// an earlier run or another process. An empty line only ends a cut one.
func Append(f *os.File, line []byte) (int, error) {
	if endsCut(f) {
		line = append([]byte{'\n'}, line...)
	}
	if len(line) == 0 {
		return 0, nil
	}
	return f.Write(line)
}

// endsCut reports whether f ends in the start of a line. A file that still
// grows is in the middle of another process's write, not cut.
func endsCut(f *os.File) bool {
	size, open := openLine(f)
	for open {
		time.Sleep(time.Millisecond)
		was := size
		if size, open = openLine(f); size == was {
			break
		}
	}
	return open
}

// openLine returns the size of f and whether its last line has no newline,
// false when it cannot tell, so that the record is still written.
func openLine(f *os.File) (size int64, open bool) {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return 0, false
	}
	last := make([]byte, 1)
	_, err = f.ReadAt(last, st.Size()-1)
	return st.Size(), err == nil && last[0] != '\n'
}
