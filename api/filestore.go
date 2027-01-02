package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type FileStore struct {
	root string
	mu   sync.Mutex

	synced sync.Mutex
}

func NewFileStore(root string) *FileStore {
	return &FileStore{root: root}
}

func (fs *FileStore) resolve(path string) (string, error) {
	if filepath.IsAbs(path) {
		return "", fmt.Errorf("absolute path not allowed: %q", path)
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return "", fmt.Errorf("path traversal not allowed: %q", path)
		}
	}
	return filepath.FromSlash(path), nil
}

// openRoot confines every operation to the data directory, so a symlink
// inside it cannot redirect a read or write elsewhere.
func (fs *FileStore) openRoot(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(fs.root, 0o700); err != nil { //nolint:gosec // fs.root is the operator's --data directory
			return nil, err
		}
	}
	return os.OpenRoot(fs.root)
}

func (fs *FileStore) ReadJSON(path string, v any) error {
	return fs.Read(path, func(r io.Reader) error {
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, v)
	})
}

// Read passes the content of path to read.
func (fs *FileStore) Read(path string, read func(io.Reader) error) error {
	p, err := fs.resolve(path)
	if err != nil {
		return err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	return read(f)
}

func (fs *FileStore) WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return fs.write(path, data)
}

// WriteCompactJSON is WriteJSON without indentation, which would multiply
// the size of a value that holds nested JSON of someone else's.
func (fs *FileStore) WriteCompactJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return fs.write(path, data)
}

func (fs *FileStore) write(path string, data []byte) error {
	p, err := fs.resolve(path)
	if err != nil {
		return err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := root.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := root.Rename(tmp, p); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

// Lock takes the lock file at path, waiting for any other process that holds
// it, and returns the function that releases it.
func (fs *FileStore) Lock(path string) (unlock func(), err error) {
	p, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	root, err := fs.openRoot(true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// AppendJSONL appends v as one line. A failed call leaves the file as it was,
// as far as the disk allows.
func (fs *FileStore) AppendJSONL(path string, v any) error {
	p, err := fs.resolve(path)
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if _, err := appendLines(f, append(data, '\n'), func() error { return nil }); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// appendLines writes whole lines at the end of f, then runs flush, and returns
// the size f had before. When either fails it cuts f back to that size.
func appendLines(f *os.File, lines []byte, flush func() error) (size int64, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size = fi.Size()
	if size > 0 {
		// A crash can leave the start of a line at the end.
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, size-1); err != nil {
			return 0, err
		}
		if last[0] != '\n' {
			lines = append([]byte{'\n'}, lines...)
		}
	}
	if _, err = f.Write(lines); err == nil {
		err = flush()
	}
	if err != nil {
		return 0, errors.Join(err, f.Truncate(size))
	}
	return size, nil
}

// AppendSynced appends whole lines to path and returns once they are on
// disk. A failed call leaves the file as it was, as far as the disk allows;
// undo does the same after one that succeeded, while nothing else appended.
// It has a lock of its own, so that Read's callback can call it.
func (fs *FileStore) AppendSynced(path string, lines []byte) (undo func(), err error) {
	p, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	fs.synced.Lock()
	defer fs.synced.Unlock()
	root, err := fs.openRoot(true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size, err := appendLines(f, lines, f.Sync)
	if err != nil {
		return nil, err
	}
	return func() {
		fs.synced.Lock()
		defer fs.synced.Unlock()
		root, err := fs.openRoot(false)
		if err == nil {
			defer root.Close()
			var f *os.File
			if f, err = root.OpenFile(p, os.O_WRONLY, 0); err == nil {
				defer f.Close()
				err = f.Truncate(size)
			}
		}
		if err != nil {
			slog.Warn("could not take back what was appended to a file", "file", path, "err", err)
		}
	}, nil
}

// ReadJSONL returns the lines after the first `after` lines. A missing file yields no lines.
func (fs *FileStore) ReadJSONL(path string, after int64) ([]json.RawMessage, error) {
	p, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []json.RawMessage
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 16<<20)
	var n int64
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		n++
		if n <= after {
			continue
		}
		out = append(out, json.RawMessage(append([]byte(nil), line...)))
	}
	return out, sc.Err()
}

func (fs *FileStore) ListDir(path string) ([]string, error) {
	p, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

func (fs *FileStore) Delete(path string) error {
	p, err := fs.resolve(path)
	if err != nil {
		return err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	root, err := fs.openRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return root.RemoveAll(p)
}
