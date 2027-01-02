// Package atomicfile replaces small files whole, so a full disk or a crash
// leaves the old file instead of an empty or cut one.
package atomicfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// TempSuffix follows the file's name in the names Temp picks.
const TempSuffix = ".tmp-"

// Temp writes data to a new temporary file next to path, for the caller to
// rename onto it. The file is 0600, or has the mode and owner of old, the file
// it replaces, when that is not nil.
func Temp(path string, data []byte, old os.FileInfo) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+TempSuffix+"*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil && old != nil {
		err = keepModeAndOwner(f, old)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name()) //nolint:gosec // the temporary file created above
		return "", err
	}
	return f.Name(), nil
}

// WriteFile is os.WriteFile with mode 0600, but replaces the file whole. Where
// that is not possible it writes in place, as os.WriteFile does: a file mounted
// on its own into a container, a directory this user cannot write to, or a file
// whose owner this user cannot give to another.
func WriteFile(path string, data []byte) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	old, err := writable(path)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil && old == nil { // A link to a file that does not exist yet.
		return os.WriteFile(path, data, 0o600)
	}
	tmp, err := Temp(path, data, old)
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		return os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return os.WriteFile(path, data, 0o600)
	}
	return nil
}

// writable describes the file at path, nil when there is none. It fails for one
// this user may not write to, which a rename would replace all the same.
func writable(path string) (os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}
