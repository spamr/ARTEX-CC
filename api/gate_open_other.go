//go:build !linux

package api

import (
	"errors"
	"path/filepath"
)

// The runner drops privileges only on Linux.
func asExecutor(int, int, func() error) error {
	return errors.New("acting as the executor needs Linux")
}

func realPath(path string) (string, error) { return filepath.EvalSymlinks(path) }

func readOnlyMount(string) bool { return false }
