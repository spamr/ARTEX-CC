package api

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	workspaceDir            = "workspace"
	maxWorkspaceUploadBytes = 256 << 20
	uploadPrefix            = ".artex-upload-"
)

var serverStart = time.Now()

type workspaceEntry struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

func (a *API) registerWorkspaceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/workspace", a.handleWorkspaceList)
	mux.HandleFunc("GET /api/workspace/file", a.handleWorkspaceRead)
	mux.HandleFunc("PUT /api/workspace/file", a.handleWorkspaceWrite)
	mux.HandleFunc("DELETE /api/workspace/file", a.handleWorkspaceDelete)
	mux.HandleFunc("POST /api/workspace/mkdir", a.handleWorkspaceMkdir)
}

func (a *API) workspacePath(w http.ResponseWriter, r *http.Request, allowRoot bool) (*os.Root, string, bool) {
	rel := r.URL.Query().Get("path")
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		writeError(w, http.StatusBadRequest, "invalid path")
		return nil, "", false
	}
	rel = path.Clean(filepath.ToSlash(rel))
	if rel == "." && !allowRoot {
		writeError(w, http.StatusBadRequest, "path required")
		return nil, "", false
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		writeError(w, http.StatusBadRequest, "invalid path")
		return nil, "", false
	}
	if err := os.MkdirAll(a.workspace, 0o700); err != nil {
		workspaceError(w, err)
		return nil, "", false
	}
	root, err := os.OpenRoot(a.workspace)
	if err != nil {
		workspaceError(w, err)
		return nil, "", false
	}
	return root, filepath.FromSlash(rel), true
}

// os.Root does not export the error it returns for a symlink that leaves the root.
func escapesRoot(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if err.Error() == "path escapes from parent" {
			return true
		}
	}
	return false
}

func workspaceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, os.ErrExist):
		writeError(w, http.StatusConflict, "a file or folder with this name already exists")
	case errors.Is(err, errNotRegular), errors.Is(err, syscall.ENXIO):
		writeError(w, http.StatusBadRequest, errNotRegular.Error())
	case escapesRoot(err):
		writeError(w, http.StatusBadRequest, "invalid path")
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func (a *API) handleWorkspaceList(w http.ResponseWriter, r *http.Request) {
	root, rel, ok := a.workspacePath(w, r, true)
	if !ok {
		return
	}
	defer root.Close()
	dir, err := root.Open(rel)
	if err != nil {
		workspaceError(w, err)
		return
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		workspaceError(w, err)
		return
	}
	out := make([]workspaceEntry, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if strings.HasPrefix(e.Name(), uploadPrefix) {
			// Not written to since this server started, so its upload is over.
			if info.ModTime().Before(serverStart) {
				_ = root.Remove(filepath.Join(rel, e.Name()))
			}
			continue
		}
		entry := workspaceEntry{Name: e.Name(), Type: "file", Size: info.Size(), Modified: info.ModTime()}
		if info.IsDir() {
			entry.Type = "dir"
			entry.Size = 0
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleWorkspaceRead(w http.ResponseWriter, r *http.Request) {
	root, rel, ok := a.workspacePath(w, r, false)
	if !ok {
		return
	}
	defer root.Close()
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		workspaceError(w, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		workspaceError(w, err)
		return
	}
	if info.IsDir() {
		writeError(w, http.StatusBadRequest, "path is a directory")
		return
	}
	if !info.Mode().IsRegular() {
		writeError(w, http.StatusBadRequest, "not a regular file")
		return
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".json", ".jsonl":
		w.Header().Set("Content-Type", "application/json")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	if r.URL.Query().Get("download") != "" {
		name := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(info.Name())
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	_, _ = io.Copy(w, f)
}

// uploadTarget returns the file that a write to rel replaces, behind any
// symlinks, and the mode it has or gets.
func uploadTarget(root *os.Root, rel string) (string, os.FileMode, error) {
	mode := os.FileMode(0o600)
	if info, err := root.Stat(rel); err == nil && !info.Mode().IsRegular() {
		return "", 0, errNotRegular
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return "", 0, err
		}
		if !info.Mode().IsRegular() {
			return "", 0, errNotRegular
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", 0, err
	}
	for range 8 { // the most links os.Root follows
		link, err := root.Readlink(rel)
		if err != nil {
			break
		}
		// filepath.Join would drop a ".." that has to go through a linked directory.
		dir, _ := filepath.Split(rel)
		rel = dir + link
	}
	return rel, mode, nil
}

func (a *API) handleWorkspaceWrite(w http.ResponseWriter, r *http.Request) {
	root, rel, ok := a.workspacePath(w, r, false)
	if !ok {
		return
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		workspaceError(w, err)
		return
	}
	target, mode, name := rel, os.FileMode(0o600), rel
	if r.URL.Query().Get("create") == "" {
		var err error
		if target, mode, err = uploadTarget(root, rel); err != nil {
			workspaceError(w, err)
			return
		}
		dir, _ := filepath.Split(target)
		name = dir + uploadPrefix + rand.Text()
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		workspaceError(w, err)
		return
	}
	if mode != 0o600 {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = io.Copy(f, http.MaxBytesReader(w, r.Body, maxWorkspaceUploadBytes))
	}
	own, _ := f.Stat()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && name != target {
		err = root.Rename(name, target)
	}
	if err != nil {
		// Another upload can have replaced a file made with create.
		if now, lerr := root.Lstat(name); lerr == nil && os.SameFile(own, now) {
			_ = root.Remove(name)
		}
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		writeError(w, http.StatusRequestTimeout, "the upload stalled")
		return
	}
	if err != nil {
		workspaceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleWorkspaceDelete(w http.ResponseWriter, r *http.Request) {
	root, rel, ok := a.workspacePath(w, r, false)
	if !ok {
		return
	}
	defer root.Close()
	err := root.Remove(rel)
	if errors.Is(err, os.ErrExist) { // what Go calls a folder that is not empty
		writeError(w, http.StatusConflict, "the folder is not empty")
		return
	}
	if err != nil {
		workspaceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleWorkspaceMkdir(w http.ResponseWriter, r *http.Request) {
	root, rel, ok := a.workspacePath(w, r, false)
	if !ok {
		return
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
		workspaceError(w, err)
		return
	}
	if err := root.Mkdir(rel, 0o700); err != nil {
		workspaceError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
