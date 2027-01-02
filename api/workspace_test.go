package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func workspaceDoHelper(t *testing.T, dir string) func(string, string, string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	a := New(nil, nil, 1, 1, WithDataDir(dir))
	a.registerWorkspaceRoutes(mux)
	return func(method, url, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, url, strings.NewReader(body)))
		return rec
	}
}

func TestWorkspace(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)

	if c := do("PUT", "/api/workspace/file?path=a/b.txt", "hi").Code; c != 204 {
		t.Fatalf("put: %d", c)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "a", "b.txt")); string(b) != "hi" {
		t.Fatalf("content %q", b)
	}
	if rec := do("GET", "/api/workspace/file?path=a/b.txt", ""); rec.Body.String() != "hi" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("get: %q %s", rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	if rec := do("GET", "/api/workspace?path=a", ""); !strings.Contains(rec.Body.String(), `"b.txt"`) {
		t.Fatalf("list: %s", rec.Body.String())
	}
	if c := do("POST", "/api/workspace/mkdir?path=new", "").Code; c != 201 {
		t.Fatalf("mkdir: %d", c)
	}
	for _, p := range []string{"../x", "a/../../x", "/etc/passwd"} {
		if c := do("PUT", "/api/workspace/file?path="+p, "x").Code; c != 400 {
			t.Fatalf("traversal %q: %d", p, c)
		}
	}
	if c := do("DELETE", "/api/workspace/file?path=", "").Code; c != 400 {
		t.Fatalf("delete root: %d", c)
	}
	if c := do("DELETE", "/api/workspace/file?path=a/b.txt", "").Code; c != 204 {
		t.Fatalf("delete: %d", c)
	}
	if c := do("GET", "/api/workspace/file?path=a/b.txt", "").Code; c != 404 {
		t.Fatalf("get missing: %d", c)
	}
}

func TestWorkspaceStalledUpload(t *testing.T) {
	mux := http.NewServeMux()
	New(nil, nil, 1, 1, WithDataDir(t.TempDir())).registerWorkspaceRoutes(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "PUT /api/workspace/file?path=a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusRequestTimeout {
		t.Errorf("stalled upload: %d, want %d", res.StatusCode, http.StatusRequestTimeout)
	}
}

func TestWorkspaceBrokenUploadKeepsFile(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	New(nil, nil, 1, 1, WithDataDir(dir)).registerWorkspaceRoutes(mux)
	put := func(url string, body io.Reader) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("PUT", url, body))
		return rec.Code
	}
	ws := filepath.Join(dir, "workspace")
	if c := put("/api/workspace/file?path=a.txt", strings.NewReader("old")); c != 204 {
		t.Fatalf("put: %d", c)
	}
	broken := func() io.Reader {
		return io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
	}
	for _, u := range []string{"a.txt", "new.txt", "new2.txt&create=1"} {
		if c := put("/api/workspace/file?path="+u, broken()); c != 500 {
			t.Errorf("broken upload of %s: %d, want 500", u, c)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "a.txt")); string(b) != "old" {
		t.Errorf("a.txt after a broken upload: %q, want %q", b, "old")
	}
	entries, err := os.ReadDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("a broken upload left files behind: %v", entries)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestWorkspaceBrokenCreateKeepsNewerFile(t *testing.T) {
	dir := t.TempDir()
	mux := http.NewServeMux()
	New(nil, nil, 1, 1, WithDataDir(dir)).registerWorkspaceRoutes(mux)
	put := func(url string, body io.Reader) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("PUT", url, body))
		return rec.Code
	}
	broken := readerFunc(func([]byte) (int, error) {
		if c := put("/api/workspace/file?path=a.txt", strings.NewReader("complete")); c != 204 {
			t.Errorf("the other upload: %d", c)
		}
		return 0, io.ErrUnexpectedEOF
	})
	if c := put("/api/workspace/file?create=1&path=a.txt", broken); c != 500 {
		t.Errorf("broken create: %d, want 500", c)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "workspace", "a.txt")); string(b) != "complete" {
		t.Errorf("the file of the other upload: %q %v", b, err)
	}
}

func TestWorkspaceDeleteFolderNotEmpty(t *testing.T) {
	do := workspaceDoHelper(t, t.TempDir())
	do("PUT", "/api/workspace/file?path=sub/a.txt", "x")
	if rec := do("DELETE", "/api/workspace/file?path=sub", ""); rec.Code != 409 || !strings.Contains(rec.Body.String(), "not empty") {
		t.Errorf("delete a folder with a file in it: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWorkspaceCreateRefusesTakenName(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=a.txt", "old")
	do("POST", "/api/workspace/mkdir?path=sub", "")
	for _, p := range []string{"a.txt", "sub"} {
		if rec := do("PUT", "/api/workspace/file?create=1&path="+p, ""); rec.Code != 409 {
			t.Errorf("create %s: %d %s, want 409", p, rec.Code, rec.Body.String())
		}
		if rec := do("POST", "/api/workspace/mkdir?path="+p, ""); rec.Code != 409 {
			t.Errorf("mkdir %s: %d %s, want 409", p, rec.Code, rec.Body.String())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "a.txt")); string(b) != "old" {
		t.Errorf("a.txt: %q, want %q", b, "old")
	}
	if c := do("PUT", "/api/workspace/file?create=1&path=x/b.txt", "new").Code; c != 204 {
		t.Errorf("create x/b.txt: %d", c)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "x", "b.txt")); string(b) != "new" {
		t.Errorf("x/b.txt: %q", b)
	}
}

func TestWorkspaceInterruptedUploadLeftovers(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=a.txt", "x")
	ws := filepath.Join(dir, "workspace")
	before := filepath.Join(ws, uploadPrefix+"BEFORE")
	running := filepath.Join(ws, uploadPrefix+"RUNNING")
	for _, p := range []string{before, running} {
		if err := os.WriteFile(p, []byte("part"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := serverStart.Add(-time.Minute)
	if err := os.Chtimes(before, old, old); err != nil {
		t.Fatal(err)
	}
	if body := do("GET", "/api/workspace", "").Body.String(); strings.Contains(body, uploadPrefix) || !strings.Contains(body, "a.txt") {
		t.Errorf("list: %s", body)
	}
	if _, err := os.Stat(before); !os.IsNotExist(err) {
		t.Errorf("the leftover of an earlier run is still there: %v", err)
	}
	if _, err := os.Stat(running); err != nil {
		t.Errorf("a running upload was removed: %v", err)
	}
}

func TestWorkspaceReadJSON(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=data.json", `{"key":"val"}`)
	rec := do("GET", "/api/workspace/file?path=data.json", "")
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type: want application/json, got %s", ct)
	}
}

func TestWorkspaceReadDownload(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=report.txt", "data")
	rec := do("GET", "/api/workspace/file?path=report.txt&download=1", "")
	disp := rec.Header().Get("Content-Disposition")
	if !strings.Contains(disp, "report.txt") {
		t.Fatalf("content-disposition: %s", disp)
	}
}

func TestWorkspaceReadDirectory(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("POST", "/api/workspace/mkdir?path=subdir", "")
	rec := do("GET", "/api/workspace/file?path=subdir", "")
	if rec.Code != 400 {
		t.Fatalf("read dir: want 400, got %d", rec.Code)
	}
}

func TestWorkspaceListRoot(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=top.txt", "x")
	rec := do("GET", "/api/workspace", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "top.txt") {
		t.Fatalf("list root: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWorkspaceListMissing(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	rec := do("GET", "/api/workspace?path=nonexistent", "")
	if rec.Code != 404 {
		t.Fatalf("list missing: want 404, got %d", rec.Code)
	}
}

func TestWorkspaceDeleteMissing(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	rec := do("DELETE", "/api/workspace/file?path=nope.txt", "")
	if rec.Code != 404 {
		t.Fatalf("delete missing: want 404, got %d", rec.Code)
	}
}

func TestWorkspaceMkdirMissingPath(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	rec := do("POST", "/api/workspace/mkdir?path=", "")
	if rec.Code != 400 {
		t.Fatalf("mkdir no path: want 400, got %d", rec.Code)
	}
}

func TestWorkspaceReadMissingPath(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	rec := do("GET", "/api/workspace/file?path=", "")
	if rec.Code != 400 {
		t.Fatalf("read no path: want 400, got %d", rec.Code)
	}
}

func TestWorkspaceWriteMissingPath(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	rec := do("PUT", "/api/workspace/file?path=", "data")
	if rec.Code != 400 {
		t.Fatalf("write no path: want 400, got %d", rec.Code)
	}
}

func TestWorkspaceRootedUnderDataDir(t *testing.T) {
	dir := t.TempDir()
	secrets := map[string]string{
		"auth.json":                    `{"password_hash":"x"}`,
		"identity.key":                 "key",
		"traffic/_ca/mitmproxy-ca.pem": "pem",
	}
	for name, body := range secrets {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	do := workspaceDoHelper(t, dir)

	rec := do("GET", "/api/workspace", "")
	if rec.Code != 200 || rec.Body.String() != "[]\n" {
		t.Fatalf("list root: %d %q", rec.Code, rec.Body.String())
	}
	info, err := os.Stat(filepath.Join(dir, "workspace"))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace dir: %v %v", info, err)
	}

	for _, p := range []string{"auth.json", "identity.key", "traffic/_ca/mitmproxy-ca.pem"} {
		if c := do("GET", "/api/workspace/file?path="+p, "").Code; c != 404 {
			t.Errorf("read %s: %d", p, c)
		}
		if c := do("DELETE", "/api/workspace/file?path="+p, "").Code; c != 404 {
			t.Errorf("delete %s: %d", p, c)
		}
	}
	if c := do("GET", "/api/workspace?path=traffic/_ca", "").Code; c != 404 {
		t.Errorf("list traffic/_ca: %d", c)
	}
	for _, p := range []string{"../auth.json", "../identity.key", "../traffic/_ca/mitmproxy-ca.pem", "a/../../auth.json"} {
		for _, m := range []string{"GET", "PUT", "DELETE"} {
			if c := do(m, "/api/workspace/file?path="+p, "x").Code; c != 400 {
				t.Errorf("%s %s: %d", m, p, c)
			}
		}
		if c := do("POST", "/api/workspace/mkdir?path="+p, "").Code; c != 400 {
			t.Errorf("mkdir %s: %d", p, c)
		}
	}
	if c := do("GET", "/api/workspace?path=..", "").Code; c != 400 {
		t.Errorf("list ..: %d", c)
	}

	if c := do("PUT", "/api/workspace/file?path=auth.json", "mine").Code; c != 204 {
		t.Fatalf("put workspace auth.json: %d", c)
	}
	for name, body := range secrets {
		if b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); string(b) != body {
			t.Errorf("%s changed: %q", name, b)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "auth.json")); string(b) != "mine" {
		t.Fatalf("workspace auth.json: %q", b)
	}
}

func TestWorkspaceSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	do := workspaceDoHelper(t, dir)
	do("POST", "/api/workspace/mkdir?path=sub", "")
	ws := filepath.Join(dir, "workspace")
	if err := os.Symlink(filepath.Join(dir, "auth.json"), filepath.Join(ws, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(ws, "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../auth.json", filepath.Join(ws, "sub", "rel.json")); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"link.json", "out/auth.json", "sub/rel.json"} {
		if rec := do("GET", "/api/workspace/file?path="+p, ""); rec.Code != 400 || strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("read %s: %d %q", p, rec.Code, rec.Body.String())
		}
		if c := do("PUT", "/api/workspace/file?path="+p, "pwned").Code; c != 400 {
			t.Errorf("write %s: %d", p, c)
		}
	}
	if c := do("DELETE", "/api/workspace/file?path=out/auth.json", "").Code; c != 400 {
		t.Errorf("delete through symlink: %d", c)
	}
	if c := do("GET", "/api/workspace?path=out", "").Code; c != 400 {
		t.Errorf("list through symlink: %d", c)
	}
	if c := do("POST", "/api/workspace/mkdir?path=out/x", "").Code; c != 400 {
		t.Errorf("mkdir through symlink: %d", c)
	}
	if c := do("DELETE", "/api/workspace/file?path=link.json", "").Code; c != 204 {
		t.Errorf("delete link: %d", c)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "auth.json")); string(b) != "secret" {
		t.Fatalf("auth.json changed: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "x")); !os.IsNotExist(err) {
		t.Fatalf("mkdir escaped: %v", err)
	}
}

func TestWorkspaceSymlinkInside(t *testing.T) {
	dir := t.TempDir()
	do := workspaceDoHelper(t, dir)
	do("PUT", "/api/workspace/file?path=notes/a.txt", "inside")
	if err := os.Symlink("notes/a.txt", filepath.Join(dir, "workspace", "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if rec := do("GET", "/api/workspace/file?path=alias.txt", ""); rec.Code != 200 || rec.Body.String() != "inside" {
		t.Fatalf("read inside link: %d %q", rec.Code, rec.Body.String())
	}
	if err := os.Symlink("notes", filepath.Join(dir, "workspace", "dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../alias.txt", filepath.Join(dir, "workspace", "notes", "back.txt")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"alias.txt", "dir/back.txt"} {
		if c := do("PUT", "/api/workspace/file?path="+p, "via "+p).Code; c != 204 {
			t.Fatalf("write %s: %d", p, c)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "notes", "a.txt")); string(b) != "via "+p {
			t.Errorf("notes/a.txt after writing %s: %q", p, b)
		}
		if fi, err := os.Lstat(filepath.Join(dir, "workspace", filepath.FromSlash(p))); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no longer a link: %v %v", p, fi, err)
		}
	}
}
