package web

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
)

//go:embed all:dist
var webDist embed.FS

func Handler() http.Handler {
	distFS, _ := fs.Sub(webDist, "dist")
	index, _ := fs.ReadFile(distFS, "index.html")
	fileServer := http.FileServer(http.FS(distFS))
	return &spaHandler{fs: distFS, fileServer: fileServer, scriptPolicy: scriptPolicy(index)}
}

var inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// scriptPolicy lets the web UI run its own files and the inline script of
// index.html, and no other script, javascript: addresses included.
func scriptPolicy(index []byte) string {
	policy := "script-src 'self'"
	for _, m := range inlineScript.FindAllSubmatch(index, -1) {
		sum := sha256.Sum256(m[1])
		policy += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	return policy
}

type spaHandler struct {
	fs           fs.FS
	fileServer   http.Handler
	scriptPolicy string
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Added, as browsers enforce this policy and the server's own one.
	w.Header().Add("Content-Security-Policy", h.scriptPolicy)
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" {
		path = "index.html"
	}
	if _, err := fs.Stat(h.fs, path); err != nil {
		r.URL.Path = "/"
	}
	h.fileServer.ServeHTTP(w, r)
}
