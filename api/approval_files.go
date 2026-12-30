package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
)

// maxShownFile bounds how much of a file the operator can read before
// approving the call that uses it.
const maxShownFile = 64 << 10

// gateRecord is what the gate found for a command and the command lines its
// config files run: the files it read, the paths it looked at where there
// was none to read, and what the wildcards matched.
type gateRecord struct {
	files   []gateFile
	missing map[string]bool
	globs   []gateGlob
}

// gateFile is a file the gate read: what it held, or why it was not read,
// and whether it is a systemFile.
type gateFile struct {
	path   string
	data   []byte
	system bool
	err    error
}

// gateGlob is a name with a wildcard and the files it matched.
type gateGlob struct {
	pattern string
	matches []string
}

func (r *gateRecord) miss(path string) {
	if r.missing == nil {
		r.missing = map[string]bool{}
	}
	r.missing[path] = true
}

// ApprovalFile is a file a held shell command runs or reads, as the gate
// read it: its size and hash, or in Note why it has none. text is the start
// of a text file.
type ApprovalFile struct {
	Path   string `json:"path"`
	Size   int    `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Note   string `json:"note,omitempty"`
	text   string
}

func (f gateFile) approvalFile() ApprovalFile {
	switch {
	case errors.Is(f.err, errTooLarge):
		return ApprovalFile{Path: f.path, Note: "larger than 1 MiB, content not checked"}
	case f.err != nil:
		return ApprovalFile{Path: f.path, Note: "missing or not readable"}
	}
	sum := sha256.Sum256(f.data)
	af := ApprovalFile{Path: f.path, Size: len(f.data), SHA256: hex.EncodeToString(sum[:])}
	if bytes.IndexByte(f.data, 0) < 0 {
		af.text = string(f.data[:min(len(f.data), maxShownFile)])
	}
	return af
}

// heldFiles is what a shell command waiting for approval runs or reads:
// files are shown to the operator, with notes on why others may run, and
// sameName when a cd made several of one name count; unread are the commands
// that run a script the gate does not read; unlisted are system
// files, which only a link to them can change for the command, and paths
// where the gate found no file.
type heldFiles struct {
	ws              Workspace
	files, unlisted []ApprovalFile
	globs           []gateGlob
	notes, unread   []string
	sameName        bool
}

// held is what the gate found for c. It runs before the check's time is up.
func (c shellCommand) held() heldFiles {
	h := heldFiles{ws: c.ws, globs: c.record.globs}
	for _, f := range c.record.files {
		list := &h.files
		if f.system {
			list = &h.unlisted
		}
		if af := f.approvalFile(); !slices.Contains(*list, af) {
			*list = append(*list, af)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.record.missing)) {
		h.unlisted = append(h.unlisted, gateFile{path: p, err: fs.ErrNotExist}.approvalFile())
	}
	if len(h.files) > 0 {
		h.notes, h.sameName = c.warnings(h.files), c.sameName(h.files)
	}
	h.unread = c.unreadScripts()
	return h
}

// scriptProgram is a program that runs a script the gate does not read: the
// one after an option in files, or in the same word as it or after =, and
// with operand the first argument that is no option. A short option in
// files may follow those in flags in one word, as in sed -nf.
type scriptProgram struct {
	names   []string
	files   []string
	flags   string
	operand bool
}

var scriptPrograms = []scriptProgram{
	{names: []string{"awk", "gawk", "mawk", "nawk"}, files: []string{"-f", "-E", "-i", "--file", "--exec", "--include"}, flags: "bcCghknNOPrsStV"},
	{names: []string{"sed", "gsed"}, files: []string{"-f", "--file"}, flags: "nErsuz"},
	{names: []string{"vim", "vi", "nvim", "gvim", "view", "ex", "vimdiff"}, files: []string{"-S", "-s"}, flags: "bdmMnRvyZ"},
	{names: []string{"lua", "luajit", "lua5.1", "lua5.2", "lua5.3", "lua5.4", "tclsh", "wish", "Rscript", "julia", "guile", "gnuplot", "groovy", "elixir"}, operand: true},
	{names: []string{"gdb"}, files: []string{"-x", "-ix", "--command", "--init-command"}},
	{names: []string{"make", "gmake"}, files: []string{"-f", "--file", "--makefile"}, flags: "bBdeikLnpqrRsStvw"},
	{names: []string{"msfconsole"}, files: []string{"-r", "--resource"}, flags: "aqLn"},
	{names: []string{"psql"}, files: []string{"-f", "--file"}, flags: "aAbeEnqsStwWxXz0"},
	{names: []string{"R"}, files: []string{"-f", "--file"}},
	{names: []string{"pwsh"}, files: []string{"-f", "-File", "-file"}},
}

// script is the script args have p run, or empty.
func (p scriptProgram) script(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if p.operand {
			switch {
			case a == "-e" || a == "-E" || a == "-l":
				i++
			case !strings.HasPrefix(a, "-"):
				return a
			}
			continue
		}
		for _, f := range p.files {
			if script := optionValue(a, f, p.flags, args[i+1:]); script != "" {
				return script
			}
		}
	}
	return ""
}

// optionValue is the value a gives option, or that the word after it, the
// first of next, does: a is option, a long one's abbreviation or option=value,
// or a short one's word with other flags before it or the value after it.
func optionValue(a, option, flags string, next []string) string {
	var val string
	switch {
	case a == option:
	case strings.HasPrefix(a, "--"):
		name, v, _ := strings.Cut(a, "=")
		if len(name) < 4 || !strings.HasPrefix(option, name) {
			return ""
		}
		val = v
	case strings.HasPrefix(a, "-") && len(option) == 2:
		before, v, ok := strings.Cut(a[1:], option[1:])
		if !ok || strings.Trim(before, flags) != "" {
			return ""
		}
		val = v
	default:
		return ""
	}
	if val == "" && len(next) > 0 && !strings.HasPrefix(next[0], "-") {
		val = next[0]
	}
	return val
}

// maxUnread and maxUnreadName bound the list unreadScripts makes.
const (
	maxUnread     = 8
	maxUnreadName = 256
)

// unreadScripts lists, as program and script, what c has programs run that
// the gate does not read, as far as the command's own words tell.
func (c shellCommand) unreadScripts() []string {
	var out []string
	for _, l := range c.lines {
		segs, _ := c.cache.parse(l, false)
		for _, seg := range segs {
			cmds, _ := commands(seg.words)
			for _, cm := range cmds {
				if c.ctx.Err() != nil || len(out) == maxUnread {
					return out
				}
				for _, p := range scriptPrograms {
					if !hasName(cm.prog, p.names...) {
						continue
					}
					if script := p.script(cm.args); script != "" && !slices.ContainsFunc(c.notes, func(n gateScript) bool { return n.name == script }) {
						name := filepath.Base(cm.prog) + " " + script
						if len(name) > maxUnreadName {
							name = strings.ToValidUTF8(name[:maxUnreadName], "") + "..."
						}
						if !slices.Contains(out, name) {
							out = append(out, name)
						}
					}
				}
			}
		}
	}
	return out
}

// warnings are why other files than files, those listed for c, may run, as
// far as the command's own words tell.
func (c shellCommand) warnings(files []ApprovalFile) []string {
	var words []string
	for _, l := range slices.Concat(c.lines, c.cfgLines) {
		segs, _ := c.cache.parse(l, false)
		for _, seg := range segs {
			words = append(words, seg.words...)
		}
	}
	c.outer = c.cfgLines
	var writes, relative bool
	for _, f := range files {
		if c.ctx.Err() != nil {
			break
		}
		name := filepath.Base(f.Path)
		names := func(w string) bool {
			ok, _ := filepath.Match(filepath.Base(w), name)
			return ok || strings.HasSuffix(w, name)
		}
		dirs := strings.Split(strings.TrimPrefix(f.Path, c.ws.Cwd+"/"), "/")
		dirs = dirs[:len(dirs)-1]
		writes = writes || c.writesWith(name, func(cm command) bool {
			switch {
			case hasName(cm.prog, "find"):
				return slices.ContainsFunc(cm.args, func(a string) bool { return slices.Contains([]string{"-exec", "-execdir", "-ok", "-delete"}, a) })
			case hasName(cm.prog, "mv", "cp", "ln", "rsync"):
				return slices.ContainsFunc(cm.args, func(a string) bool { return slices.Contains(dirs, filepath.Base(a)) })
			case hasName(cm.prog, "sed"):
				return slices.ContainsFunc(cm.args, func(a string) bool { return strings.HasPrefix(a, "-i") }) && slices.ContainsFunc(cm.args, names)
			}
			return hasName(cm.prog, unpackers...)
		})
		relative = relative || slices.ContainsFunc(words, func(w string) bool { return !filepath.IsAbs(w) && names(w) })
	}
	var out []string
	if writes {
		out = append(out, "The command writes one of them, or may, so its content can change before it runs.")
	}
	if relative && (c.lost || c.full) {
		out = append(out, "The check could not tell every directory the command goes to, so a file that is not listed may run instead.")
	}
	if slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, "PATH=") }) {
		out = append(out, "The command sets PATH, so a program it runs by name may be another one than usual.")
	}
	return out
}

// sameName reports whether files holds several files of one name because the
// command changes directory.
func (c shellCommand) sameName(files []ApprovalFile) bool {
	return slices.ContainsFunc(files, func(f ApprovalFile) bool {
		return c.extras[f.Path] && slices.ContainsFunc(files, func(o ApprovalFile) bool {
			return o.Path != f.Path && filepath.Base(o.Path) == filepath.Base(f.Path)
		})
	})
}

// changed lists the files of h that no longer read, as the command's user,
// as they did, and the wildcards that match other files.
func (h heldFiles) changed(ctx context.Context) ([]string, error) {
	return untilDone(ctx, func() []string {
		var out []string
		for _, g := range h.globs {
			if ctx.Err() != nil {
				return nil
			}
			if now, ok := h.ws.glob(ctx, g.pattern); !ok || !slices.Equal(shellMatches(g.pattern, now), shellMatches(g.pattern, g.matches)) {
				out = append(out, g.pattern)
			}
		}
		for _, f := range slices.Concat(h.unlisted, h.files) {
			if ctx.Err() != nil {
				return nil
			}
			data, err := readGateFile(f.Path, h.ws)
			if now := (gateFile{path: f.Path, data: data, err: err}).approvalFile(); now.SHA256 != f.SHA256 || now.Note != f.Note {
				out = append(out, f.Path)
			}
		}
		return out
	})
}

// untilDone is what read returns, or an error once ctx ends, even while read
// hangs, or when read panics.
func untilDone(ctx context.Context, read func() []string) ([]string, error) {
	type result struct {
		out []string
		err error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			if p := recover(); p != nil {
				slog.Error("reading an approved call's files again", "panic", p, "stack", string(debug.Stack()))
				r.err = errors.New("the check failed")
			}
			done <- r
		}()
		r.out = read()
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, r.err
		}
		return r.out, ctx.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// shellMatches is matches without the names starting with a dot, which the
// shell leaves out unless pattern has the dot too.
func shellMatches(pattern string, matches []string) []string {
	if strings.HasPrefix(filepath.Base(pattern), ".") {
		return matches
	}
	return slices.DeleteFunc(slices.Clone(matches), func(m string) bool { return strings.HasPrefix(filepath.Base(m), ".") })
}

// handleApprovalFiles returns the text of the files a waiting call runs or
// reads, up to maxShownFile of each and leaving out binary files, as it was
// when the call was made.
func (a *API) handleApprovalFiles(w http.ResponseWriter, r *http.Request) {
	call := a.approvals.call(r.PathValue("id"))
	if call == nil {
		writeError(w, http.StatusNotFound, "the tool call is no longer waiting for this approval")
		return
	}
	type fileText struct {
		Path      string `json:"path"`
		Text      string `json:"text"`
		Truncated bool   `json:"truncated"`
	}
	out := []fileText{}
	for _, f := range call.files {
		if f.SHA256 != "" && (f.text != "" || f.Size == 0) {
			out = append(out, fileText{f.Path, f.text, len(f.text) < f.Size})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
