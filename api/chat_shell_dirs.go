package api

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// around is where the gate looks for a relative path. dirs are the
// directories the command may be in, the one it starts in first, and homes
// what HOME may be; lookups is what stat found, and dirLookups and
// fileLookups how often it asked for a cd and for a file; extras are the
// files extra adds to the reads, of extraBytes in all; lost is set when a cd
// goes where the gate cannot tell, full when it goes to more directories
// than it looks in, skipped when it leaves out a file of one it does look
// in, and tilde for a quoted ~ in the command.
type around struct {
	dirs, homes                []string
	lookups                    map[string]fs.FileInfo
	dirLookups, fileLookups    int
	extras                     map[string]bool
	extraBytes                 int
	lost, full, skipped, tilde bool
}

// maxVisited bounds how many directories the gate looks in for a relative
// path, maxDirPath how long the path of one may be, maxLookups how many
// directories and how many files it looks for there, and maxExtraReads how
// many files it reads there.
const (
	maxVisited    = 16
	maxDirPath    = 1024
	maxLookups    = 256
	maxExtraReads = 64
)

// dirWord matches a directory given below ~, a variable or a substitution.
var dirWord = regexp.MustCompile(`^(?:(~)|\$(\(\))|\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?)(/.*)?$`)

var (
	// runsAgain matches what makes a later cd come before an earlier one.
	runsAgain = regexp.MustCompile(`\bdone\b|\bfunction\b|\(\s*\)`)
	// ownVar matches a variable a script sets to its own directory.
	ownVar = regexp.MustCompile(`\b([A-Za-z_]\w*)="?\$\([^\n]*\bdirname\b`)
	// quotedTilde matches a ~ the shell may leave as it is.
	quotedTilde = regexp.MustCompile(`['"\\]~`)
)

// stat is what the command finds at path, asked once, or nil; count is the
// lookups it is one of, and it reports false when the gate does not look.
func (c *shellCommand) stat(path string, count *int) (fs.FileInfo, bool) {
	fi, done := c.lookups[path]
	if done {
		return fi, true
	}
	if *count == maxLookups || len(path) > maxDirPath || c.ctx.Err() != nil {
		return nil, false
	}
	*count++
	if c.lookups == nil {
		c.lookups = map[string]fs.FileInfo{}
	}
	found, err := statAs(c.ws, path, os.Stat)
	if err != nil {
		found = nil
	}
	c.lookups[path] = found
	return found, true
}

// below are the paths p may be from dir: as the text says, and as the kernel
// takes a .. past a symlink.
func below(dir, p string) []string {
	if filepath.IsAbs(p) {
		return []string{p}
	}
	raw := strings.TrimSuffix(dir, "/") + "/" + p
	if !strings.Contains(raw, "..") {
		return []string{filepath.Clean(raw)}
	}
	return []string{filepath.Clean(raw), raw}
}

// visitAll visits texts, command lines or the text of script, and again when
// they hold a loop or a function, which may go on from where a later cd led.
func (c *shellCommand) visitAll(texts []string, script string) {
	c.tilde = c.tilde || slices.ContainsFunc(texts, quotedTilde.MatchString)
	rounds := 1
	if slices.ContainsFunc(texts, runsAgain.MatchString) {
		rounds = 2
	}
	for range rounds {
		for _, t := range texts {
			c.visit(t, script)
		}
	}
}

// visit adds to c.dirs the directories a cd or pushd in text, a command line
// or the script at path script, may lead to from any of them, and to c.homes
// what it sets HOME to. It does not ask which of them run, or in which
// order: the start directory stays, so what it leaves out or adds only
// changes which other files are read as well.
func (c *shellCommand) visit(text, script string) {
	if c.ws.Cwd == "" || !strings.Contains(text, "cd") && !strings.Contains(text, "pushd") && !strings.Contains(text, "HOME=") && !strings.Contains(text, "CDPATH") {
		return
	}
	segs, _ := c.cache.parse(text, false)
	var vars *shellVars
	owned := map[string]bool{}
	if script != "" {
		for _, m := range ownVar.FindAllStringSubmatch(text, -1) {
			owned[m[1]] = true
		}
	}
	for i, seg := range segs {
		for k, w := range seg.words {
			if k&255 == 0 && c.ctx.Err() != nil {
				return
			}
			c.lost = c.lost || strings.HasPrefix(w, "CDPATH")
			dirs := &c.dirs
			p, home := strings.CutPrefix(w, "HOME=")
			if home {
				dirs = &c.homes
			} else if w != "cd" && w != "pushd" {
				continue
			} else if n := slices.IndexFunc(seg.words[k+1:], func(a string) bool { return !strings.HasPrefix(a, "-") }); n >= 0 {
				p = seg.words[k+1+n]
			} else {
				p = "~"
			}
			targets := c.cdTargets(p, text, script, segs, i, owned, &vars)
			c.lost = c.lost || !home && len(targets) == 0
			for _, t := range targets {
				found := home
				for _, from := range slices.Clone(c.dirs) {
					d := below(from, t)[0]
					// Only a path that names it leaves the workspace.
					if !filepath.IsAbs(t) && within(from, c.ws.Root) && !within(d, c.ws.Root) {
						continue
					}
					fi, looked := c.stat(d+"/.", &c.dirLookups)
					found = found || fi != nil
					c.full = c.full || !looked
					switch {
					case fi == nil || slices.Contains(*dirs, d):
					case len(*dirs) == maxVisited:
						c.full = true
					default:
						*dirs = append(*dirs, d)
					}
				}
				c.lost = c.lost || !found
			}
		}
	}
}

// cdTargets are the directories p, the operand of a cd in segs[i], may name,
// as far as the gate can tell. owned are the variables a script sets to its
// own directory, and vars keeps what text assigns.
func (c *shellCommand) cdTargets(p, text, script string, segs []segment, i int, owned map[string]bool, vars **shellVars) []string {
	m := dirWord.FindStringSubmatch(p)
	if m == nil {
		return []string{p}
	}
	var out []string
	switch {
	case m[1] != "" || m[3] == "HOME":
		if c.tilde {
			out = append(out, p)
		}
		for _, h := range c.homes {
			out = append(out, h+m[4])
		}
	case m[3] == "PWD" || m[2] != "" && slices.ContainsFunc(segs[i].substs, func(r [2]int) bool { return slices.Equal(segs[r[0]].words, []string{"pwd"}) }):
		out = append(out, "."+m[4])
	case m[2] != "" && script != "" && slices.ContainsFunc(segs[i].raw, func(r string) bool { return strings.Contains(r, "dirname") }), owned[m[3]]:
		out = append(out, filepath.Dir(script)+m[4])
	case m[2] == "":
		if *vars == nil {
			scan := hostScan{ctx: c.ctx, cache: c.cache, ws: c.ws, top: text, literal: true, gate: c, read: func(string) ([]byte, bool) { return nil, false }}
			*vars = scan.lineVars(text, segs, nil)
		}
		vals, _ := (&varScope{vars: *vars, seg: i}).lookup(m[3])
		c.full = c.full || len(vals) > maxVisited
		for _, v := range vals[:min(len(vals), maxVisited)] {
			out = append(out, v+m[4])
		}
	}
	return out
}

// extra reports whether path is a file outside the paths the gate reads in
// any case that it reads too, since the command may find it where a cd led.
// One it has to leave out sets skipped, which blocks the command.
func (c *shellCommand) extra(path string) bool {
	if c.extras[path] {
		return true
	}
	fi, looked := c.stat(path, &c.fileLookups)
	c.skipped = c.skipped || !looked
	if fi == nil || fi.IsDir() {
		c.record.miss(path)
		return false
	}
	// One that is too large is read no further than that.
	size := 0
	if fi.Size() <= maxConfigFileSize {
		size = int(fi.Size())
	}
	f, err := c.ws.open(path, false)
	if errors.Is(err, fs.ErrPermission) {
		c.record.miss(path)
		return false
	}
	if err == nil {
		f.Close()
	}
	if len(c.extras) == maxExtraReads || c.extraBytes+size > maxGateBytes {
		c.skipped = true
		return false
	}
	if c.extras == nil {
		c.extras = map[string]bool{}
	}
	c.extras[path] = true
	c.extraBytes += size
	return true
}

// elsewhere are the paths w may be from the directories the command may be
// in, and below what HOME may be.
func (c *shellCommand) elsewhere(w string) []string {
	var out []string
	if rest, ok := strings.CutPrefix(w, "~/"); ok {
		for _, h := range c.homes {
			out = append(out, filepath.Join(h, rest))
		}
	}
	if !filepath.IsAbs(w) && (c.tilde || !strings.HasPrefix(w, "~")) {
		for _, d := range c.dirs {
			out = append(out, below(d, w)...)
		}
	}
	return out
}

// alternatives is paths, which w names from the start directory, and those
// of others that are files. When the first of paths does not exist, only the
// others count, unless the command may go where the gate does not look or
// may write a file of that name.
func (c *shellCommand) alternatives(w string, paths, others []string) []string {
	out := slices.Clip(paths)
	for _, p := range others {
		if !slices.Contains(out, p) && c.extra(p) {
			out = append(out, p)
		}
	}
	if len(paths) == 1 && len(out) > 1 && !exists(paths[0], c.ws) && !c.lost && !c.full && !c.writes(filepath.Base(w)) {
		c.record.miss(paths[0])
		return out[1:]
	}
	return out
}

// unpackers are programs that write files the command does not name.
var unpackers = []string{"tar", "unzip", "git", "wget", "patch", "find", "xargs"}

// writes reports whether the command, or one whose config file runs it, may
// write a file named name, as far as its own words tell: with a redirection,
// a program that copies or prints to a file, or one of unpackers.
func (c *shellCommand) writes(name string) (found bool) {
	if found, done := c.written[name]; done {
		return found
	}
	if c.written == nil {
		c.written = map[string]bool{}
	}
	found = c.writesWith(name, func(cm command) bool { return hasName(cm.prog, unpackers...) })
	c.written[name] = found
	return found
}

// writesWith is writes with writer in place of unpackers.
func (c *shellCommand) writesWith(name string, writer func(command) bool) bool {
	names := func(w string) bool {
		ok, _ := filepath.Match(filepath.Base(w), name)
		return ok || strings.ContainsAny(w, "$`*?[{\\'\"")
	}
	for _, l := range slices.Concat(c.outer, c.lines) {
		if slices.ContainsFunc(writeOperator.FindAllStringSubmatch(l, -1), func(m []string) bool {
			w := m[2]
			if n := len(w); n > 1 && (w[0] == '\'' || w[0] == '"') && strings.IndexByte(w[1:], w[0]) == n-2 {
				w = w[1 : n-1]
			}
			return names(w)
		}) {
			return true
		}
		segs, _ := c.cache.parse(l, false)
		for _, seg := range segs {
			cmds, _ := commands(seg.words)
			for _, cm := range cmds {
				switch {
				case writer(cm):
					return true
				case hasName(cm.prog, "curl") && slices.ContainsFunc(cm.args, func(a string) bool {
					return strings.HasPrefix(a, "--output") || strings.HasPrefix(a, "--remote-name") || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "oO")
				}):
					return true
				case hasName(cm.prog, "cp", "mv", "ln", "install", "rsync", "tee", "dd") && slices.ContainsFunc(cm.args, func(a string) bool {
					return strings.HasSuffix(a, "/.") || names(strings.TrimPrefix(a, "of="))
				}):
					return true
				}
			}
		}
	}
	return false
}
