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

// sourceRun is the source or . command at segs[seg] of line, given name, and
// files are what it may run. again is set when a loop, a function or a trap in
// the line may run it after what follows it.
type sourceRun struct {
	line, name string
	segs       []segment
	seg        int
	again      bool
	files      []string
}

var (
	// pathSet matches PATH where a command may give it a value, not as $PATH, and
	// ${!n:=x} and (( $n = x )), which set the variable that n names.
	pathSet = regexp.MustCompile(`(?:^|[^\w${]|(?:^|[^$])\{)PATH(?:\W|$)|\$\{PATH(?:\[[^\]]*\])?:?=|\$\{!\w+(?:\[[^\]]*\])?:?=|\(\([^()]*\$\{?\w+\}?\s*(?:[-+*/%&|^]|<<|>>)?=(?:[^=]|$)`)
	// zshPathSet matches path, which zsh keeps the same as PATH.
	zshPathSet = regexp.MustCompile(`(?:^|[^\w$])path\+?=`)
)

// pathSetAt is the first segment of text, parsed as segs, up to whose end it
// may give PATH a value, also under a name the shell puts together, as in
// export "$n=x", or len(segs) when none does.
func (c *shellCommand) pathSetAt(text string, segs []segment) int {
	sets := []*regexp.Regexp{pathSet}
	if strings.Contains(c.cmd, "zsh") || strings.Contains(text, "zsh") {
		sets = append(sets, zshPathSet)
	}
	at := len(text)
	for _, re := range sets {
		if m := re.FindStringIndex(text); m != nil {
			at = min(at, m[0])
		}
	}
	for i, s := range segs {
		if at < len(text) && (len(s.spans) == 0 || s.spans[len(s.spans)-1][1] > at) ||
			slices.ContainsFunc(s.words, func(w string) bool {
				return slices.ContainsFunc(sets, func(re *regexp.Regexp) bool { return re.MatchString(w) })
			}) || setsComputed(s) {
			return i
		}
	}
	return len(segs)
}

// computed reports whether the shell puts w, a word of s, together, or the name
// before the = in it.
func computed(s segment, w string) bool {
	name, _, _ := strings.Cut(w, "=")
	return strings.Contains(name, "$") || s.flags[w]&wordGlobs != 0 && strings.ContainsAny(name, "*?[")
}

// setsComputed reports whether s sets a variable whose name the text does not
// show, or runs a program with one.
func setsComputed(s segment) bool {
	if k := slices.IndexFunc(s.words, setsEnv); k >= 0 && slices.ContainsFunc(s.words[k:], func(w string) bool { return strings.Contains(w, "=") && computed(s, w) }) {
		return true
	}
	prog, args := simpleCommand(s.words)
	switch {
	case hasName(prog, "export", "readonly", "declare", "typeset", "local", "read", "mapfile", "readarray", "let"):
	case hasName(prog, "getopts") && len(args) > 1:
		args = args[1:]
	case hasName(prog, "printf") && (len(args) > 0 && strings.HasPrefix(args[0], "-v") || slices.ContainsFunc(args, printfCount.MatchString)):
	default:
		return false
	}
	ref := hasName(prog, "declare", "typeset", "local") && slices.ContainsFunc(args, nameref.MatchString)
	return slices.ContainsFunc(args, func(a string) bool { return computed(s, a) || ref && strings.Contains(a, "$") })
}

// setsEnv reports whether w is a program that takes variables to set as
// operands.
func setsEnv(w string) bool { return hasName(w, "env", "sudo", "doas") }

// nameref matches the options of declare that make a variable name another.
var nameref = regexp.MustCompile(`^-[A-Za-z]*n`)

// setsPath reports whether text, a command line or a script, may give PATH a
// value.
func (c *shellCommand) setsPath(text string) bool {
	sets, done := c.pathSets[text]
	if !done {
		segs, _ := c.cache.parse(text, false)
		sets = c.pathSetAt(text, segs) < len(segs)
		if c.pathSets == nil {
			c.pathSets = map[string]bool{}
		}
		c.pathSets[text] = sets
	}
	return sets
}

// startsMoved reports whether text, a script or a command line that a program
// runs, may start with another PATH: a command line gives it one, or a file
// that one sources, other than text itself.
func (c *shellCommand) startsMoved(text string) bool {
	for t := range c.pathFiles {
		if t != text {
			return true
		}
	}
	return c.linesSetPath()
}

// linesSetPath is setsPath for the command lines, one of which a script or a
// nested command line starts from.
func (c *shellCommand) linesSetPath() bool {
	if c.linesPath == nil {
		sets := slices.ContainsFunc(slices.Concat(c.outer, c.lines), c.setsPath)
		c.linesPath = &sets
	}
	return *c.linesPath
}

// sourceOperand reports whether source and . may take w, a word of s, for an
// option, also once the shell has matched it against file names.
func sourceOperand(s segment, w string) bool {
	return strings.HasPrefix(w, "-") || s.flags[w]&wordGlobs != 0 && globStart.MatchString(w)
}

var globStart = regexp.MustCompile(`^(?:[*?[]|[@+!]\()`)

// searchesPath reports whether source and . look name up in PATH.
func searchesPath(name string) bool { return !strings.Contains(name, "/") }

// unsureSource is the name of one of runs whose file may be in a directory the
// gate does not look in, or empty: PATH may have another value there, from the
// text before it, a command line around it or a file sourced before it. texts
// holds what the files hold. It adds to pathFiles
// those that may set PATH.
func (c *shellCommand) unsureSource(runs []sourceRun, texts map[string]string) string {
	outer := len(c.outer) > 0 && c.startsMoved("")
	// from is the first segment of a line that runs with another PATH, and
	// moved the lines where a file it sources gives it one.
	from, moved := map[string]int{}, map[string]bool{}
	for _, r := range runs {
		if _, ok := from[r.line]; !ok {
			from[r.line] = c.pathSetAt(r.line, r.segs)
		}
		for _, p := range r.files {
			if t := texts[p]; c.setsPath(t) || c.sources(t) {
				from[r.line], moved[r.line] = min(from[r.line], r.seg+1), true
				if c.pathFiles == nil {
					c.pathFiles = map[string]bool{}
				}
				c.pathFiles[t] = true
			}
		}
	}
	for _, r := range runs {
		if !searchesPath(r.name) {
			continue
		}
		own := from[r.line] <= r.seg || r.again && (from[r.line] < len(r.segs) || moved[r.line])
		if own || len(moved) > 1 || len(moved) == 1 && !moved[r.line] || outer || r.line != c.cmd && c.linesSetPath() {
			return r.name
		}
	}
	return ""
}

// sources reports whether text sources a file.
func (c *shellCommand) sources(text string) bool {
	segs, _ := c.cache.parse(text, false)
	return slices.ContainsFunc(segs, func(s segment) bool { return sourcesFile(s.words) })
}

// sourcePaths is scriptPaths for a file that source or . runs, which they look
// for in the directories of PATH before the current one.
func (c *shellCommand) sourcePaths(name string) []string {
	paths := c.scriptPaths(name)
	if !searchesPath(name) {
		return paths
	}
	var found []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		for _, p := range paths {
			if dir != "" {
				found = append(found, c.ws.path(filepath.Join(dir, filepath.Base(p))))
			}
		}
	}
	return c.alternatives(name, paths, found)
}
