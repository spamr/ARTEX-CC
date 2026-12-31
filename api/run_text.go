package api

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// dataPrograms are the programs that only read, print or send what their
// arguments name and never run it, each with an expression for the
// arguments that make it run or load a program after all, or nil when it
// has no such option.
var dataPrograms = map[string]*regexp.Regexp{
	"base64": nil, "cat": nil, "cd": nil, "chmod": nil, "chown": nil, "cmp": nil, "cut": nil, "diff": nil, "du": nil,
	"egrep": nil, "fgrep": nil, "file": nil, "head": nil, "jq": nil, "ls": nil, "md5sum": nil, "mkdir": nil, "rm": nil,
	"rmdir": nil, "sha1sum": nil, "sha256sum": nil, "stat": nil, "tail": nil, "tee": nil, "touch": nil, "tr": nil, "wc": nil,
	// --engine loads a library, and a -K file may hold any option.
	"curl": regexp.MustCompile(`^-[^-]*K|^--(en|conf)`),
	// On some hosts grep is ugrep, which has --filter, --pager and --view.
	"grep": regexp.MustCompile(`^--(fil|pag|vie|conf|-)`),
	"rg":   regexp.MustCompile(`^--(pre|host)`),
	"ag":   regexp.MustCompile(`^--pa`),
	// nc may be ncat, or the traditional one.
	"nc":   regexp.MustCompile(`^-[^-]*[ec]|^--(sh|e|lu)`),
	"ncat": regexp.MustCompile(`^-[^-]*[ec]|^--(sh|e|lu)`),
	// ssh takes -o 'ProxyCommand ./x' and the like as one word.
	"scp": regexp.MustCompile(`^-[^-]*[SDF]|\s`),
}

// quietPrograms are the other words a command may start with that run no
// file: they print, wait or belong to the shell's grammar.
var quietPrograms = []string{"echo", "printf", "pwd", "true", ":", "date", "sleep", "for", "done", "fi", "}"}

var (
	// groupPipe matches a pipe into a group or out of a case command, whose
	// segments do not say what reads or writes it.
	groupPipe = regexp.MustCompile(`\|&?(\s|#[^\n]*\n)*[({]|\besac\b[^;&|\n]*\|`)
	// otherPrograms matches what makes a name such as cat run another file.
	otherPrograms = regexp.MustCompile(`\bPATH=|\bBASH_ALIASES\b`)
)

// runText is the text of the shell command cmd that may run: the words of
// its simple commands, quotes removed, without the arguments of
// dataPrograms, and its heredocs. Those arguments stay when what the
// program prints reaches a command that is none of these, which may run it,
// and when the command also names one of them elsewhere, as it does a file
// it writes and then runs. It is cmd as written and unquoted when it cannot
// be parsed, gives a name another meaning, or passes output on in a way the
// segments do not show.
func runText(gc *gateCache, cmd string) string {
	if r, ok := readRuns(gc, cmd); ok {
		return r.text.String()
	}
	return cmd + "\n" + unquotedCommand(gc, cmd)
}

// readRuns reads cmd and reports whether what it runs could be told from
// its data.
func readRuns(gc *gateCache, cmd string) (*runReader, bool) {
	r := &runReader{gc: gc}
	return r, r.read(cmd, 0) && !r.namesData()
}

// scoredText is the shell command cmd without the text it only searches for
// or notes: the pattern grep, rg or ag is given, and the body of a heredoc
// with a quoted delimiter that a plain cat or tee writes to notes. A pattern
// stays when what the search prints may run, or may reach a file next to a
// command that is none of dataPrograms. A body stays when the command does
// more than write notes and print.
func scoredText(gc *gateCache, cmd string) string {
	r := runReader{gc: gc}
	if !strings.Contains(cmd, "<<") && !searches.MatchString(cmd) || !r.read(cmd, 0) {
		return cmd
	}
	var patterns, bodies [][2]int
	notes := true
	for i, seg := range r.segs {
		if r.inert[i] {
			patterns = append(patterns, searchPatterns(seg)...)
			bodies = append(bodies, noteBody(seg)...)
		}
		notes = notes && writesNotes(seg.words)
	}
	if len(bodies) > 0 && notes {
		text := without(cmd, append(bodies, patterns...))
		if r, ok := readRuns(gc, text); ok && !r.other {
			return text
		}
	}
	if len(patterns) > 0 {
		text := without(cmd, patterns)
		if r, ok := readRuns(gc, text); ok && (!r.other || !r.writes) {
			return text
		}
	}
	return cmd
}

var (
	searches = regexp.MustCompile(`\b(grep|rg|ag)\b`)
	noteFile = regexp.MustCompile(`^[^$\x60*?\[]*\.(md|txt)$`)
)

// writesNotes reports whether a command in words writes nothing but notes:
// it is a tool with no option to name an output file, and it prints or tees
// only into .md and .txt files.
func writesNotes(words []string) bool {
	prog, args := simpleCommand(words)
	runs, ok := dataPrograms[prog]
	files := outputs(words)
	if prog == "tee" {
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				files = append(files, a)
			}
		}
	}
	return (ok && runs == nil || slices.Contains(quietPrograms, prog)) && !slices.ContainsFunc(files, func(f string) bool { return !noteFile.MatchString(f) })
}

// without is s with each of spans replaced by an empty quoted word, or, for
// one that ends a line, as a heredoc's body does, left out.
func without(s string, spans [][2]int) string {
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(s[last:sp[0]])
		if s[sp[1]-1] != '\n' {
			b.WriteString("''")
		}
		last = sp[1]
	}
	return b.String() + s[last:]
}

// noteBody is where the body of the heredoc is that seg, a plain cat or
// tee, writes to a file as it stands, or none.
func noteBody(seg segment) [][2]int {
	if len(seg.bodies) != 1 || !seg.bodies[0].quoted || seg.bodies[0].start == seg.bodies[0].end || len(stdinRedirects(seg.words)) != 1 {
		return nil
	}
	ws := withoutRedirects(seg.words)
	switch {
	case len(ws) == 1 && ws[0] == "cat" && len(outputs(seg.words)) > 0:
	case len(ws) > 1 && ws[0] == "tee" && !strings.HasPrefix(ws[len(ws)-1], "-"):
	default:
		return nil
	}
	return [][2]int{{seg.bodies[0].start, seg.bodies[0].end}}
}

// searchValues are the options of grep, rg and ag that take the next word
// as their value.
var searchValues = map[string][]string{
	"grep": {"-A", "-B", "-C", "-D", "-d", "-e", "-f", "-m", "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--include", "--exclude", "--exclude-dir", "--exclude-from", "--label", "--binary-files", "--devices", "--directories", "--group-separator"},
	"rg":   {"-A", "-B", "-C", "-E", "-M", "-T", "-d", "-e", "-f", "-g", "-j", "-m", "-r", "-t", "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--glob", "--iglob", "--type", "--type-not", "--type-add", "--encoding", "--max-columns", "--max-depth", "--max-filesize", "--replace", "--sort", "--sortr", "--threads", "--color", "--colors", "--engine"},
	"ag":   {"-A", "-B", "-C", "-G", "-m", "-p", "-W", "--after", "--before", "--context", "--file-search-regex", "--ignore", "--ignore-dir", "--max-count", "--depth", "--path-to-ignore", "--width", "--workers"},
}

// searchPatterns is where the words are that hold only the pattern of seg,
// when it runs grep, rg or ag. One the shell expands is left out, since a
// substitution in it runs.
func searchPatterns(seg segment) [][2]int {
	prog, args := simpleCommand(seg.words)
	name := filepath.Base(prog)
	values, ok := searchValues[name]
	if !ok {
		return nil
	}
	patterns, left := map[string]int{}, 0
	add := func(p string) {
		patterns[p]++
		left++
	}
	operand := -1
	given := false
	for i := 0; i < len(args) && operand < 0; i++ {
		a := args[i]
		flag, _, attached := strings.Cut(a, "=")
		switch {
		case a == "--":
			operand = i + 1
			continue
		case len(a) < 2 || a[0] != '-':
			operand = i
			continue
		case !strings.HasPrefix(a, "--"):
			flag, _, attached = shortFlag(a, values)
		}
		if !slices.Contains(values, flag) {
			continue
		}
		given = given || slices.Contains([]string{"-e", "-f", "--regexp", "--file"}, flag)
		if !attached {
			i++
			if i < len(args) && (flag == "-e" || flag == "--regexp") {
				add(args[i])
			}
		}
	}
	if !given && operand >= 0 && operand < len(args) {
		add(args[operand])
	}
	var spans [][2]int
	for k := len(seg.raw) - 1; k >= 0 && left > 0; k-- {
		segs, err := shellPipeline(seg.raw[k])
		if err != nil || len(segs) != 1 || len(segs[0].words) != 1 {
			continue
		}
		p := segs[0].words[0]
		if patterns[p] == 0 || seg.flags[p]&wordExpands != 0 {
			continue
		}
		patterns[p]--
		left--
		spans = append(spans, seg.spans[k])
	}
	return spans
}

// runReader gathers runText's text; data are the words it left out, other
// is set when a command is neither of dataPrograms nor quietPrograms, globs
// when such a command has a glob, which may name any file, and writes when
// one of dataPrograms may write what it is given to a file. segs are the
// commands of the line itself, inert those whose arguments are only data.
type runReader struct {
	gc     *gateCache
	text   strings.Builder
	data   []string
	other  bool
	globs  bool
	writes bool
	segs   []segment
	inert  []bool
}

// namesData reports whether the text also names a file or a word of data,
// so that it may run it.
func (r *runReader) namesData() bool {
	names := nameCounts(r.text.String())
	return r.globs || slices.ContainsFunc(r.data, func(w string) bool {
		base := filepath.Base(w[len(redirectWord.FindString(w)):])
		return names[base] > 0 || r.other && strings.HasPrefix(w, "./") && strings.IndexFunc(base, nameSplit) >= 0
	})
}

// read adds the command line cmd, nested depth deep, and reports whether it
// could be read.
func (r *runReader) read(cmd string, depth int) bool {
	segs, err := r.gc.parse(cmd, false)
	joined := strings.ReplaceAll(cmd, "\\\n", "")
	if err != nil || depth == maxHostScanNesting || strings.Contains(joined, ">(") || functionDef.MatchString(joined) || groupPipe.MatchString(joined) || otherPrograms.MatchString(joined) {
		return false
	}
	kept := make([][]string, len(segs))
	var runners []int
	for i, seg := range segs {
		if kept[i] = dataCommand(seg); kept[i] == nil || seg.feed >= 0 && slices.Contains(compoundWords, seg.words[0]) {
			runners = append(runners, i)
		}
		// What a group prints into a file, what a coproc prints and exec's
		// redirections are not followed.
		if slices.Contains(seg.words, "coproc") || endsGroup(seg.words) && len(outputs(seg.words)) > 0 ||
			kept[i] == nil && slices.ContainsFunc(seg.words, func(w string) bool { return slices.Contains([]string{"alias", "hash", "enable", "exec"}, w) }) {
			return false
		}
	}
	printed := printsToRunner(segs, kept, runners)
	inert := make([]bool, len(segs))
	for i, seg := range segs {
		if i > 0 {
			r.text.WriteString("; ")
		}
		inert[i] = kept[i] != nil && !printed[i]
		if kept[i] != nil {
			name := filepath.Base(kept[i][len(kept[i])-1])
			r.writes = r.writes || len(outputs(seg.words)) > 0 || name == "tee" || dataPrograms[name] != nil && searchValues[name] == nil
		}
		if inert[i] {
			r.text.WriteString(strings.Join(kept[i], " "))
			shown := map[string]bool{}
			for _, w := range kept[i] {
				shown[w] = true
			}
			for _, w := range seg.words {
				if !shown[w] {
					r.data = append(r.data, w)
				}
			}
		} else if !r.keep(seg, kept[i] == nil, printed[i], depth) {
			return false
		}
		for _, body := range seg.heredocs {
			r.text.WriteString("\n" + body + "\n")
		}
	}
	if depth == 0 {
		r.segs, r.inert = segs, inert
	}
	return true
}

// keep adds the words of seg, with a shell's -c string read as a command
// line, unless what seg prints may run. runner is set when seg is none of
// dataPrograms.
func (r *runReader) keep(seg segment, runner, printed bool, depth int) bool {
	prog, args := simpleCommand(seg.words)
	if runner && !slices.Contains(quietPrograms, prog) {
		r.other = true
		r.globs = r.globs || slices.ContainsFunc(seg.words, func(w string) bool { return seg.flags[w]&wordGlobs != 0 })
	}
	line, inline := "", false
	if hasName(prog, shells...) && !printed {
		line, inline = shellCommandLine(args)
		// What the outer shell expands in it may hold separators.
		inline = inline && seg.flags[line]&wordExpands == 0
	}
	for _, w := range seg.words {
		if !inline || w != line {
			r.text.WriteString(w + " ")
			continue
		}
		r.text.WriteString("; ")
		if !r.read(line, depth+1) {
			return false
		}
		r.text.WriteString("; ")
	}
	return true
}

// printsToRunner tells which of segs print to a command that may run what
// it reads: runners, those not in kept, and any that prints to one.
func printsToRunner(segs []segment, kept [][]string, runners []int) []bool {
	prints := make([]bool, len(segs))
	feeds := func(j int) {
		if !prints[j] {
			prints[j] = true
			if kept[j] != nil {
				runners = append(runners, j)
			}
		}
	}
	group := 0
	for len(runners) > 0 {
		i := runners[0]
		seg := segs[i]
		runners = runners[1:]
		switch {
		case seg.feed >= 0 && !endsGroup(segs[seg.feed].words):
			feeds(seg.feed)
		case seg.feed != -1:
			for ; group < i; group++ {
				feeds(group)
			}
		}
		for _, sub := range seg.substs {
			for j := sub[0]; j < sub[1]; j++ {
				feeds(j)
			}
		}
	}
	return prints
}

// dataCommand is the words of seg up to its program when that is one of
// dataPrograms and runs nothing its arguments name, or nil.
func dataCommand(seg segment) []string {
	prog, args := simpleCommand(seg.words)
	runs, ok := dataPrograms[strings.TrimPrefix(strings.TrimPrefix(prog, "/usr"), "/bin/")]
	ws := withoutRedirects(seg.words)
	k := len(ws) - len(args) - 1
	if !ok || k < 0 || ws[k] != prog || !slices.Equal(ws[k+1:], args) {
		return nil
	}
	// xargs and a variable may add an option the text does not show.
	if _, x := fedBy(seg.words, prog, mayBeXargs); runs != nil && (x >= 0 || slices.ContainsFunc(args, func(a string) bool {
		return runs.MatchString(a) || strings.HasPrefix(a, "$") && seg.flags[a]&wordExpands != 0
	})) {
		return nil
	}
	return ws[:k+1]
}

// outputs lists the files words redirect output to, other than /dev/null.
func outputs(words []string) []string {
	var out []string
	for k, w := range words {
		m := redirectWord.FindString(w)
		op := strings.TrimLeft(m, "0123456789")
		if op == "" || !strings.Contains(op, ">") {
			continue
		}
		to := w[len(m):]
		if to == "" && k+1 < len(words) {
			to = words[k+1]
		}
		if to != "/dev/null" && (op != ">&" || strings.Trim(to, "0123456789-") != "") {
			out = append(out, to)
		}
	}
	return out
}

// endsGroup reports whether words, which a pipe reads from, end a loop, a
// condition or a group, all of which the pipe then reads from.
func endsGroup(words []string) bool {
	prog, _ := simpleCommand(words)
	return slices.Contains([]string{"", "done", "fi", "}"}, prog)
}
