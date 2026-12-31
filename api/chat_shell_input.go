package api

import (
	"slices"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// inputSource is a part of a command line that a command in it reads on
// standard input: a redirection, or the commands whose output a pipe carries.
// next is another one, and outside is set when the standard input of the line is
// one of them.
type inputSource struct {
	from, to int
	redirect bool
	outside  bool
	next     *inputSource
}

// outsideInput is what the commands of a line read that nothing in it feeds.
var outsideInput = &inputSource{outside: true}

// lineInput finds the words of a line that may name what a command in it
// reads. at holds what each simple command reads by where it starts, as the
// second parser finds it, and starts where each word starts and the segment it
// is in, in order. seen, ended and read hold the segments whose words, those
// whose redirections and the sources that were already given, for a database
// client and for another program, and next and inside skip the starts and the
// segments of substitutions given.
type lineInput struct {
	segs   []segment
	at     map[int]*inputSource
	starts [][2]int
	next   [2]skipList
	inside [2]skipList
	seen   [2]map[int]bool
	ended  [2]map[int]bool
	read   [2]map[*inputSource]bool
}

// lineInput is that of line, parsed as segs, made once and kept in inputs.
// Without at, as for a line the second parser cannot read, which is refused
// later, the commands read nothing.
func (c *shellCommand) lineInput(inputs map[string]*lineInput, line string, segs []segment) *lineInput {
	if l := inputs[line]; l != nil {
		return l
	}
	l := &lineInput{segs: segs}
	inputs[line] = l
	for k := range 2 {
		l.inside[k] = newSkipList(len(segs))
		l.seen[k], l.ended[k], l.read[k] = map[int]bool{}, map[int]bool{}, map[*inputSource]bool{}
	}
	if end, ok := c.ctx.Deadline(); len(line) > maxSecondText || ok && time.Until(end) < secondBase+secondPerMiB*time.Duration(len(line))/maxSecondText {
		return l
	}
	l.at = inputSources(line)
	for j, seg := range segs {
		for _, span := range seg.spans {
			l.starts = append(l.starts, [2]int{span[0], j})
		}
	}
	slices.SortFunc(l.starts, func(a, b [2]int) int { return a[0] - b[0] })
	for k := range 2 {
		l.next[k] = newSkipList(len(l.starts))
	}
	return l
}

// source is what segs[i] reads, or nil.
func (l *lineInput) source(i int) *inputSource {
	for _, span := range l.segs[i].spans {
		if src, ok := l.at[span[0]]; ok {
			return src
		}
	}
	return nil
}

// fromOutside reports whether segs[i] reads the standard input of the line.
func (l *lineInput) fromOutside(i int) bool {
	src := l.source(i)
	return src != nil && src.outside
}

// names are the words that may name what segs[i], which runs its input as run
// has it, is given by a substitution or on standard input, without those of an
// earlier call.
func (l *lineInput) names(i int, run inputRun) []string {
	k := 0
	if run.database {
		k = 1
	}
	var out []string
	add := func(j int) {
		if !l.seen[k][j] {
			l.seen[k][j] = true
			out = append(append(out, readWords(l.segs[j])...), redirectedFiles(l.segs[j])...)
		}
	}
	addSubsts := func(seg segment) {
		for _, sub := range seg.substs {
			l.inside[k].each(sub[0], func(j int) bool { return j < sub[1] }, add)
		}
	}
	addSubsts(l.segs[i])
	if !run.stdin {
		return out
	}
	for src := l.source(i); src != nil && src != outsideInput && !l.read[k][src]; src = src.next {
		l.read[k][src] = true
		n, found := slices.BinarySearchFunc(l.starts, src.from, func(s [2]int, from int) int { return s[0] - from })
		if src.redirect {
			if !found {
				n--
			}
			if n >= 0 && !l.ended[k][l.starts[n][1]] {
				l.ended[k][l.starts[n][1]] = true
				seg := l.segs[l.starts[n][1]]
				out = append(out, redirectedFiles(seg)...)
				addSubsts(seg)
			}
			continue
		}
		l.next[k].each(n, func(n int) bool { return l.starts[n][0] < src.to }, func(n int) { add(l.starts[n][1]) })
	}
	return out
}

// skipList goes through indexes in order, each only once over all calls of
// each, also when their ranges overlap: it holds where to go on from each.
type skipList []int

func newSkipList(n int) skipList {
	s := make(skipList, n+1)
	for i := range s {
		s[i] = i
	}
	return s
}

// each calls f for the indexes from n on that it did not give before, while in
// holds.
func (s skipList) each(n int, in func(int) bool, f func(int)) {
	for {
		for s[n] != n {
			s[n] = s[s[n]]
			n = s[n]
		}
		if n == len(s)-1 || !in(n) {
			return
		}
		s[n] = n + 1
		f(n)
	}
}

// readWords are the words of seg that may name a file it reads, not those tee
// writes to.
func readWords(seg segment) []string {
	words := withoutRedirects(seg.words)
	if prog, _ := simpleCommand(words); hasName(prog, "tee") {
		return nil
	}
	return words
}

// redirectedFiles are the files redirected to the standard input of seg.
func redirectedFiles(seg segment) []string {
	var out []string
	for _, r := range stdinRedirects(seg.words) {
		if r[0] == "<" || r[0] == "<>" {
			out = append(out, r[1])
		}
	}
	return out
}

// inputSources is what each simple command of line, by where its first word
// starts, reads on standard input, or nil when the second parser cannot read
// line. A command in a function, or after an exec that redirects the shell's
// input, is not given what the shell gives it there.
func inputSources(line string) (at map[int]*inputSource) {
	defer func() {
		if recover() != nil {
			at = nil
		}
	}()
	parse := func(text string) (*syntax.File, error) {
		return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	}
	f, err := parse(line)
	if err != nil && !strings.Contains(line, "<<") && plainKey.MatchString(line) {
		f, err = parse(plainKeys(line))
	}
	if err != nil {
		return nil
	}
	w := inputWalk{at: map[int]*inputSource{}}
	w.under(f, outsideInput, nil)
	return w.at
}

type inputWalk struct{ at map[int]*inputSource }

// under walks the statements below n, whose standard input is in and which a
// process substitution such as >(cmd) reads out of.
func (w inputWalk) under(n syntax.Node, in, out *inputSource) {
	syntax.Walk(n, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.Stmt:
			w.stmt(x, in)
			return false
		case *syntax.FuncDecl:
			w.stmt(x.Body, nil)
			return false
		case *syntax.ProcSubst:
			if x.Op == syntax.CmdOut {
				for _, s := range x.Stmts {
					w.stmt(s, out)
				}
				return false
			}
		}
		return true
	})
}

func (w inputWalk) stmt(s *syntax.Stmt, in *inputSource) {
	own, redirected := in, false
	for _, r := range s.Redirs {
		switch r.Op {
		case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		default:
			continue
		}
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		if !redirected {
			own, redirected = nil, true
		}
		own = &inputSource{from: int(r.Pos().Offset()), redirect: true, next: own}
	}
	out := &inputSource{from: int(s.Pos().Offset()), to: int(s.End().Offset()), outside: own != nil && own.outside, next: own}
	for _, r := range s.Redirs {
		w.under(r, in, out)
	}
	switch cmd := s.Cmd.(type) {
	case nil:
	case *syntax.CallExpr:
		if len(cmd.Args) > 0 {
			w.at[int(cmd.Args[0].Pos().Offset())] = own
		}
		w.under(cmd, in, out)
	case *syntax.BinaryCmd:
		if cmd.Op != syntax.Pipe && cmd.Op != syntax.PipeAll {
			w.under(cmd, own, out)
			return
		}
		w.stmt(cmd.X, own)
		w.stmt(cmd.Y, &inputSource{from: int(cmd.X.Pos().Offset()), to: int(cmd.X.End().Offset())})
	default:
		w.under(cmd, own, out)
	}
}
