package api

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// A second reading takes under a second for a megabyte on an idle machine,
// and starts only with secondBase and secondPerMiB for each megabyte left.
// It reads at most maxSecondText.
const (
	secondBase    = 500 * time.Millisecond
	secondPerMiB  = 3 * time.Second
	maxSecondText = 1 << 20
	maxNegated    = 8
)

// errSecondReading is a failure of the second parser itself, not of the text.
var errSecondReading = errors.New("the second reading failed")

// secondReading reads the command, the command lines nested in it and those
// its config files run, and the shell scripts it runs with a second parser,
// and returns why the command may not run, or nothing. It is a net for
// mistakes of the gate's own parser about quoting, heredocs and compound
// commands, not a second check of the scope: it compares where commands start
// and which read from a pipe, not what they are given. It adds nothing to what
// the gate allows.
func (c *shellCommand) secondReading() (string, error) {
	seen := map[string]bool{}
	for _, lines := range [][]string{c.lines, c.cfgLines} {
		for _, l := range lines {
			if seen[l] {
				continue
			}
			seen[l] = true
			if msg, err := c.readTwice(l, "", syntax.LangBash); msg != "" || err != nil {
				return msg, err
			}
		}
	}
	for _, s := range c.scripts {
		if !s.shell {
			continue
		}
		lang := syntax.LangBash
		if s.zsh {
			lang = syntax.LangZsh
		}
		if msg, err := c.readTwice(s.raw, s.name, lang); msg != "" || err != nil {
			return msg, err
		}
	}
	return "", nil
}

// readTwice returns why text, a command line or that of script, may not run:
// when the second parser finds a command starting where the gate's own has
// none, so that one of the two is wrong about the syntax. A command line it
// cannot read is refused as well; a script is not, as for the gate's own
// parser, since its hosts are also read as text. It fails when too little of the check's time is left.
func (c *shellCommand) readTwice(text, script string, lang syntax.LangVariant) (string, error) {
	where := "this command"
	if script != "" {
		where = "the script " + shownName(script)
	}
	if len(text) > maxSecondText {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: %s is longer than %d MiB, the most the gate reads twice. This is no decision about the scope. Split it.", where, maxSecondText>>20), nil
	}
	late := func() bool {
		end, ok := c.ctx.Deadline()
		return c.ctx.Err() != nil || ok && time.Until(end) < secondBase+secondPerMiB*time.Duration(len(text))/maxSecondText
	}
	if late() {
		return "", context.DeadlineExceeded
	}
	starts, err := secondStarts(c.ctx, text, lang, 0)
	// With other keys, the lines that end heredocs could change.
	if err != nil && !strings.Contains(text, "<<") && plainKey.MatchString(text) {
		if late() {
			return "", context.DeadlineExceeded
		}
		starts, err = secondStarts(c.ctx, plainKeys(text), lang, 0)
	}
	if c.ctx.Err() != nil {
		return "", c.ctx.Err()
	}
	switch {
	case err != nil && script != "" && !errors.Is(err, errSecondReading):
		return "", nil
	case err != nil:
		return differs(where, fmt.Sprintf("one of them cannot read it (%.200s)", err)), nil
	}
	segs, _ := c.cache.parse(text, false)
	ours := commandStarts(segs)
	for _, s := range starts {
		piped, ok := ours[s.at]
		how := ""
		switch {
		case !ok && !s.group:
			how = "finds a command"
		case ok && s.piped && !piped:
			how = "reads from a pipe"
		default:
			continue
		}
		return differs(where, fmt.Sprintf("only one of them %s at %.40q in line %d", how, text[s.at:], 1+strings.Count(text[:s.at], "\n"))), nil
	}
	return "", nil
}

// plainKey matches a subscript that holds a plain word or words, as in
// ports[in.htb]=80 or ${ports[in.htb]}. The second parser reads every subscript
// as arithmetic, which such a key may not be; no command can start in it.
var plainKey = regexp.MustCompile(`([\w( \t\n]\[)([\w.:/@%+, -]+)(\]\+?=|\][-}:#%/^,@+?])`)

// plainKeys is text, as long as it is, with a number for each plain key.
func plainKeys(text string) string {
	b := []byte(text)
	for _, m := range plainKey.FindAllStringSubmatchIndex(text, -1) {
		for k := m[4]; k < m[5]; k++ {
			b[k] = '1'
		}
	}
	return string(b)
}

func differs(where, how string) string {
	return fmt.Sprintf("Blocked by the ARTEX scope gate: the gate reads the shell syntax twice, and its two readings of %s differ: %s. It cannot tell which commands run, so nothing ran. This is no decision about the scope. Write that part more plainly, one command per line, with $(...) for backticks and values in variables or files instead of nested quotes and heredocs, or split it into several commands.", where, how)
}

// commandStarts is where in a command line parsed as segs a command may start,
// at each word up to the program's name, past assignments and redirections, and
// whether a pipe feeds it.
func commandStarts(segs []segment) map[int]bool {
	starts := map[int]bool{}
	for _, seg := range segs {
		if len(seg.raw) == 0 || seg.words[0] == "case" && seg.raw[0] != "case" {
			continue // the patterns of a case
		}
		last := ""
		for k := 0; k < len(seg.raw); k++ {
			w := seg.raw[k]
			if op := rawRedirect.FindString(w); op != "" && !strings.HasPrefix(w[len(op):], "(") {
				if op == w {
					k++
				}
				continue
			}
			// x[0]=1 before a command is refused before this, and its end could be
			// far away.
			if assignWord.MatchString(w) {
				continue
			}
			starts[seg.spans[k][0]] = seg.feed != -1
			name := last == "function" || last == "coproc"
			option := (w == "-p" || w == "--") && (last == "time" || last == "-p")
			if !name && !leadWords[w] && !option {
				break
			}
			last = w
			if name {
				last = ""
			}
		}
	}
	return starts
}

// secondStart is where the second parser finds a simple command, or, with
// group, a compound one that a pipe feeds.
type secondStart struct {
	at           int
	piped, group bool
}

// secondStarts is where text, read by the second parser as lang, starts each of
// its simple commands, below negated extglob patterns that hold it. It fails
// when it cannot read text, once ctx is done, or, with errSecondReading, on a
// panic.
func secondStarts(ctx context.Context, text string, lang syntax.LangVariant, negated int) (starts []secondStart, err error) {
	defer func() {
		if r := recover(); r != nil {
			starts, err = nil, fmt.Errorf("%w: %v", errSecondReading, r)
		}
	}()
	if negated > maxNegated {
		return nil, errors.New("too many nested !(")
	}
	f, err := syntax.NewParser(syntax.Variant(lang)).Parse(ctxReader{ctx, strings.NewReader(text)}, "")
	if err != nil {
		return nil, err
	}
	var inner error
	piped := map[syntax.Node]bool{}
	syntax.Walk(f, func(n syntax.Node) bool {
		if ctx.Err() != nil {
			return false
		}
		if b, ok := n.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
			y := b.Y
			for {
				first, ok := y.Cmd.(*syntax.BinaryCmd)
				if !ok {
					break
				}
				y = first.X
			}
			if y.Cmd != nil {
				piped[y.Cmd] = true
				if _, simple := y.Cmd.(*syntax.CallExpr); !simple {
					starts = append(starts, secondStart{int(y.Cmd.Pos().Offset()), true, true})
				}
			}
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		k := 0
		for k < len(call.Args)-1 && (call.Args[k].Lit() == "-p" || call.Args[k].Lit() == "--") {
			k++
		}
		// Where a command starts, bash negates the subshell after a ! unless
		// extglob is on.
		if g, ok := call.Args[k].Parts[0].(*syntax.ExtGlob); ok && g.Op == syntax.GlobExcept {
			from, to := int(g.Pattern.Pos().Offset()), int(g.Pattern.End().Offset())
			more, err := secondStarts(ctx, text[from:to], lang, negated+1)
			if inner = errors.Join(inner, err); err == nil {
				for _, s := range more {
					s.at += from
					starts = append(starts, s)
				}
			}
			return true
		}
		starts = append(starts, secondStart{int(call.Args[0].Pos().Offset()), piped[call], false})
		return true
	})
	if inner != nil {
		return nil, inner
	}
	return starts, nil
}
