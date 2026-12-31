package api

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// first sets what in dst unless something is there: the gate names the first
// thing that keeps it from checking a command.
func first(dst *string, what string) {
	if *dst == "" {
		*dst = what
	}
}

// cannot sets kind, one of the scan's fields that block the command, to what
// the gate does not read, unless the scan is quiet.
func (s *hostScan) cannot(kind *string, what string) {
	if s.quiet {
		return
	}
	if kind == &s.unknownHost && *kind == "" && s.scope != nil {
		s.splitsOdd = s.scope.vars.ifs && strings.Contains(what, "$")
	}
	first(kind, what+s.where)
}

// notKnown sets what blocks the command to prog, a program or, in an array's
// list, the first of its words.
func (s *hostScan) notKnown(prog string) {
	if s.scope != nil && s.scope.vars.segs[s.scope.seg].list {
		s.cannot(&s.unknownList, shown(prog))
		return
	}
	s.cannot(&s.unknownRun, shown(prog))
}

// limit sets limited, which blocks the command, to how it goes past what the
// gate reads.
func (s *hostScan) limit(what string) {
	first(&s.limited, what+s.where)
}

// scriptOnStdin names the script prog, a shell or an interpreter, reads.
func scriptOnStdin(prog string) string {
	if prog == "source" || prog == "." {
		return "what " + shown(prog) + " runs"
	}
	return "the script " + shown(prog) + " takes on standard input"
}

// The bounds a command may go past, as limit takes them.
var (
	tooNested        = fmt.Sprintf("it nests command lines more than %d deep (shells, wrappers or socat EXEC and SYSTEM addresses)", maxHostScanNesting)
	tooMuchNested    = fmt.Sprintf("the command lines nested in it hold more than %d KiB", maxNestedText>>10)
	tooManyWrappers  = fmt.Sprintf("it runs a command past more than %d wrappers, env -S options or commands of one find", maxWrapped)
	tooManyValues    = fmt.Sprintf("its variables take more than %d values, where a while read counts each line of its file once for each name", maxVarWork)
	tooManyRefs      = fmt.Sprintf("its variables refer to one another more than %d deep", maxRefDepth)
	tooMuchExpanded  = fmt.Sprintf("its variables expand to more than %d KiB of text", maxExpandedText>>10)
	tooMuchSSHConfig = fmt.Sprintf("it loads more ssh config than the gate follows (%d config files or Include patterns, %d levels of Include, a wildcard only in the last path element of a pattern)", maxSSHConfigFiles, maxSSHIncludeDepth)
)

// braceLimit says that word holds braces the gate does not expand.
func braceLimit(word string) string {
	return fmt.Sprintf("it expands the braces %s into more than %d words or around a quoted brace or comma", shown(word), maxBraceWords)
}

// wrapLimit says why commands does not read all of words.
func wrapLimit(words []string) string {
	for _, w := range words {
		switch {
		case strings.HasPrefix(w, "BASH_FUNC_"):
			return "it gives a program the shell function " + shown(w) + " in its environment (define the function in a script instead)"
		case prefixWord.MatchString(w) && !assignWord.MatchString(w):
			return "it has " + shown(w) + " before a command on the same line (put a ; or a line break between them)"
		}
	}
	return tooManyWrappers
}

// unbalancedError is errUnbalanced with the place in the text.
type unbalancedError struct{ at string }

func (e *unbalancedError) Error() string { return errUnbalanced.Error() + ", at " + e.at }

func (e *unbalancedError) Unwrap() error { return errUnbalanced }

// shownLine is the rest of the line text starts with, as a message quotes it.
func shownLine(text string) string {
	line, _, _ := strings.Cut(clipped(text), "\n")
	return shown(line)
}

func unbalancedAt(text string, i int) error {
	from := max(strings.LastIndexByte(text[:i], '\n')+1, i-20)
	for from < i && !utf8.RuneStart(text[from]) {
		from++
	}
	return &unbalancedError{fmt.Sprintf("%s in line %d", shownLine(text[from:]), 1+strings.Count(text[:i], "\n"))}
}

// runCause is why the gate does not know program, as unknownRun has it, and
// what to write instead.
func runCause(program string) string {
	switch {
	case strings.HasPrefix(program, `"((`):
		return "which some shells run as a subshell. Take the output first: n=$(...); (( n > 1 )) for (( $(...) > 1 ))."
	case oddAssignment.MatchString(program):
		return "which some shells run as a program and not as an assignment. Put quotes around what the shell expands, as in a[\"$i\"]=\"$x\" or s+=\"$(date)\"."
	}
	return "a substitution or a variable that may split into several words or name a shell, an interpreter, source, xargs, parallel, a wrapper or a path. Write the program itself in the command. In a condition, write [[ a ]] || [[ $x == b ]] for [[ a || $x == b ]]."
}

// oddAssignment matches an assignment that some shells run as a program, in a
// word shown to the agent.
var oddAssignment = regexp.MustCompile(`^"\w+(\[[^\]]*\])?\+?=|^"\w+\[`)

// argHostRef matches a script's argument in a word shown to the agent.
var argHostRef = regexp.MustCompile(`\$\{?[1-9@*]`)
