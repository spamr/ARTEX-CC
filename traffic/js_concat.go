package traffic

import (
	"bytes"
	"slices"
	"strings"
)

// maxJSRegexp is how long a regular expression in the arguments of a concat, or
// the list before one, may be to be recognized.
const maxJSRegexp = 256

// jsBeforeRegexp are the characters after which a slash starts a regular
// expression. After < it does too, but a closing tag in a string is more likely.
const jsBeforeRegexp = "(,=:[!&|?{};+-*%~^>"

// Kinds of an open bracket in jsConcat, beside '(', '[', '{' and '`'.
const (
	jsOfString  = 's' // concat of a string literal
	jsOfUnknown = 'c' // concat of a variable, which may hold a string or a list
	jsOfList    = 'l'
)

// jsConcat follows a script from .concat( to the bracket that closes it, however
// far that is, to tell which strings are its arguments. It passes over strings,
// templates, comments and regular expressions, also in code that is itself in a
// string, where quotes have backslashes before them. Outside of a concat it
// follows nothing, so code that it misreads is left behind with the call. Each
// byte is looked at once, apart from those of a regular expression.
type jsConcat struct {
	open    []byte // brackets and templates not closed yet
	count   [3]int // how many of them are round, square and curly
	until   int    // offset where a comment, regular expression or escape ends
	quote   byte   // of the string it is in, or 0
	depth   int    // backslashes before that quote
	slashes int    // backslashes right before this byte
	prev    byte   // the last byte of code that is no space
	starts  bool   // a string starts at this byte
	direct  bool   // the last string that started is an argument
	closed  int    // offset after the last bracket closed
	kind    byte   // of that bracket

	lastLine, lastComment int // offsets of the last line end and */ of the script
}

func newJSConcat(src []byte) jsConcat {
	return jsConcat{lastLine: bytes.LastIndexByte(src, '\n'), lastComment: bytes.LastIndex(src, []byte("*/"))}
}

func (p *jsConcat) top() byte {
	if len(p.open) == 0 {
		return 0
	}
	return p.open[len(p.open)-1]
}

// step moves to src[i]. It must be called for each i in turn.
func (p *jsConcat) step(src []byte, i int) {
	p.starts = false
	c := src[i]
	if len(p.open) == 0 {
		if c == '(' {
			p.push(src, i)
		}
		return
	}
	if i < p.until {
		return
	}
	slashes := p.slashes
	if c == '\\' {
		p.slashes++
		return
	}
	p.slashes = 0
	switch {
	case p.quote != 0:
		// A quote inside the string has more backslashes than the one that began it.
		if c == p.quote && (slashes-p.depth)%(2*(p.depth+1)) == 0 || c == '\n' && slashes == 0 {
			p.quote, p.prev = 0, '"'
		}
		return
	case p.top() == '`':
		if c == '`' && slashes%2 == 0 {
			p.open, p.prev = p.open[:len(p.open)-1], '"'
		} else if c == '{' && slashes == 0 && src[i-1] == '$' {
			p.push(src, i)
		}
		return
	}
	switch c {
	case ' ', '\t', '\r', '\n':
		return
	case '"', '\'':
		p.quote, p.depth = c, slashes
		p.starts, p.direct = true, jsIsString(p.top())
		return
	case '`':
		p.starts, p.direct = true, jsIsString(p.top())
		p.open = append(p.open, c)
		return
	case '(', '[', '{':
		p.push(src, i)
	case ')', ']', '}':
		p.pop(c, i)
	case '/':
		p.until = p.skip(src, i)
		if p.until > i && (src[i+1] == '/' || src[i+1] == '*') {
			return // a comment does not count as code
		}
	}
	p.prev = c
}

// jsIsString reports whether a bracket is that of a concat which, as far as can
// be told, joins strings.
func jsIsString(bracket byte) bool { return bracket == jsOfString || bracket == jsOfUnknown }

func (p *jsConcat) push(src []byte, i int) {
	c := src[i]
	switch {
	case c == '[' && p.top() == jsOfUnknown && (p.prev == '(' || p.prev == ','):
		p.open[len(p.open)-1] = jsOfList // one of the arguments is a list
	case c == '(':
		call := bytes.TrimRight(src[:i], jsSpace)
		of, ok := bytes.CutSuffix(call, []byte(".concat"))
		switch {
		case ok:
			of = bytes.TrimRight(bytes.TrimSuffix(of, []byte("?")), jsSpace)
			c = jsOfUnknown
			if bytes.HasSuffix(of, []byte(")")) && p.closed == len(of) && p.kind != '(' {
				c = p.kind
			} else if len(of) > 0 && strings.IndexByte("\"'`", of[len(of)-1]) >= 0 {
				c = jsOfString
			} else if jsListEnds(of) {
				c = jsOfList
			}
		case len(p.open) == 0:
			return
		case p.top() != '{' && p.top() != '[' && strings.IndexByte("(,?:+|&=", p.prev) >= 0:
			c = p.top() // round brackets that only group
		}
	}
	p.open = append(p.open, c)
	p.count[jsBracket(c)]++
	p.prev = src[i]
}

// jsListEnds reports whether b ends with a list, as in ["a"], and not with an
// element of one, as in a[0]. One that holds brackets or is long is not recognized.
func jsListEnds(b []byte) bool {
	b, ok := bytes.CutSuffix(b, []byte("]"))
	b = b[max(0, len(b)-maxJSRegexp):]
	i := bytes.LastIndexAny(b, "[]")
	if !ok || i < 0 || b[i] == ']' {
		return false
	}
	b = bytes.TrimRight(b[:i], jsSpace)
	return len(b) == 0 || bytes.HasSuffix(b, []byte("return")) || !jsNameChar(b[len(b)-1]) && b[len(b)-1] != ')' && b[len(b)-1] != ']'
}

// pop closes the innermost bracket that fits c, and those left open inside it.
func (p *jsConcat) pop(c byte, i int) {
	kind := jsBracket(c)
	if p.count[kind] == 0 {
		return
	}
	for {
		last := p.top()
		p.open = p.open[:len(p.open)-1]
		if last == '`' {
			continue
		}
		p.count[jsBracket(last)]--
		if jsBracket(last) == kind {
			p.closed, p.kind = i+1, last
			return
		}
	}
}

func jsBracket(c byte) int {
	switch c {
	case '[', ']':
		return 1
	case '{', '}':
		return 2
	}
	return 0
}

// argument returns the brackets around the string that starts at this byte when it
// is an argument of a concat of strings, and nil when it is not.
func (p *jsConcat) argument() []byte {
	if !p.starts || !p.direct {
		return nil
	}
	return bytes.TrimSuffix(p.open, []byte("`"))
}

// around is argument for the string that this byte is inside of, if quote ends it.
func (p *jsConcat) around(quote byte) []byte {
	open, template := bytes.CutSuffix(p.open, []byte("`"))
	inside := p.direct && p.quote == quote
	if quote == '`' {
		inside = template && p.quote == 0 && len(open) > 0 && jsIsString(open[len(open)-1])
	}
	if p.starts || !inside {
		return nil
	}
	return open
}

// skip returns where the comment or regular expression at src[i] ends, or i when
// the slash there is a division or the comment has no end.
func (p *jsConcat) skip(src []byte, i int) int {
	rest := src[i+1:]
	switch {
	case bytes.HasPrefix(rest, []byte("*")) && i+2 <= p.lastComment:
		return i + 2 + bytes.Index(rest[1:], []byte("*/")) + 2
	case bytes.HasPrefix(rest, []byte("/")) && i+2 <= p.lastLine:
		return i + 1 + bytes.IndexByte(rest, '\n')
	case len(rest) == 0 || rest[0] == '*' || rest[0] == '/':
		return i
	}
	if strings.IndexByte(jsBeforeRegexp+"<", p.prev) < 0 && !bytes.HasSuffix(bytes.TrimRight(src[max(0, i-16):i], jsSpace), []byte("return")) {
		return i
	}
	class := false
	for n := 0; n < min(len(rest), maxJSRegexp) && rest[n] != '\n'; n++ {
		switch rest[n] {
		case '\\':
			n++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i + 1 + n + 1
			}
		}
	}
	return i
}

// jsContinues reports whether src goes on to join something to the string that
// ends there. For an argument of a concat, open has the brackets around it, and the
// next argument is joined to it too.
func jsContinues(src, open []byte) bool {
	next := bytes.TrimLeft(src, jsSpace)
	for ; len(open) > 0 && jsIsString(open[len(open)-1]); open = open[:len(open)-1] {
		if bytes.HasPrefix(next, []byte(",")) {
			return true
		}
		rest, ok := bytes.CutPrefix(next, []byte(")"))
		if !ok {
			break
		}
		next = bytes.TrimLeft(rest, jsSpace)
	}
	return slices.ContainsFunc([]string{"+", ".concat(", "?.concat("}, func(s string) bool { return bytes.HasPrefix(next, []byte(s)) })
}

// jsEndsRegexp reports whether the quote at src[i] is the last character of a
// regular expression, as in /"/g, so that the slash after it starts no path.
func jsEndsRegexp(src []byte, i int) bool {
	if !jsAfterRegexpRe.Match(src[i+1 : min(len(src), i+32)]) {
		return false
	}
	before := src[max(0, i-maxJSRegexp):i]
	before, escape := before[bytes.LastIndexByte(before, '\n')+1:], true
	for escape {
		slash := bytes.LastIndexByte(before, '/')
		if slash < 0 {
			return false
		}
		before, escape = bytes.CutSuffix(before[:slash], []byte(`\`))
	}
	before = bytes.TrimRight(before, jsSpace)
	return len(before) == 0 || strings.IndexByte(jsBeforeRegexp, before[len(before)-1]) >= 0 || bytes.HasSuffix(before, []byte("return"))
}
