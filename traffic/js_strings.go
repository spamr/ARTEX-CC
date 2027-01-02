package traffic

import (
	"bytes"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxJSURL is the longest URL returned from a script, in bytes.
	maxJSURL = 512
	// maxJSLiteral is how much of a string literal is read for one.
	maxJSLiteral = 4 * maxJSURL
	// jsPart stands in a URL for what the script fills in when it runs.
	jsPart = "{}"
	// maxJSNested is how many backquotes of inner templates a template may have.
	maxJSNested = 8
	maxJSInner  = 256 // bytes of the expressions in an attribute, when they have quotes
	maxJSName   = 32  // longer than any name looked for
	jsSpace     = " \t\r\n"
	jsQuotes    = jsSpace + "\"'`\\" // and the space around them
	// jsCut ends a URL of which the rest is not shown.
	jsCut = "…"
)

// jsURL is a URL or path written in a script.
type jsURL struct {
	value  string
	method string // from the name of the call that takes it, or ""
	login  bool   // a login in it was removed
}

var (
	// jsAuthorityRe matches what stands between the slashes of a URL and its path,
	// also in a URL that is percent-encoded once or twice, and after variables at
	// the start: (colon)slashes(host).
	jsAuthorityRe = regexp.MustCompile(`(?i)(?:(:|%(?:25)?3A|)(?:/|%(?:25)?2F){2,}|^(?:\{[\w.$-]*\})+)([^/?#&]*)`)
	// jsBareLoginRe matches the login of a URL without a scheme.
	jsBareLoginRe = regexp.MustCompile(`^[^/?#:@%{]+:[^/?#@]*@`)
	// jsHostEndRe matches what ends the host of an encoded URL. In one that is
	// not, these belong to a password.
	jsHostEndRe = regexp.MustCompile(`(?i)%(?:25)?(?:2F|3F|23|26|20)`)
	jsColonRe   = regexp.MustCompile(`(?i):|%(?:25)?3A`)
	jsAtRe      = regexp.MustCompile(`(?i)@|%(?:25)?40`)
	// jsHostRe matches a URL from the start of its host to its path.
	jsHostRe = regexp.MustCompile(`//[^/?#]*`)
	jsPortRe = regexp.MustCompile(`^(?:\d|\{[\w.$-]*\})*$`)
	// jsBaseRe matches the variables, {} or named, that stand before a path.
	jsBaseRe = regexp.MustCompile(`^(?:\{[\w.$-]*\})+`)
	jsVarRe  = regexp.MustCompile(`\{[^{}]*\}`)
	// jsSchemeRe matches the start of javascript:, mailto: and the like.
	jsSchemeRe = regexp.MustCompile(`^[\w+.-]+:`)
	// jsPageRe matches the name of a page or data file.
	jsPageRe = regexp.MustCompile(`(?i)^[^#]*\.(?:php\d?|[sx]?html?|as[hmp]x?|jspx?|do|action|cgi|pl|cfm|json|xml|js|csv|pdf)(?:#|$)`)
	// jsRouteRe matches a parameter of a Next.js route: [id], [...slug].
	jsRouteRe = regexp.MustCompile(`[-/._]\[{1,2}(?:\.\.\.)?\w+(?:-\w{2,})*\]{1,2}`)
	// jsGroupRe matches a group at the start of one: /(auth), /(..).
	jsGroupRe = regexp.MustCompile(`^/\([\w.-]+\)`)
	// jsAfterRegexpRe matches the end of a regular expression with what shows that
	// it is none of a path.
	jsAfterRegexpRe = regexp.MustCompile(`^/(?:[dgimsuvy]+[),;:\]}|&\s]|[dgimsuvy]*\.(?:exec|test|source)\b)`)
)

// jsStaticExts are the files an application loads that hold no code.
var jsStaticExts = strings.Fields(".png .jpg .jpeg .gif .svg .webp .avif .ico .bmp .cur .css .woff .woff2 .ttf .otf .eot .mp3 .mp4 .webm .ogg .wav")

// mimeTypes are the types that calls such as get take in maps and headers.
var mimeTypes = []string{"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/"}

// jsLeftOut counts the strings that scanJS leaves out.
type jsLeftOut struct {
	static int // files of jsStaticExts
	long   int // URLs over maxJSURL
	odd    int // paths with a character that no URL has
}

// scanJS calls emit with each URL and path in the string literals of src, and
// returns how much of src it read: all, unless stop, which it asks now and then,
// returns true. It does not parse the script: a quote is taken for the start of a
// string, which a regular expression or comment before it cannot upset. A scan of a
// literal passes at most maxJSNested quotes of its kind before its end, so the time
// is linear in len(src).
func scanJS(src []byte, stop func() bool, emit func(jsURL)) (read int, left jsLeftOut) {
	calls := newJSConcat(src)
	literals := 0
	for i, c := range src {
		if i%(256<<10) == 0 && stop() {
			return i, left
		}
		if c == '(' || len(calls.open) > 0 {
			calls.step(src, i)
		}
		if c != '"' && c != '\'' && c != '`' {
			continue
		}
		if literals++; literals%1024 == 0 && stop() {
			return i, left
		}
		if jsEndsRegexp(src, i) {
			continue
		}
		argument := calls.argument()
		// The backslash is that of a quote inside another string.
		before := argument != nil || bytes.HasSuffix(bytes.TrimRight(src[:i], jsSpace+`\`), []byte("+"))
		value, end, state := readJSLiteral(src, i, before, &calls)
		if state == jsNone || value == "" {
			continue
		}
		method, call := jsCall(src[:i])
		if !strings.ContainsAny(value, "/?") && call != jsTakesURL && call != jsAttribute {
			continue
		}
		if argument == nil && src[end-2] != '\\' {
			argument = calls.around(src[end-1])
		}
		after := state == jsWhole && jsContinues(src[end:], argument)
		if before && !strings.HasPrefix(value, jsPart) {
			value = jsPart + value
		}
		if after && !strings.HasSuffix(value, jsPart) {
			value += jsPart
		}
		if state == jsOdd {
			value = strings.TrimSuffix(value, "(") // of a pattern in a route
		}
		if value == "" {
			continue
		}
		if !looksLikeURL(value, call) {
			if value[0] == '/' && strings.Contains(value, "[") && hasJSName(value) {
				left.odd++
			}
			continue
		}
		file, _, query := strings.Cut(value, "?")
		file, _, _ = strings.Cut(file, "#")
		switch {
		case state == jsOdd && !query:
			left.odd++
			continue
		case state == jsLong || len(value) > maxJSURL:
			left.long++
			continue
		case slices.Contains(jsStaticExts, strings.ToLower(path.Ext(file))):
			left.static++
			continue
		case state != jsWhole:
			value += jsCut
		}
		u := jsURL{method: method}
		u.value, u.login = removeJSLogin(value, state != jsWhole)
		emit(u)
	}
	return len(src), left
}

// removeJSLogin removes the logins from a URL and from those in its query, which
// may be percent-encoded. A colon after a host name without a port behind it
// starts a password when an @ follows somewhere, or when the string goes on where
// it is not shown. The end of the login cannot be told then, so the URL is cut
// before it.
func removeJSLogin(value string, cut bool) (stripped string, found bool) {
	if !strings.ContainsAny(value, "@%") && !cut && !strings.HasSuffix(value, jsPart) {
		return value, false // the rest is slow for a script of many URLs
	}
	if bare := jsBareLoginRe.FindString(value); bare != "" && !strings.HasPrefix(bare, "mailto:") {
		stripped, _ = removeJSLogin(value[len(bare):], cut)
		return stripped, true
	}
	var out strings.Builder
	done := 0
	for pos := 0; ; {
		m := jsAuthorityRe.FindStringSubmatchIndex(value[pos:])
		if m == nil {
			break
		}
		start, from, end := pos+m[0], pos+m[4], pos+m[5]
		if strings.Contains(value[start:from], "%") {
			if loc := jsHostEndRe.FindStringIndex(value[from:end]); loc != nil {
				end = from + loc[0]
			}
		}
		pos = end
		host := value[from:end]
		// Two slashes inside a path start no host: cdn.example.com//react@18.
		base := value[start] == '{'
		scheme := m[2] < m[3] || strings.HasSuffix(value[:start], ":") || jsBaseRe.FindString(value) == value[:start]
		if at := jsLastMatch(jsAtRe, host); at != nil && (scheme || jsColonRe.MatchString(host[:at[0]])) {
			out.WriteString(value[done:from])
			done, found = from+at[1], true
			host = host[at[1]:]
		}
		if base { // a colon is more likely that of a name such as users:search
			continue
		}
		if addr, rest, ok := strings.Cut(host, "]"); ok && strings.HasPrefix(addr, "[") {
			if _, err := netip.ParseAddr(addr[1:]); err == nil {
				host = rest // without the colons of an IPv6 address
			}
		}
		colon := jsLastMatch(jsColonRe, host)
		if colon == nil || jsPortRe.MatchString(host[colon[1]:]) {
			continue
		}
		if jsAtRe.MatchString(value[end:]) || end == len(value) && (cut || strings.HasSuffix(value, jsPart)) {
			out.WriteString(value[min(done, from):from])
			return out.String() + jsCut, true
		}
	}
	return out.String() + value[done:], found
}

// jsLastMatch returns where the last match of re in s starts and ends, or nil.
func jsLastMatch(re *regexp.Regexp, s string) []int {
	all := re.FindAllStringIndex(s, -1)
	if len(all) == 0 {
		return nil
	}
	return all[len(all)-1]
}

// How readJSLiteral read a string.
type jsState int

const (
	jsNone  jsState = iota // it cannot be a URL
	jsWhole                // to its end
	jsOdd                  // to a character that no URL has
	jsOpen                 // to a template expression whose end is not found
	jsLong                 // to maxJSLiteral
)

// readJSLiteral returns the string that starts at the quote src[start] and the
// offset where reading it ended. Template expressions become jsPart; one
// whose end is not found ends the string. A quote behind backslashes is its end too,
// which is how a string inside a string looks. joined says that the script joins it
// to something before it.
func readJSLiteral(src []byte, start int, joined bool, calls *jsConcat) (value string, end int, state jsState) {
	quote := src[start]
	if start+1 >= len(src) || !jsURLStart(src[start+1]) {
		return "", start, jsNone
	}
	stop := min(len(src), start+maxJSLiteral)
	var out []byte
	ticks := 0
	outer, inner := quote, stop // the kind of string that expressions are in, and where the last one ends
	odd := func(i int) (string, int, jsState) {
		// Code between two strings looks the same but for the end of the line.
		n := bytes.IndexByte(src[i:stop], quote)
		if quote != '`' && bytes.IndexByte(src[i:i+max(n, 0)], '\n') >= 0 || n < 0 && (stop == len(src) || src[start+1] != '/') {
			return "", i, jsNone
		}
		if n < 0 {
			return string(out), stop, jsOdd
		}
		return string(out), i + n + 1, jsOdd
	}
	for i := start + 1; i < stop; i++ {
		c := src[i]
		switch {
		case c == quote:
			return string(out), i + 1, jsWhole
		case c == '$' && i+1 < stop && src[i+1] == '{':
			out = append(out, jsPart...)
			from := i + 2
			i = jsExpressionEnd(src[:inner], from, outer, &ticks)
			if i < 0 && outer != '`' { // an attribute inside a template
				if _, call := jsCall(src[:start]); call == jsNoCall {
					return "", start, jsNone
				}
				outer, inner = '`', min(stop, from+maxJSInner)
				i = jsExpressionEnd(src[:inner], from, outer, &ticks)
			}
			if i < 0 {
				return string(out), stop, jsOpen
			}
		case c == '\\':
			at := i
			for i+1 < stop && src[i+1] == '\\' {
				i++
			}
			if i+1 >= stop {
				return "", i, jsNone
			}
			i++
			if src[i] == quote || jsInnerEnd(src, i, quote, joined, calls) {
				return string(out), i + 1, jsWhole
			}
			r, n := jsEscape(src[i:stop])
			if n == 0 || r < utf8.RuneSelf && !jsURLChar(byte(r)) || unicode.In(r, unicode.Z) {
				return odd(at)
			}
			out = utf8.AppendRune(out, r)
			i += n - 1
		case c >= utf8.RuneSelf:
			r, n := utf8.DecodeRune(src[i:stop])
			if unicode.In(r, unicode.Z) { // a space other than that of ASCII
				return odd(i)
			}
			out = append(out, src[i:i+n]...)
			i += n - 1
		case jsURLChar(c):
			out = append(out, c)
		case jsInnerEnd(src, i, quote, joined, calls):
			return string(out), i + 1, jsWhole
		default:
			return odd(i)
		}
	}
	if stop == len(src) {
		return "", stop, jsNone
	}
	return string(out), stop, jsLong
}

// jsInnerEnd reports whether the string that began with quote ends at src[i]
// because one of them is inside the other, as in
//
//	'<a href="/users/'+id+'/edit">'
//
// The script goes on after the quote when that is the end of the outer string. Else
// the string was joined to one that began the inner string, which ends here.
func jsInnerEnd(src []byte, i int, quote byte, joined bool, calls *jsConcat) bool {
	c := src[i]
	if c == quote || c != '"' && c != '\'' && c != '`' {
		return false
	}
	if jsContinues(src[i+1:], calls.around(c)) {
		return true
	}
	return joined && i+1 < len(src) && strings.IndexByte(" \t\r\n>/,;:)]}\\"+string(quote), src[i+1]) >= 0
}

// jsExpressionEnd returns the offset of the brace that closes the template
// expression at i, or -1 when src ends first, a quote of the kind that began the
// literal does, or ticks passes maxJSNested: it counts the backquotes of the
// templates inside.
func jsExpressionEnd(src []byte, i int, quote byte, ticks *int) int {
	open := []byte{'{'} // what is not closed yet: braces and templates
	for ; i < len(src); i++ {
		c, inText := src[i], open[len(open)-1] == '`'
		switch {
		case c == '`' && quote == '`':
			if *ticks++; *ticks > maxJSNested {
				return -1
			}
			if inText {
				open = open[:len(open)-1]
			} else {
				open = append(open, '`')
			}
		case c == quote:
			return -1
		case inText && c == '\\':
			i++
		case c == '{' && (!inText || src[i-1] == '$'):
			open = append(open, '{')
		case c == '}' && !inText:
			if open = open[:len(open)-1]; len(open) == 0 {
				return i
			}
		}
	}
	return -1
}

// jsEscape decodes the escape whose backslash stood before s, for the
// characters that minifiers and JSON encoders escape in a URL.
func jsEscape(s []byte) (r rune, n int) {
	hex := func(from, digits int) (rune, int) {
		if len(s) < from+digits {
			return 0, 0
		}
		for _, c := range s[from : from+digits] {
			d := strings.IndexByte("0123456789abcdef", c|0x20)
			if d < 0 {
				return 0, 0
			}
			r = r<<4 | rune(d)
		}
		return r, from + digits
	}
	switch s[0] {
	case '/':
		return '/', 1
	case 'u':
		return hex(1, 4)
	case 'x':
		return hex(1, 2)
	}
	return 0, 0
}

func jsLetterOrDigit(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= utf8.RuneSelf
}

func jsNameChar(c byte) bool { return jsLetterOrDigit(c) || c == '_' || c == '$' }

func jsURLStart(c byte) bool {
	return jsLetterOrDigit(c) || strings.IndexByte(`/\$.{_?`, c) >= 0
}

func jsURLChar(c byte) bool {
	return jsLetterOrDigit(c) || strings.IndexByte("-._~:/?#[]@!$&()*+,;=%{}", c) >= 0
}

// looksLikeURL reports whether a string is an absolute URL or a path. A
// relative path is one only in a call that takes a URL, since module names,
// media types and date formats look the same.
func looksLikeURL(s string, call jsCallKind) bool {
	if strings.IndexByte(",;(", s[len(s)-1]) >= 0 { // code between two strings
		return false
	}
	rest := s
	if s[0] == '{' {
		rest = jsBaseRe.ReplaceAllString(s, "")
	}
	lower := strings.ToLower(rest)
	for _, scheme := range []string{"http://", "https://", "ws://", "wss://"} {
		if host, ok := strings.CutPrefix(lower, scheme); ok {
			return hasJSName(host)
		}
	}
	if strings.HasPrefix(rest, "//") {
		host, _, _ := strings.Cut(rest[2:], "/")
		return host != "" && jsLetterOrDigit(host[0]) && strings.Contains(host, ".")
	}
	file, _, _ := strings.Cut(rest, "?")
	if strings.Contains(file, "[") {
		file = jsRouteRe.ReplaceAllString(file, "")
	}
	if !hasJSName(rest) || strings.Contains(file, "[") { // as in a regular expression
		return false
	}
	if strings.HasPrefix(rest, "/") {
		return jsLetterOrDigit(rest[1]) || jsGroupRe.MatchString(rest) || strings.IndexByte("_.~@:{%-?#[", rest[1]) >= 0
	}
	if call == jsTakesURL {
		return true
	}
	page := strings.ContainsAny(rest, "/?") || call == jsAttribute && jsPageRe.MatchString(rest)
	return call != jsNoCall && page && (call != jsAttribute || !jsSchemeRe.MatchString(rest)) &&
		!slices.ContainsFunc(mimeTypes, func(m string) bool { return strings.HasPrefix(lower, m) })
}

// hasJSName reports whether anything in s is more than punctuation.
func hasJSName(s string) bool {
	return slices.ContainsFunc([]byte(s), jsLetterOrDigit)
}

// jsCallKind is what the code around a string says about it.
type jsCallKind int

const (
	jsNoCall     jsCallKind = iota
	jsMayTakeURL            // a call such as get, which maps and headers have too
	jsAttribute             // an attribute that links, which a variable may be named as too
	jsTakesURL              // a call or property that is for URLs
)

// jsAttributes are the attributes of HTML that hold a URL, without data-.
var jsAttributes = strings.Fields("href src action formaction")

// jsCallers are the names of calls that take a URL first, in lower case, with
// the method the name gives.
var jsCallers = map[string]struct {
	method string
	kind   jsCallKind
}{
	"get": {"GET", jsMayTakeURL}, "delete": {"DELETE", jsMayTakeURL}, "head": {"HEAD", jsMayTakeURL}, "options": {"OPTIONS", jsMayTakeURL},
	"getjson": {"GET", jsTakesURL}, "post": {"POST", jsTakesURL}, "put": {"PUT", jsTakesURL}, "patch": {"PATCH", jsTakesURL},
	"fetch": {"", jsTakesURL}, "axios": {"", jsTakesURL}, "ajax": {"", jsTakesURL}, "request": {"", jsMayTakeURL},
}

// jsCall returns what the code before a string does with it, and the method
// which that code names.
func jsCall(before []byte) (method string, kind jsCallKind) {
	// The backslash is that of a quote inside another string.
	before = bytes.TrimRight(before, jsSpace+`\`)
	if base, ok := bytes.CutSuffix(before, []byte("+")); ok { // get(this.base + "
		before = bytes.TrimRight(base, jsSpace)
		for len(before) > 0 && (jsNameChar(before[len(before)-1]) || before[len(before)-1] == '.') {
			before = before[:len(before)-1]
		}
		before = bytes.TrimRight(before, jsSpace)
		if text, ok := bytes.CutSuffix(before, []byte("+")); ok { // 'href="' + base + '
			before = bytes.TrimRight(text, jsQuotes)
		}
		if len(before) == 0 || strings.IndexByte("(,:=", before[len(before)-1]) < 0 {
			return "", jsNoCall
		}
	}
	if len(before) == 0 {
		return "", jsNoCall
	}
	last, before := before[len(before)-1], before[:len(before)-1]
	switch last {
	case '(': // get(" or (0, api.get)("
		name, _ := jsLastName(bytes.TrimSuffix(before, []byte(")")))
		c := jsCallers[name]
		return c.method, c.kind
	case ',': // open("GET", "
		verb, before := jsLastName(bytes.TrimRight(before, jsQuotes))
		before, ok := bytes.CutSuffix(bytes.TrimRight(before, jsQuotes), []byte("("))
		if name, _ := jsLastName(before); ok && (name == "open" || name == "request") && jsCallers[verb].method != "" {
			return jsCallers[verb].method, jsTakesURL
		}
	case ':', '=': // url: " or href="
		switch name, _ := jsLastName(bytes.TrimRight(before, jsQuotes)); {
		case name == "url":
			return "", jsTakesURL
		case last == '=' && slices.Contains(jsAttributes, name):
			return "", jsAttribute
		}
	}
	return "", jsNoCall
}

// jsLastName returns the name that b ends with, in lower case, and what stands
// before it.
func jsLastName(b []byte) (name string, before []byte) {
	b = bytes.TrimRight(b, jsSpace)
	i := len(b)
	for i > 0 && jsNameChar(b[i-1]) {
		i--
	}
	return strings.ToLower(string(b[i:min(len(b), i+maxJSName)])), b[:i]
}

// jsURLHost returns the host that a URL from a script names, "" for a path. The
// parts that the script fills in count as a name of their own.
func jsURLHost(value string) string {
	value = jsVarRe.ReplaceAllString(jsBaseRe.ReplaceAllString(value, ""), "0")
	loc := jsHostRe.FindStringIndex(value)
	if loc == nil || strings.ContainsAny(value[:loc[0]], "/?#") {
		return ""
	}
	u, err := url.Parse(value[loc[0]:loc[1]])
	if err != nil {
		return jsCut
	}
	return strings.ToLower(u.Hostname())
}
