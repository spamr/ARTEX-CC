package redact

import (
	"cmp"
	"container/heap"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Report counts what one call did. Skipped values were replaced by
// SkippedMarker; a caller marks the event as having a redaction error.
type Report struct {
	Redacted int
	Skipped  int
}

// Failed reports whether some value could not be processed.
func (r Report) Failed() bool { return r.Skipped > 0 }

func (r *Report) add(o Report) {
	r.Redacted += o.Redacted
	r.Skipped += o.Skipped
}

type span struct {
	start, end int
	rule       *compiled
}

// field applies the rules of loc to one value. path is the JSON path of a
// body:json value and nil elsewhere. drop reports that the value, with its
// key, is to be removed.
func (e *Engine) field(loc Location, key string, path []pathSeg, value string) (out string, drop bool, rep Report) {
	var allow []*compiled
	for _, c := range e.allow {
		if c.selects(loc, key, path) {
			allow = append(allow, c)
		}
	}
	return e.apply(e.selected(loc, key, path), allow, value)
}

// apply runs mask in order on value. The parts of a span that an allow rule
// or an earlier masking span covers are left to those; the rest is masked in
// pieces, so no part of a matched span is ever shown unmasked. A drop span
// with any part left drops the whole value.
func (e *Engine) apply(mask, allow []*compiled, value string) (out string, drop bool, rep Report) {
	if len(mask) == 0 {
		return value, false, rep
	}
	hits, ok := e.hits(mask, allow, value)
	if !ok {
		return SkippedMarker, false, Report{Skipped: 1}
	}
	if len(hits) == 0 {
		return value, false, rep
	}
	if slices.ContainsFunc(hits, func(h span) bool { return h.rule.action == ActionDrop }) {
		return "", true, Report{Redacted: 1}
	}
	var b strings.Builder
	last := 0
	for _, h := range hits {
		if ended(e.done) {
			return SkippedMarker, false, Report{Skipped: 1}
		}
		b.WriteString(value[last:h.start])
		b.WriteString(e.replace(h.rule, value[h.start:h.end]))
		last = h.end
	}
	b.WriteString(value[last:])
	return b.String(), false, Report{Redacted: len(hits)}
}

// hits returns the parts of value to mask, in order. ok is false when value is
// too large or the engine's context has ended.
func (e *Engine) hits(mask, allow []*compiled, value string) (hits []span, ok bool) {
	if len(value) > e.maxBody {
		return nil, false
	}
	var spans []span
	for _, rules := range [][]*compiled{allow, mask} {
		for _, c := range rules {
			spans = append(spans, c.spans(value, e.done)...)
		}
	}
	if e.cuts != nil {
		if at := e.cuts(value); len(at) > 0 {
			for _, c := range mask {
				spans = append(spans, c.cutSpans(value, at, e.done)...)
			}
		}
	}
	hits = settle(spans, e.done)
	return hits, !ended(e.done)
}

// Page returns body[from:to], a page of a longer text, with the marker in place
// of each masked value, also of the part of one that reaches in from before from
// or on past to. body needs LongestValue bytes on either side of the page, and a
// few for the boundary.
func (e *Engine) Page(body string, from, to int) string {
	mask := e.selected(LocBody, "", nil)
	var allow []*compiled
	for _, c := range e.allow {
		if c.selects(LocBody, "", nil) {
			allow = append(allow, c)
		}
	}
	hits, ok := e.hits(mask, allow, body)
	if !ok {
		return SkippedMarker
	}
	var b strings.Builder
	last := from
	for i := 0; i < len(hits); i++ {
		// Values that overlap are settled as parts side by side.
		h := hits[i]
		for i+1 < len(hits) && hits[i+1].start == h.end {
			i++
			h.end = hits[i].end
		}
		if h.end <= from || h.start >= to {
			continue
		}
		b.WriteString(body[last:max(h.start, from)])
		b.WriteString(e.replace(h.rule, body[h.start:h.end]))
		last = min(h.end, to)
	}
	return b.String() + body[last:to]
}

// LongestValue is the length of the longest literal value the rules mask.
func (e *Engine) LongestValue() int {
	longest := 0
	for _, c := range e.mask {
		for _, v := range c.values {
			longest = max(longest, len(v))
		}
	}
	return longest
}

func (e *Engine) selected(loc Location, key string, path []pathSeg) []*compiled {
	var out []*compiled
	for _, c := range e.mask {
		if c.selects(loc, key, path) {
			out = append(out, c)
		}
	}
	return out
}

// settle returns the parts of spans to mask, in the order of the text. Where
// spans overlap, the one listed first takes the part they share; what an allow
// rule's span takes is left out. The result is unusable once done is closed.
func settle(spans []span, done <-chan struct{}) []span {
	order := make([]int, len(spans))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(spans[a].start, spans[b].start) })
	var out []span
	var open spanHeap // the spans that reach pos, first listed on top
	last := -1        // the span the last part of out came from
	for pos := 0; !ended(done); {
		for len(open) > 0 && spans[open[0]].end <= pos {
			heap.Pop(&open)
		}
		if len(open) == 0 {
			if len(order) == 0 {
				return out
			}
			pos = max(pos, spans[order[0]].start)
		}
		for ; len(order) > 0 && spans[order[0]].start <= pos; order = order[1:] {
			switch s := spans[order[0]]; {
			case s.end > pos:
				heap.Push(&open, order[0])
			case s.rule.allow:
				last = -1 // an empty allow span splits the part around it
			}
		}
		if len(open) == 0 {
			continue
		}
		s := spans[open[0]]
		end := s.end
		if len(order) > 0 {
			end = min(end, spans[order[0]].start)
		}
		switch {
		case s.rule.allow:
			last = -1
		case last == open[0] && out[len(out)-1].end == pos:
			out[len(out)-1].end = end
		default:
			out = append(out, span{pos, end, s.rule})
			last = open[0]
		}
		pos = end
	}
	return nil
}

type spanHeap []int

func (h spanHeap) Len() int           { return len(h) }
func (h spanHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h spanHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *spanHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *spanHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func (c *compiled) selects(loc Location, key string, path []pathSeg) bool {
	if !c.in[loc] {
		return false
	}
	if len(c.keys) > 0 && !anyGlob(c.keys, key) {
		return false
	}
	if anyGlob(c.except, key) {
		return false
	}
	if len(c.paths) > 0 {
		for _, p := range c.paths {
			if pathMatch(p, path) {
				return true
			}
		}
		return false
	}
	return true
}

func anyGlob(globs []string, key string) bool {
	for _, g := range globs {
		if globMatch(g, key) {
			return true
		}
	}
	return false
}

func pathMatch(pattern, path []pathSeg) bool {
	if len(pattern) != len(path) {
		return false
	}
	for i, p := range pattern {
		got := path[i]
		switch {
		case p.any:
		case p.isIdx:
			if !got.isIdx || got.idx != p.idx {
				return false
			}
		default:
			if got.isIdx || got.key != p.key {
				return false
			}
		}
	}
	return true
}

// spans returns the parts of value the rule matches: every regex match (or
// its group) and every occurrence of a literal value at token boundaries, or
// the whole value when the rule has neither.
func (c *compiled) spans(value string, done <-chan struct{}) []span {
	if !c.valueMatched() {
		return []span{{0, len(value), c}}
	}
	var out []span
	if c.re != nil {
		for _, m := range c.re.FindAllStringSubmatchIndex(value, -1) {
			if s, e := m[2*c.group], m[2*c.group+1]; s >= 0 {
				out = append(out, span{s, e, c})
			}
		}
	}
	return append(out, c.valueSpans(value, done)...)
}

func (c *compiled) indexValues() {
	if len(c.values) == 0 {
		return
	}
	// values is sorted longest first.
	c.prefixLen = min(8, len(c.values[len(c.values)-1]))
	c.byPrefix = map[string][]int{}
	for i, v := range c.values {
		c.byPrefix[v[:c.prefixLen]] = append(c.byPrefix[v[:c.prefixLen]], i)
		c.firstByte[v[0]] = true
	}
}

// valueSpans finds the literal values in one pass over value. Spans are
// ordered by value, longest first, and those of one value do not overlap.
func (c *compiled) valueSpans(value string, done <-chan struct{}) []span {
	if len(c.values) == 0 {
		return nil
	}
	type match struct {
		span
		value int
	}
	var found []match
	var ends map[int]int // by value, the end of its last match
	for s := 0; s+c.prefixLen <= len(value); s++ {
		if s%(1<<16) == 0 && ended(done) {
			return nil
		}
		if !c.firstByte[value[s]] {
			continue
		}
		for _, i := range c.byPrefix[value[s:s+c.prefixLen]] {
			v := c.values[i]
			if s < ends[i] || !strings.HasPrefix(value[s:], v) || !atBoundary(value, s, s+len(v)) {
				continue
			}
			if ends == nil {
				ends = map[int]int{}
			}
			ends[i] = s + len(v)
			found = append(found, match{span{s, s + len(v), c}, i})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].value < found[j].value })
	out := make([]span, len(found))
	for i, m := range found {
		out[i] = m.span
	}
	return out
}

// cutSpans finds, before each place in cuts, the longest start of a literal
// value that the text ends with there.
func (c *compiled) cutSpans(value string, cuts []int, done <-chan struct{}) []span {
	var out []span
	for _, v := range c.values {
		// shorter[k] is the longest start of v, shorter than k+1, that v[:k+1] ends with.
		shorter := make([]int, len(v))
		extend := func(k int, b byte) int {
			for k > 0 && v[k] != b {
				k = shorter[k-1]
			}
			if v[k] == b {
				k++
			}
			return k
		}
		for i := 1; i < len(v); i++ {
			shorter[i] = extend(shorter[i-1], v[i])
		}
		for _, end := range cuts {
			if ended(done) {
				return nil
			}
			k := 0
			for i := max(0, end-len(v)+1); i < end; i++ {
				k = extend(k, value[i])
			}
			for k > 0 && !atBoundary(value, end-k, end) {
				k = shorter[k-1]
			}
			if k > 0 {
				out = append(out, span{end - k, end, c})
			}
		}
	}
	return out
}

// atBoundary reports whether value[s:e] is not part of a longer word: a
// match that starts or ends with a word character must not continue one. A
// percent escape (%3D) or backslash escape (\n, ") just before the match
// counts as a boundary, since its last character belongs to the escape, not
// to a word; letters, digits and _ otherwise join words, so x_Secret123 and
// 1Secret123 are not matches. Chinese, Japanese, Korean, Thai, Lao, Khmer and
// Burmese text runs words together without spaces, so its letters never join
// a word.
func atBoundary(value string, s, e int) bool {
	first, _ := utf8.DecodeRuneInString(value[s:e])
	if isWord(first) && s > 0 && !endsWithEscape(value[:s]) {
		if prev, _ := utf8.DecodeLastRuneInString(value[:s]); isWord(prev) {
			return false
		}
	}
	last, _ := utf8.DecodeLastRuneInString(value[s:e])
	if isWord(last) && e < len(value) {
		if next, _ := utf8.DecodeRuneInString(value[e:]); isWord(next) {
			return false
		}
	}
	return true
}

func endsWithEscape(p string) bool {
	n := len(p)
	switch {
	case n >= 3 && p[n-3] == '%' && isHex(p[n-2]) && isHex(p[n-1]):
		return true
	case n >= 6 && p[n-5] == 'u' && isHex(p[n-4]) && isHex(p[n-3]) && isHex(p[n-2]) && isHex(p[n-1]) && escapes(p, n-6):
		return true
	case n >= 4 && p[n-3] == 'x' && isHex(p[n-2]) && isHex(p[n-1]) && escapes(p, n-4):
		return true
	case n >= 2 && strings.IndexByte("bfnrt", p[n-1]) >= 0 && escapes(p, n-2):
		return true
	}
	return false
}

// escapes reports whether p[i] is a backslash that starts an escape: one
// ending an odd run of backslashes, since each \\ pair is a literal backslash.
func escapes(p string, i int) bool {
	run := 0
	for j := i; j >= 0 && p[j] == '\\'; j-- {
		run++
	}
	return run%2 == 1
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isWord(r rune) bool {
	if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul,
		unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar) || cjkMark(r) {
		return false
	}
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// cjkMark reports the letters of script Common that are written inside CJK
// text: the prolonged sound mark, the half-width prolonged sound mark, the
// half-width voiced and semi-voiced sound marks, and the closing mark 〆.
func cjkMark(r rune) bool {
	return r == 0x30FC || r == 0xFF70 || r == 0xFF9E || r == 0xFF9F || r == 0x3006
}

func (e *Engine) replace(c *compiled, v string) string {
	switch c.action {
	case ActionHash:
		return "[HMAC:" + Hash(e.key, []byte(v)) + "]"
	case ActionLength:
		return "[LENGTH:" + strconv.Itoa(len(v)) + "]"
	case ActionPartial:
		r := []rune(v)
		// Never show more than half of the value.
		if 2*(c.keepStart+c.keepEnd) > len(r) {
			return c.render(v)
		}
		return string(r[:c.keepStart]) + "****" + string(r[len(r)-c.keepEnd:])
	}
	return c.render(v)
}

func (c *compiled) render(v string) string {
	return strings.NewReplacer("{type}", c.typ, "{rule}", c.id, "{len}", strconv.Itoa(len(v))).Replace(c.marker)
}

func (e *Engine) uses(loc Location) bool {
	for _, c := range e.mask {
		if c.in[loc] {
			return true
		}
	}
	return false
}

// Text applies the body rules to a body read as text.
func (e *Engine) Text(body string) (string, Report) {
	out, drop, rep := e.field(LocBody, "", nil, body)
	if drop {
		return "", rep
	}
	return out, rep
}

// Header applies the cookie rules to each Cookie and Set-Cookie pair, then
// the header rules to every value, in place.
func (e *Engine) Header(h http.Header) Report {
	var rep Report
	for name, vals := range h {
		kept := vals[:0]
		for _, v := range vals {
			switch http.CanonicalHeaderKey(name) {
			case "Cookie":
				var r Report
				v, r = e.cookie(v)
				rep.add(r)
			case "Set-Cookie":
				var r Report
				var drop bool
				v, drop, r = e.setCookie(v)
				rep.add(r)
				if drop {
					continue
				}
			}
			out, drop, r := e.field(LocHeader, name, nil, v)
			rep.add(r)
			if !drop {
				kept = append(kept, out)
			}
		}
		if len(kept) == 0 {
			delete(h, name)
		} else {
			h[name] = kept
		}
	}
	return rep
}

func (e *Engine) cookie(v string) (string, Report) {
	if !e.uses(LocCookie) {
		return v, Report{}
	}
	var rep Report
	var out []string
	for _, pair := range strings.Split(v, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, val, ok := strings.Cut(pair, "=")
		if !ok {
			out = append(out, pair)
			continue
		}
		nv, drop, r := e.field(LocCookie, name, nil, val)
		rep.add(r)
		if !drop {
			out = append(out, name+"="+nv)
		}
	}
	if rep.Redacted == 0 && rep.Skipped == 0 {
		return v, rep
	}
	return strings.Join(out, "; "), rep
}

func (e *Engine) setCookie(v string) (string, bool, Report) {
	if !e.uses(LocCookie) {
		return v, false, Report{}
	}
	pair, attrs, hasAttrs := strings.Cut(v, ";")
	name, val, ok := strings.Cut(pair, "=")
	if !ok {
		return v, false, Report{}
	}
	nv, drop, rep := e.field(LocCookie, strings.TrimSpace(name), nil, val)
	if drop || rep.Redacted+rep.Skipped == 0 {
		return v, drop, rep
	}
	out := name + "=" + nv
	if hasAttrs {
		out += ";" + attrs
	}
	return out, false, rep
}

// Form applies the body:form rules to an application/x-www-form-urlencoded
// body. Unchanged pairs keep their original encoding and order.
func (e *Engine) Form(body []byte) ([]byte, Report) {
	if !e.uses(LocForm) {
		return body, Report{}
	}
	if len(body) > e.maxBody {
		return []byte(SkippedMarker), Report{Skipped: 1}
	}
	out, rep := e.pairs(LocForm, string(body))
	return []byte(out), rep
}

func (e *Engine) pairs(loc Location, raw string) (string, Report) {
	var rep Report
	parts := strings.Split(raw, "&")
	kept := parts[:0]
	for _, p := range parts {
		if p == "" {
			kept = append(kept, p)
			continue
		}
		rk, rv, _ := strings.Cut(p, "=")
		key, err := url.QueryUnescape(rk)
		if err != nil {
			key = rk
		}
		val, err := url.QueryUnescape(rv)
		if err != nil {
			if len(e.selected(loc, key, nil)) > 0 {
				kept = append(kept, rk+"="+url.QueryEscape(SkippedMarker))
				rep.Skipped++
			} else {
				kept = append(kept, p)
			}
			continue
		}
		nv, drop, r := e.field(loc, key, nil, val)
		rep.add(r)
		switch {
		case drop:
		case r.Redacted+r.Skipped == 0:
			kept = append(kept, p)
		default:
			kept = append(kept, rk+"="+url.QueryEscape(nv))
		}
	}
	if rep.Redacted+rep.Skipped == 0 {
		return raw, rep
	}
	return strings.Join(kept, "&"), rep
}

// URL applies the url.userinfo, url.path and query rules to the parts of raw,
// then the url rules to the whole. A URL that does not parse is replaced by
// SkippedMarker when any of those rules exist.
func (e *Engine) URL(raw string) (string, Report) {
	if !e.uses(LocURL) && !e.uses(LocUserinfo) && !e.uses(LocPath) && !e.uses(LocQuery) {
		return raw, Report{}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return SkippedMarker, Report{Skipped: 1}
	}
	var rep Report
	changed := false
	if u.User != nil {
		name := u.User.Username()
		pass, hasPass := u.User.Password()
		nn, dropName, r := e.field(LocUserinfo, "username", nil, name)
		rep.add(r)
		np, dropPass, r2 := pass, false, Report{}
		if hasPass {
			np, dropPass, r2 = e.field(LocUserinfo, "password", nil, pass)
			rep.add(r2)
		}
		if r.Redacted+r.Skipped+r2.Redacted+r2.Skipped > 0 {
			changed = true
			switch {
			case dropName:
				u.User = nil
			case hasPass && !dropPass:
				u.User = url.UserPassword(nn, np)
			default:
				u.User = url.User(nn)
			}
		}
	}
	if np, _, r := e.field(LocPath, "", nil, u.Path); r.Redacted+r.Skipped > 0 {
		rep.add(r)
		u.Path, u.RawPath = np, ""
		changed = true
	}
	if u.RawQuery != "" && e.uses(LocQuery) {
		q, r := e.pairs(LocQuery, u.RawQuery)
		if r.Redacted+r.Skipped > 0 {
			rep.add(r)
			u.RawQuery = q
			changed = true
		}
	}
	s := raw
	if changed {
		s = u.String()
	}
	out, _, r := e.field(LocURL, "", nil, s)
	rep.add(r)
	return out, rep
}
