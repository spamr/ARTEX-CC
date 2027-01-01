package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"modernc.org/sqlite"
)

const (
	// maxSearchLen is how many characters one text filter of a search may have.
	maxSearchLen = 10000
	// maxTrigramUses is how often one trigram may occur in a full-text query.
	// FTS5 holds every occurrence's position list of an exchange in memory at
	// once, so this times the text of an exchange bounds what a query takes.
	maxTrigramUses = 4
	// maxTrigrams is how many trigrams a full-text query may have. Each costs an
	// open cursor of 10 to 70 KB.
	maxTrigrams = 500
	// likeTerm and likeText are the lengths up to which SQLite's LIKE, whose
	// time is the product of the two, does a substring match.
	likeTerm = 64
	likeText = 2048
	// maxTextSearches is how many text searches run at once, those with a long
	// pattern for a URL or host included; others wait. One can take up to about
	// 70 MB, or 140 MB with both text filters. Agents get one place less, so
	// theirs do not keep the web UI's waiting.
	maxTextSearches = 4
)

var (
	textSearches  = make(chan struct{}, maxTextSearches)
	agentSearches = make(chan struct{}, maxTextSearches-1)
)

// startTextSearch waits for a place among the text searches and returns the
// function that gives it up.
func startTextSearch(ctx context.Context, agent bool) (done func(), err error) {
	places := []chan struct{}{textSearches}
	if agent {
		places = []chan struct{}{agentSearches, textSearches}
	}
	taken := 0
	done = func() {
		for _, p := range places[:taken] {
			<-p
		}
	}
	for _, p := range places {
		select {
		case p <- struct{}{}:
			taken++
		case <-ctx.Done():
			done()
			return nil, ctx.Err()
		}
	}
	return done, nil
}

// ErrSearchTooLong is the error of a search whose text exceeds maxSearchLen.
var ErrSearchTooLong = errors.New("search text is too long")

func checkSearchLen(terms ...string) error {
	for _, s := range terms {
		if n := utf8.RuneCountInString(s); n > maxSearchLen {
			return fmt.Errorf("%w: %d characters, at most %d are allowed", ErrSearchTooLong, n, maxSearchLen)
		}
	}
	return nil
}

// indexFold maps each character that has case to what the trigram tokenizer
// makes of it. SQLite is asked, since its Unicode tables are older than Go's.
var indexFold = sync.OnceValues(func() (map[rune]rune, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var cased []rune
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if unicode.SimpleFold(r) != r {
			cased = append(cased, r)
		}
	}
	for _, q := range []string{
		`CREATE VIRTUAL TABLE f USING fts5(content, tokenize='trigram')`,
		`CREATE VIRTUAL TABLE v USING fts5vocab(f, 'instance')`,
	} {
		if _, err := db.Exec(q); err != nil {
			return nil, err
		}
	}
	if _, err := db.Exec(`INSERT INTO f VALUES(?)`, string(cased)+"  "); err != nil {
		return nil, err
	}
	// The trigram at offset n starts with character n.
	rows, err := db.Query(`SELECT offset, term FROM v`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fold := make(map[rune]rune, len(cased))
	for rows.Next() {
		var n int
		var trigram string
		if err := rows.Scan(&n, &trigram); err != nil {
			return nil, err
		}
		fold[cased[n]], _ = utf8.DecodeRuneInString(trigram)
	}
	return fold, rows.Err()
})

// readUTF8 is the first character of b and its length in bytes, as SQLite
// reads malformed text too.
func readUTF8(b []byte) (rune, int) {
	c := uint32(b[0])
	if c < 0xc0 {
		return rune(c), 1
	}
	switch {
	case c < 0xe0:
		c &= 0x1f
	case c < 0xf0:
		c &= 0x0f
	case c < 0xf8:
		c &= 0x07
	case c < 0xfc:
		c &= 0x03
	case c < 0xfe:
		c &= 0x01
	default:
		c = 0
	}
	n := 1
	for n < len(b) && b[n]&0xc0 == 0x80 {
		c = c<<6 | uint32(b[n]&0x3f)
		n++
	}
	if c < 0x80 || c&0xfffff800 == 0xd800 || c&0xfffffffe == 0xfffe {
		c = utf8.RuneError
	}
	return rune(c), n
}

func lowerASCII(c rune) rune {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// indexedChars is s as the trigram tokenizer sees it, folded and without NUL,
// with the byte offset of each character.
func indexedChars(s string, fold map[rune]rune) (chars []rune, offsets []int) {
	for b, at := []byte(s), 0; at < len(b); {
		c, n := readUTF8(b[at:])
		if c = lowerASCII(c); c != 0 {
			if f, ok := fold[c]; ok {
				c = f
			}
			chars, offsets = append(chars, c), append(offsets, at)
		}
		at += n
	}
	return chars, offsets
}

// indexQuery is the full-text query for the exchanges that may contain term,
// and exact is whether each of them does. A phrase of the whole term is, but
// the query leaves out the trigrams past maxTrigramUses and maxTrigrams and is
// then the phrases in between, so the text of what it finds has to be compared.
func indexQuery(term string, fold map[rune]rune) (query string, exact bool) {
	chars, offsets := indexedChars(term, fold)
	offsets = append(offsets, len(term))
	uses := map[[3]rune]int{}
	var phrases []string
	start, count := -1, 0
	end := func(at int) {
		if start >= 0 {
			phrases = append(phrases, ftsQuote(term[offsets[start]:offsets[at]]))
			start = -1
		}
	}
	exact = true
	for i := 0; i+minTrigram <= len(chars); i++ {
		trigram := [3]rune(chars[i:])
		if count == maxTrigrams || uses[trigram] == maxTrigramUses {
			exact = false
			end(i + minTrigram - 1)
			continue
		}
		uses[trigram]++
		count++
		if start < 0 {
			start = i
		}
	}
	if exact {
		return ftsQuote(term), true
	}
	end(len(chars))
	return strings.Join(phrases, " AND "), false
}

// textMatcher finds a term in text that is written to it in pieces, in time
// proportional to the text.
type textMatcher struct {
	term []rune
	// back[i] is how much of the term is still matched when the character after
	// its first i+1 does not match.
	back []int
	fold map[rune]rune
	n    int
}

func newTextMatcher(term string, fold map[rune]rune) *textMatcher {
	chars, _ := indexedChars(term, fold)
	m := &textMatcher{term: chars, back: make([]int, len(chars)), fold: fold}
	for i, n := 1, 0; i < len(chars); i++ {
		for n > 0 && chars[n] != chars[i] {
			n = m.back[n-1]
		}
		if chars[n] == chars[i] {
			n++
		}
		m.back[i] = n
	}
	return m
}

// write reports whether the term ends in b.
func (m *textMatcher) write(b []byte) bool {
	for len(b) > 0 {
		c, size := rune(b[0]), 1
		if c < utf8.RuneSelf {
			c = lowerASCII(c)
		} else {
			c, size = readUTF8(b)
			if f, ok := m.fold[c]; ok {
				c = f
			}
		}
		b = b[size:]
		if c == 0 {
			continue
		}
		for m.n > 0 && m.term[m.n] != c {
			m.n = m.back[m.n-1]
		}
		if m.term[m.n] == c {
			m.n++
		}
		if m.n == len(m.term) {
			return true
		}
	}
	return false
}

// count is how many characters of b are indexed.
func (m *textMatcher) count(b []byte) int {
	n := 0
	for len(b) > 0 {
		c, size := readUTF8(b)
		b = b[size:]
		if c != 0 {
			n++
		}
	}
	return n
}

// textFilter is the condition for the exchanges whose indexed text contains
// term, among those that where, a WHERE clause or empty, selects with args.
func (t *Traffic) textFilter(ctx context.Context, term, where string, args []any) (cond string, arg any, err error) {
	fold, err := indexFold()
	if err != nil {
		return "", nil, fmt.Errorf("read the case folding of the full-text index: %w", err)
	}
	query, exact := indexQuery(term, fold)
	const indexed = `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`
	if exact {
		return indexed, query, nil
	}
	if where == "" {
		where = " WHERE "
	} else {
		where += " AND "
	}
	rows, err := t.db.QueryContext(ctx, `SELECT c.n, c.url, c.client_addr IS NOT NULL,
b.req_head, b.req_body, b.req_blob, b.resp_head, b.resp_body, b.resp_blob, d.sz
FROM (SELECT rowid AS n, id, url, client_addr FROM exchanges`+where+indexed+`) c JOIN exchange_bodies b ON b.id=c.id JOIN ex_fts_docsize d ON d.id=c.n`,
		append(args[:len(args):len(args)], query)...)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	m := newTextMatcher(term, fold)
	found := []int64{}
	for rows.Next() {
		var rowid int64
		var url string
		var proxied bool
		var req, resp recordedText
		var size sql.RawBytes
		if err := rows.Scan(&rowid, &url, &proxied, &req.head, &req.body, &req.blob, &resp.head, &resp.body, &resp.blob, &size); err != nil {
			return "", nil, err
		}
		trigrams := 0
		for _, b := range size { // a varint of SQLite
			trigrams = trigrams<<7 | int(b&0x7f)
		}
		if t.containsText(m, url, &req, &resp, proxied, trigrams) {
			found = append(found, rowid)
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	ids, err := json.Marshal(found)
	return `rowid IN (SELECT value FROM json_each(?))`, string(ids), err
}

// recordedText is the request or response of an exchange as stored. body is
// the inline part.
type recordedText struct {
	head string
	body sql.RawBytes
	blob sql.NullString
}

// containsText reports whether m's term is in the text the index has of an
// exchange. trigrams is how many that text has. proxied is whether the
// recording proxy wrote the exchange, which indexes a response decoded.
func (t *Traffic) containsText(m *textMatcher, url string, req, resp *recordedText, proxied bool, trigrams int) bool {
	contains := func(parts ...[]byte) bool {
		m.n = 0
		for _, p := range parts {
			if m.write(p) || m.write([]byte{'\n'}) {
				return true
			}
		}
		return false
	}
	head, respHead := []byte(url+"\n"+req.head), []byte(resp.head)
	reqForms := t.bodyForms(req)
	if len(reqForms) == 1 && contains(head, reqForms[0], respHead) {
		return true
	}
	respForms := t.bodyForms(resp)
	if proxied {
		respForms = respForms[:1]
	}
	if len(reqForms)*len(respForms) > 1 {
		// Which form was indexed was not recorded, but the length of the text was.
		for _, a := range reqForms {
			for _, b := range respForms {
				chars := m.count(head) + m.count(a) + m.count(respHead) + m.count(b) + 3
				more := chars - trigrams
				if len(b) == 0 && more == minTrigram { // a stream's text ends before the response body
					more--
				}
				if more == minTrigram-1 {
					return contains(head, a, respHead, b)
				}
			}
		}
	}
	return contains(head, reqForms[0], respHead, respForms[0])
}

// bodyForms is the text the index may have of r's body: decoded, as stored,
// the same although its header says it is binary, since an import can have the
// type from elsewhere, only the inline part, as after an archive's import, or
// nothing, when that type is binary.
func (t *Traffic) bodyForms(r *recordedText) [][]byte {
	stored := []byte(r.body)
	if r.blob.Valid {
		// Twice what is indexed leaves room for compression that adds to a body.
		if b, _, err := t.BlobRange(r.blob.String, 0, 2*maxIndexBody); err == nil {
			stored = b
		}
	}
	if len(stored) == 0 {
		return [][]byte{nil}
	}
	_, _, headers := parseStoredResponseHead(r.head)
	contentType := findHeaderValue(headers, "Content-Type")
	text := func(b []byte) []byte {
		if isBinaryBody(contentType, b) {
			return nil
		}
		return clipBytes(b, maxIndexBody)
	}
	asStored := text(stored)
	decoded := asStored
	if !isBinaryBody(contentType, nil) {
		h := http.Header{"Content-Encoding": {findHeaderValue(headers, "Content-Encoding")}}
		if b, ok := decodeBody(h, stored, maxIndexBody); ok {
			decoded = text(b)
		}
	}
	return slices.CompactFunc([][]byte{decoded, asStored, clipBytes(stored, maxIndexBody), r.body, nil}, bytes.Equal)
}

func longLike(term string) bool { return utf8.RuneCountInString(term) > likeTerm }

var escapeLike = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)

// containsPattern is the pattern with which `LIKE ? ESCAPE '\'` finds term. It
// is NULL, which matches nothing, for a term with a NUL character, since LIKE
// would read the pattern only up to there.
func containsPattern(term string) sql.NullString {
	return sql.NullString{String: "%" + escapeLike.Replace(term) + "%", Valid: !strings.Contains(term, "\x00")}
}

// likeFilter is the condition that any of columns contains term, in time
// proportional to the text searched however long term is. The condition holds
// until ctx ends, so callers have to cancel it.
func likeFilter(ctx context.Context, term string, columns ...string) (cond string, args []any) {
	pattern := containsPattern(term)
	var id int64
	if pattern.Valid && longLike(term) {
		id = likeID.Add(1)
		likePatterns.Store(id, newLikePattern(pattern.String))
		context.AfterFunc(ctx, func() { likePatterns.Delete(id) })
	}
	var conds []string
	for _, c := range columns {
		if id == 0 {
			conds, args = append(conds, c+` LIKE ? ESCAPE '\'`), append(args, pattern)
			continue
		}
		conds = append(conds, fmt.Sprintf(`CASE WHEN octet_length(%s)<=%d THEN %s LIKE ? ESCAPE '\' ELSE traffic_like(?,%s) END`, c, likeText, c, c))
		args = append(args, pattern, id)
	}
	return "(" + strings.Join(conds, " OR ") + ")", args
}

// likePatterns holds the patterns of running searches by the id that SQL passes
// to traffic_like, so that a pattern is not built again for every row.
var (
	likePatterns sync.Map // int64 -> *likePattern
	likeID       atomic.Int64
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("traffic_like", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		p, running := likePatterns.Load(args[0])
		text, ok := args[1].(string)
		if !running || !ok {
			return nil, nil
		}
		return p.(*likePattern).match(text), nil
	})
}

// likePattern is a pattern of SQLite's LIKE with ESCAPE '\', which has to
// precede a character. Matching keeps one bit for each count of leading
// characters that match, so 64 of them cost one or two steps per character of
// text.
type likePattern struct {
	n         int                 // characters other than %
	any, stay []uint64            // where _ is, and the counts that a % follows
	at        map[rune][]likeWord // where each character is
}

type likeWord struct {
	i    int
	bits uint64
}

func newLikePattern(pattern string) *likePattern {
	p := &likePattern{at: map[rune][]likeWord{}}
	set := func(words *[]uint64) {
		for len(*words) <= p.n/64 {
			*words = append(*words, 0)
		}
		(*words)[p.n/64] |= 1 << (p.n % 64)
	}
	for b := []byte(pattern); len(b) > 0 && b[0] != 0; {
		c, size := readUTF8(b)
		b = b[size:]
		if c == '%' {
			set(&p.stay)
			continue
		}
		if c == '_' {
			set(&p.any)
		} else {
			if c == '\\' {
				c, size = readUTF8(b)
				b = b[size:]
			}
			c = lowerASCII(c)
			words := p.at[c]
			if len(words) == 0 || words[len(words)-1].i != p.n/64 {
				words = append(words, likeWord{i: p.n / 64})
			}
			words[len(words)-1].bits |= 1 << (p.n % 64)
			p.at[c] = words
		}
		p.n++
	}
	pad := func(words []uint64) []uint64 { return append(words, make([]uint64, p.n/64+1-len(words))...) }
	p.any, p.stay = pad(p.any), pad(p.stay)
	return p
}

func (p *likePattern) match(text string) bool {
	if len(text) < p.n {
		return false
	}
	at := make([]uint64, len(p.any))
	at[0] = 1
	used := 1 // words of at that can have a bit, one unless much of the pattern matches
	last, end := p.n/64, uint64(1)<<(p.n%64)
	for b := []byte(text); len(b) > 0 && b[0] != 0; {
		if at[last]&p.stay[last]&end != 0 {
			return true
		}
		c, size := readUTF8(b)
		b = b[size:]
		words := p.at[lowerASCII(c)]
		var carry uint64
		for w := range min(used+1, len(at)) {
			step := p.any[w]
			if len(words) > 0 && words[0].i == w {
				step |= words[0].bits
				words = words[1:]
			}
			moved := at[w] & step
			at[w] = moved<<1 | carry | at[w]&p.stay[w]
			carry = moved >> 63
			if at[w] != 0 {
				used = max(used, w+1)
			} else if used == w+1 && w > 0 {
				used = w
			}
		}
	}
	return at[last]&end != 0
}
