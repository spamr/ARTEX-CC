package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func gzipped(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// The full-text index folds case with tables of its own, and the comparison
// of repetitive searches has to agree with it for every character.
func TestIndexFoldMatchesTokenizer(t *testing.T) {
	fold, err := indexFold()
	if err != nil {
		t.Fatal(err)
	}
	tr := openTestTraffic(t)
	conn, err := tr.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`CREATE VIRTUAL TABLE temp.f USING fts5(content, tokenize='trigram')`,
		`CREATE VIRTUAL TABLE temp.v USING fts5vocab(temp, f, 'instance')`,
	} {
		if _, err := conn.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	var all []rune
	for r := rune(1); r < 0x20000; r++ { // no character past it has case
		if utf8.ValidRune(r) {
			all = append(all, r)
		}
	}
	if _, err := conn.ExecContext(t.Context(), `INSERT INTO f VALUES(?)`, string(all)+"  "); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.QueryContext(t.Context(), `SELECT offset, term FROM v`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var n int
		var term string
		if err := rows.Scan(&n, &term); err != nil {
			t.Fatal(err)
		}
		seen++
		want, _ := utf8.DecodeRuneInString(term)
		if got, _ := indexedChars(string(all[n]), fold); len(got) != 1 || got[0] != want {
			t.Errorf("%U is %U, want %U", all[n], got, want)
		}
	}
	if err := rows.Err(); err != nil || seen != len(all) {
		t.Fatalf("%d of %d characters: %v", seen, len(all), err)
	}
}

func TestLikeMatchesSQLite(t *testing.T) {
	tr := openTestTraffic(t)
	r := rand.New(rand.NewPCG(1, 1))
	pick := func(chars []string, n int) string {
		var b strings.Builder
		for range r.IntN(n) {
			b.WriteString(chars[r.IntN(len(chars))])
		}
		return b.String()
	}
	matched := 0
	for range 5000 {
		text := pick([]string{"a", "b", "A", "é", "É", "\xff", "_", "%", `\`}, 500)
		pattern := pick([]string{"a", "b", "A", "é", "\xff", "_", "_", "%", `\\`, `\_`, `\%`, `\a`}, 12)
		switch r.IntN(4) {
		case 0:
			pattern = "%" + pattern + "%"
		case 1:
			pattern = "%" + strings.ToUpper(text[r.IntN(len(text)+1):]) + "%"
		case 2:
			pattern = containsPattern(text[r.IntN(len(text)+1):]).String
		}
		var want bool
		if err := tr.db.QueryRow(`SELECT ? LIKE ? ESCAPE '\'`, text, pattern).Scan(&want); err != nil {
			t.Fatal(err)
		}
		if got := newLikePattern(pattern).match(text); got != want {
			t.Fatalf("%q LIKE %q = %v, want %v", text, pattern, got, want)
		}
		if want {
			matched++
		}
	}
	if matched < 1000 || matched > 4000 {
		t.Errorf("%d of 5000 patterns match", matched)
	}
}

func TestIndexQueryIsBounded(t *testing.T) {
	random := make([]byte, 400)
	for i := range random {
		random[i] = byte('!' + (i*i*7+i*3)%90)
	}
	for _, tt := range []struct {
		term, want string
		exact      bool
	}{
		{"Content-Type: application/json", `"Content-Type: application/json"`, true},
		{`say "hi"`, `"say ""hi"""`, true},
		{"aaaaaa", `"aaaaaa"`, true},
		{"aaaaaaa", `"aaaaaa"`, false},
		{"xAaAaAaAaAy", `"xAaAaAa" AND "aAy"`, false},
		{"密码密码密码密码密码密码", `"密码密码密码密码密码"`, false},
		{strings.Repeat(string(random), 3), "", false},
	} {
		query, exact := indexQuery(tt.term, nil)
		if exact != tt.exact || (tt.want != "" && query != tt.want) {
			t.Errorf("%.40q: %s, exact %v, want %s, %v", tt.term, query, exact, tt.want, tt.exact)
		}
		uses, total := map[string]int{}, 0
		for phrase := range strings.SplitSeq(query, " AND ") {
			p := []rune(strings.ReplaceAll(strings.Trim(phrase, `"`), `""`, `"`))
			for i := 0; i+minTrigram <= len(p); i++ {
				uses[string(p[i:i+minTrigram])]++
				total++
			}
		}
		for s, n := range uses {
			if n > maxTrigramUses {
				t.Errorf("%.40q uses %q %d times", tt.term, s, n)
			}
		}
		if total > maxTrigrams {
			t.Errorf("%.40q uses %d trigrams", tt.term, total)
		}
	}
}

// A search finds what a full-text phrase of the whole term finds, whichever
// way the exchange was recorded.
func TestTextSearchFindsWhatTheIndexHas(t *testing.T) {
	tr, other := openTestTraffic(t), openTestTraffic(t)
	other.seq.Store(5000) // ids of its own
	r := rand.New(rand.NewPCG(2, 2))
	pieces := []string{"ab", "a", "  ", "000", "Straße", "ΣΊΣ", "密码", "\n", "\xe9\x93", "x\x00", `"`, "ſ"}
	text := func(n int) string {
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(strings.Repeat(pieces[r.IntN(len(pieces))], 1+r.IntN(9)))
		}
		return b.String()
	}
	var hosts, texts []string
	for i := range 160 {
		size := 300
		if i%16 == 0 {
			size = maxInlineBody + 1000
		}
		body := text(size) + fmt.Sprintf("<!-- %d -->", i)
		texts = append(texts, body)
		u, _ := url.Parse(fmt.Sprintf("http://h%d.test/%s", i, url.PathEscape(text(20))))
		rq := requestView{method: "POST", url: u, proto: "HTTP/1.1", header: http.Header{"X-Pad": {strings.Repeat("ab", r.IntN(20))}}, body: []byte(text(60))}
		rs := responseView{status: 200, header: http.Header{"Content-Type": {"text/html"}}, body: []byte(body)}
		switch i % 4 {
		case 1:
			rs.body = gzipped(body)
			rs.header.Set("Content-Encoding", "gzip")
			rq.body = gzipped(text(400))
			rq.header.Set("Content-Encoding", "gzip")
		case 2:
			rs.header.Set("Content-Type", "image/svg+xml")
		}
		switch i % 5 {
		case 0:
			hosts = append(hosts, u.Hostname())
			other.recordViews(rq, rs, nil)
		case 1:
			if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: u.String(), ResponseBody: string(rs.body),
				ResponseHeaders: map[string]string{"Content-Encoding": rs.header.Get("Content-Encoding"), "Content-Type": rs.header.Get("Content-Type")}}); err != nil {
				t.Fatal(err)
			}
		case 2:
			if _, err := tr.recordStreamStart(rq, rs, "sse", nil); err != nil {
				t.Fatal(err)
			}
		default:
			rq.attr.ClientAddr = "127.0.0.1"
			tr.recordViews(rq, rs, nil)
		}
	}
	dir := filepath.Join(t.TempDir(), "archive")
	if _, err := other.ExportHosts(hosts, dir); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != int64(len(hosts)) {
		t.Fatalf("imported %d of %d: %v", n, len(hosts), err)
	}
	tr.ftsq.wait(t.Context())
	compared, hits := 0, 0
	for range 600 {
		s := texts[r.IntN(len(texts))]
		at := r.IntN(len(s))
		s = s[at:min(len(s), at+3+r.IntN(80))]
		switch r.IntN(4) {
		case 0:
			s = strings.Repeat(pieces[r.IntN(len(pieces))], 3+r.IntN(12))
		case 1:
			s = strings.ToUpper(s)
		}
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) < minTrigram {
			continue
		}
		cond, arg, err := tr.textFilter(t.Context(), s, "", nil)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if strings.Contains(cond, "json_each") {
			compared++
		}
		ids := func(cond string, arg any) (ids []string) {
			rows, err := tr.db.Query(`SELECT id FROM exchanges WHERE `+cond+` ORDER BY id`, arg)
			if err != nil {
				t.Fatalf("%q: %v", s, err)
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			return ids
		}
		got, want := ids(cond, arg), ids(`rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(s))
		if !slices.Equal(got, want) {
			t.Errorf("%q: %d exchanges, want %d", s, len(got), len(want))
		}
		hits += len(want)
	}
	if compared < 100 || hits < 1000 {
		t.Errorf("only %d searches compared text, %d hits", compared, hits)
	}
}

// An import can index a body by a type that its header contradicts, so that the
// index has none of a text body, or all of one that reads as binary.
func TestTextSearchOfImportsWithAnotherType(t *testing.T) {
	tr := openTestTraffic(t)
	run := strings.Repeat("0", 6)
	for id, types := range map[string][2]string{"not-indexed": {"image/png", "text/html"}, "indexed": {"text/html", "image/png"}} {
		if ok, err := tr.insertHARExchange(parsedHARExchange{
			id: id, ts: 1, host: "a.test", method: "GET", rawURL: "http://a.test/" + run, status: 200,
			reqHead: "GET / HTTP/1.1\n", respHead: "HTTP/1.1 200 OK\nContent-Type: " + types[1] + "\n",
			respCT: types[0], respBody: []byte(strings.Repeat("0", 50)),
		}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	rows, _, err := tr.Page(t.Context(), PageQuery{Body: strings.Repeat("0", 40), RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 || rows[0].ID != "indexed" {
		t.Errorf("found %+v, %v", rows, err)
	}
}

func TestRepetitiveSearchIsCheap(t *testing.T) {
	tr := openTestTraffic(t)
	u, _ := url.Parse("http://app.example.com/?" + strings.Repeat("a", 200_000))
	body := gzipped(strings.Repeat("a", 1<<20))
	tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}, attr: Attribution{ClientAddr: "127.0.0.1"}},
		responseView{status: 200, header: http.Header{"Content-Encoding": {"gzip"}}, body: body}, nil)
	tr.ftsq.wait(t.Context())
	for _, tt := range []struct {
		term string
		want int
	}{{strings.Repeat("a", maxSearchLen), 1}, {strings.Repeat("a", maxSearchLen-1) + "b", 0}} {
		for _, f := range []PageQuery{{Body: tt.term}, {Query: tt.term}} {
			f.RespMin, f.RespMax = -1, -1
			start := time.Now()
			_, total, err := tr.Page(t.Context(), f, 0, 10)
			if err != nil || total != tt.want {
				t.Errorf("%d results, want %d: %v", total, tt.want, err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("a search of %d characters took %v", len(tt.term), d)
			}
		}
	}
}

// The pattern of a long search is built once, not for each recorded URL, and
// its size follows the length of the term.
func TestLongPatternIsBuiltOnce(t *testing.T) {
	tr := openTestTraffic(t)
	const rows = 100
	for i := range rows {
		u, _ := url.Parse(fmt.Sprintf("http://app.example.com/%d%s", i, strings.Repeat("/abcdefg", 1500)))
		tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
			responseView{status: 200, header: http.Header{}}, nil)
	}
	tr.ftsq.wait(t.Context())
	var different strings.Builder
	for i := range maxSearchLen {
		different.WriteRune(rune(0x4e00 + i))
	}
	for name, f := range map[string]PageQuery{
		"path":  {Path: different.String()},
		"query": {Query: different.String()},
		"match": {Path: strings.Repeat("/abcdefg", maxSearchLen/8)},
	} {
		f.RespMin, f.RespMax = -1, -1
		want := 0
		if name == "match" {
			want = rows
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		_, total, err := tr.Page(t.Context(), f, 0, 10)
		if err != nil || total != want {
			t.Errorf("%s: %d results, want %d: %v", name, total, want, err)
		}
		runtime.ReadMemStats(&after)
		// Each row and column costs a copy of the text, some 25 KB.
		if mib := (after.TotalAlloc - before.TotalAlloc) >> 20; mib > 100 {
			t.Errorf("%s: %d MiB allocated", name, mib)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
	waitFor(t, "the patterns are gone", func() bool {
		left := false
		likePatterns.Range(func(any, any) bool { left = true; return false })
		return !left
	})
}

func TestSearchLengthLimit(t *testing.T) {
	tr := openTestTraffic(t)
	ok, long := strings.Repeat("é", maxSearchLen), strings.Repeat("é", maxSearchLen+1)
	for _, set := range []func(*PageQuery, string){
		func(f *PageQuery, s string) { f.Query = s },
		func(f *PageQuery, s string) { f.Body = s },
		func(f *PageQuery, s string) { f.Host = s },
		func(f *PageQuery, s string) { f.Path = s },
		func(f *PageQuery, s string) { f.Identity = s },
	} {
		f := PageQuery{RespMin: -1, RespMax: -1}
		set(&f, ok)
		if _, _, err := tr.Page(t.Context(), f, 0, 10); err != nil {
			t.Errorf("%d characters: %v", maxSearchLen, err)
		}
		set(&f, long)
		if _, _, err := tr.Page(t.Context(), f, 0, 10); !errors.Is(err, ErrSearchTooLong) || !strings.Contains(err.Error(), "10001 characters, at most 10000") {
			t.Errorf("%d characters: %v", maxSearchLen+1, err)
		}
	}
	if _, err := tr.query("", "", long, 0, 10); !errors.Is(err, ErrSearchTooLong) {
		t.Errorf("query: %v", err)
	}
}

func TestSearchEndsWithItsContext(t *testing.T) {
	tr := openTestTraffic(t)
	recordScript(tr, "/app.js", []byte(strings.Repeat("0", 1000)))
	tr.ftsq.wait(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, term := range []string{"app", strings.Repeat("0", 100)} {
		if _, _, err := tr.Page(ctx, PageQuery{Body: term, RespMin: -1, RespMax: -1}, 0, 10); !errors.Is(err, context.Canceled) {
			t.Errorf("%.10q: %v", term, err)
		}
	}
	// The index is behind, and the search does not wait for it.
	tr.ftsq.mu.Lock()
	tr.ftsq.queued++
	tr.ftsq.mu.Unlock()
	start := time.Now()
	tr.ftsq.wait(ctx)
	if d := time.Since(start); d > ftsWaitLimit/2 {
		t.Errorf("waited %v for the index", d)
	}
}

func TestTextSearchesWaitForEachOther(t *testing.T) {
	tr := openTestTraffic(t)
	long := strings.Repeat("a", likeTerm+1)
	for range maxTextSearches {
		textSearches <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := tr.Page(t.Context(), PageQuery{Host: "app", Path: long[1:], RespMin: -1, RespMax: -1}, 0, 10); err != nil {
		t.Errorf("a list without a text search: %v", err)
	}
	for _, f := range []PageQuery{{Query: "app"}, {Body: "app"}, {Path: long}, {Host: long}, {Identity: long}} {
		if _, _, err := tr.Page(ctx, f, 0, 10); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%+v did not wait: %v", f, err)
		}
	}
	for range maxTextSearches {
		<-textSearches
	}
	for range maxTextSearches + 1 {
		if _, _, err := tr.Page(t.Context(), PageQuery{Body: "app", RespMin: -1, RespMax: -1}, 0, 10); err != nil {
			t.Fatal(err)
		}
	}
}

// Agents' searches leave a place for the web UI's.
func TestAgentSearchesLeaveAPlace(t *testing.T) {
	tr := openTestTraffic(t)
	for range maxTextSearches - 1 {
		done, err := startTextSearch(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
	}
	f := PageQuery{Query: "app", RespMin: -1, RespMax: -1}
	if _, _, err := tr.Page(t.Context(), f, 0, 10); err != nil {
		t.Errorf("a search of the web UI: %v", err)
	}
	f.Agent = true
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := tr.Page(ctx, f, 0, 10); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an agent's search did not wait: %v", err)
	}
}

// Body searches that wait for the indexer do not keep others from running.
func TestWaitingForTheIndexTakesNoPlace(t *testing.T) {
	tr := openTestTraffic(t)
	tr.ftsq.mu.Lock()
	tr.ftsq.queued++ // a backlog that does not end
	tr.ftsq.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range 2 * maxTextSearches {
		wg.Go(func() { _, _, _ = tr.Page(ctx, PageQuery{Body: "app"}, 0, 10) })
	}
	defer wg.Wait()
	defer cancel()
	for range 20 {
		time.Sleep(5 * time.Millisecond)
		if n := len(textSearches); n != 0 {
			t.Fatalf("%d places taken", n)
		}
	}
	quick, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	if _, _, err := tr.Page(quick, PageQuery{Query: "app", RespMin: -1, RespMax: -1}, 0, 10); err != nil {
		t.Errorf("a broad search: %v", err)
	}
}
