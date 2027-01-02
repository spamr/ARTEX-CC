package traffic

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

// Limits of one JSEndpoints call.
const (
	maxJSScripts   = 500              // scripts read
	maxJSBody      = 16 << 20         // of one script, decoded
	maxJSTotal     = 64 << 20         // after which no other script is read, decoded
	maxJSRows      = 2000             // recorded responses looked at
	maxJSEndpoints = 5000             // different endpoints kept
	maxJSGaps      = 20               // entries of Incomplete
	maxJSHosts     = 10               // entries of OtherHosts
	maxJSTime      = 10 * time.Second // for reading the scripts
	jsNoBody       = "no body"        // reason prefix, dropped when the script was read elsewhere
)

// JSEndpoint is a URL or path in a string of a recorded script.
type JSEndpoint struct {
	Endpoint string `json:"endpoint"`
	// Methods are those the names of the calls that take it give.
	Methods      []string `json:"methods,omitempty"`
	LoginRemoved bool     `json:"login_removed,omitempty"`
	// ExchangeID is the newest exchange whose script has it, and the login if
	// one was removed.
	ExchangeID string `json:"exchange_id"`
}

// JSGap is a recorded script that was not read, or not to its end.
type JSGap struct {
	ExchangeID string `json:"exchange_id"`
	URL        string `json:"url"`
	Reason     string `json:"reason"`
}

// JSReport is what JSEndpoints found in the scripts of a host and, in the other
// fields, what it did not look at.
type JSReport struct {
	Exchanges   int // recorded for the host, of any kind
	ScriptsRead int // different ones; the same body again does not count
	Endpoints   []JSEndpoint

	Incomplete      []JSGap // at most maxJSGaps
	IncompleteTotal int
	NotScripts      int      // .js addresses answered with an error, a redirect or an HTML type
	HTMLPages       int      // recorded pages, whose inline scripts are not read
	OtherHosts      []string // other hosts with recorded scripts, at most maxJSHosts
	StaticFiles     int      // image, font, style and media files left out
	LongURLs        int      // strings that start as a URL but pass maxJSURL
	OddURLs         int      // paths with a character that no URL has
	ScriptsLeft     int      // responses not looked at because of a limit
	EndpointsCut    bool     // there were more than maxJSEndpoints
}

type jsRow struct {
	id, url, method, legacy string
	status, respLen         int
}

const (
	jsTypeSQL = `(content_type LIKE '%javascript%' OR content_type LIKE '%ecmascript%')`
	jsPathSQL = `(url LIKE '%.js%' OR url LIKE '%.mjs%' OR url LIKE '%.cjs%')`
)

// JSEndpoints reads the JavaScript recorded from host, newest first, and lists
// the URLs and paths in its strings: those on host first. It sends nothing.
func (t *Traffic) JSEndpoints(ctx context.Context, host string) (*JSReport, error) {
	return t.jsEndpoints(ctx, host, time.Now)
}

func (t *Traffic) jsEndpoints(ctx context.Context, host string, now func() time.Time) (*JSReport, error) {
	name, port, err := normalizeSearchHost(host)
	if err != nil {
		return nil, err
	}
	// Scripts are large, so these calls share the places of the text searches.
	done, err := startTextSearch(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()

	cond, args := hostAuthorityFilter(name, port)
	rep := &JSReport{}
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(status BETWEEN 200 AND 299 AND content_type LIKE '%html%'),0) FROM exchanges WHERE `+cond, args...).
		Scan(&rep.Exchanges, &rep.HTMLPages); err != nil {
		return nil, err
	}
	rows, err := t.jsRows(ctx, cond, args, rep)
	if err != nil {
		return nil, err
	}
	if rep.OtherHosts, err = t.jsOtherHosts(ctx, cond, args); err != nil {
		return nil, err
	}

	var (
		bodies = map[string]string{} // hashes of the bodies looked at, with their gap
		read   = map[string]bool{}   // URLs read at least once
		found  = map[string]*JSEndpoint{}
		gaps   []JSGap
		left   = maxJSTotal
		end    = now().Add(maxJSTime)
	)
	for i, r := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rest := end.Sub(now())
		if rep.ScriptsRead >= maxJSScripts || left <= 0 || rest <= 0 {
			rep.ScriptsLeft += len(rows) - i
			break
		}
		// Half of what is left, so that one slow script does not hide the others.
		scriptEnd := end.Add(-rest / 2)
		src, hash, size, gap := t.jsSource(r, bodies)
		left -= size
		if src == nil {
			if gap != "" {
				gaps = append(gaps, JSGap{ExchangeID: r.id, URL: r.url, Reason: gap})
			} else {
				read[r.url] = true
			}
			continue
		}
		rep.ScriptsRead++
		stop := func() bool { return ctx.Err() != nil || now().After(scriptEnd) }
		n, out := scanJS(src, stop, func(u jsURL) {
			e := found[u.value]
			if e == nil {
				if len(found) >= maxJSEndpoints {
					rep.EndpointsCut = true
					return
				}
				e = &JSEndpoint{Endpoint: u.value, ExchangeID: r.id}
				found[u.value] = e
			}
			if u.login && !e.LoginRemoved {
				e.LoginRemoved, e.ExchangeID = true, r.id
			}
			if u.method != "" && !slices.Contains(e.Methods, u.method) {
				e.Methods = append(e.Methods, u.method)
			}
		})
		if n < len(src) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			gap = fmt.Sprintf("reading it took too long: only its first %d of %d bytes were read. Another page may read more or less of it, so entries can be missing between two pages", n, len(src))
			bodies[hash] = gap
		}
		if gap != "" {
			gaps = append(gaps, JSGap{ExchangeID: r.id, URL: r.url, Reason: gap})
		} else {
			read[r.url] = true
		}
		rep.StaticFiles += out.static
		rep.LongURLs += out.long
		rep.OddURLs += out.odd
	}

	gaps = slices.DeleteFunc(gaps, func(g JSGap) bool { return strings.HasPrefix(g.Reason, jsNoBody) && read[g.URL] })
	rep.IncompleteTotal = len(gaps)
	rep.Incomplete = gaps[:min(len(gaps), maxJSGaps)]

	elsewhere := map[string]bool{}
	for _, e := range found {
		slices.Sort(e.Methods)
		h := jsURLHost(e.Endpoint)
		elsewhere[e.Endpoint] = h != "" && h != name
		rep.Endpoints = append(rep.Endpoints, *e)
	}
	slices.SortFunc(rep.Endpoints, func(a, b JSEndpoint) int {
		if x, y := elsewhere[a.Endpoint], elsewhere[b.Endpoint]; x != y {
			if y {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Endpoint, b.Endpoint)
	})
	return rep, nil
}

// jsRows returns the exchanges under cond that hold a script or had none to
// send, newest first, and counts the others in rep.
func (t *Traffic) jsRows(ctx context.Context, cond string, args []any, rep *JSReport) ([]jsRow, error) {
	rs, err := t.db.QueryContext(ctx, `SELECT id,url,method,status,`+listColumn("content_type")+`,resp_len,path FROM exchanges
WHERE `+cond+` AND (`+jsTypeSQL+` OR `+jsPathSQL+`) ORDER BY ts DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var rows []jsRow
	for rs.Next() {
		var r jsRow
		var contentType string
		if err := rs.Scan(&r.id, &r.url, &r.method, &r.status, &contentType, &r.respLen, &r.legacy); err != nil {
			return nil, err
		}
		is, could := isJSResponse(r.url, contentType, r.status)
		switch {
		case !could:
			continue
		case !is:
			rep.NotScripts++
			continue
		case len(rows) >= maxJSRows:
			rep.ScriptsLeft++
			continue
		}
		rows = append(rows, r)
	}
	return rows, rs.Err()
}

// isJSResponse reports whether a response is a script, or stands for one that
// the client has, and whether its type or address is that of one.
func isJSResponse(rawURL, contentType string, status int) (is, could bool) {
	contentType = strings.ToLower(contentType)
	typed := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")
	if !typed {
		u, err := url.Parse(rawURL)
		if err != nil {
			return false, false
		}
		p, _, _ := strings.Cut(u.Path, ";")
		if !slices.Contains([]string{".js", ".mjs", ".cjs"}, strings.ToLower(path.Ext(p))) {
			return false, false
		}
	}
	ok := status == 304 || status >= 200 && status <= 299
	return ok && (typed || !strings.Contains(contentType, "html")), true
}

// jsOtherHosts returns up to maxJSHosts hosts with scripts that are not under
// cond.
func (t *Traffic) jsOtherHosts(ctx context.Context, cond string, args []any) ([]string, error) {
	rs, err := t.db.QueryContext(ctx, `SELECT lower(`+listColumn("host")+`),`+listColumn("url")+`,`+listColumn("content_type")+`,status FROM exchanges
WHERE (`+jsTypeSQL+` OR `+jsPathSQL+`) AND (status BETWEEN 200 AND 299 OR status=304) AND NOT (`+cond+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var hosts []string
	for len(hosts) < maxJSHosts && rs.Next() {
		var host, rawURL, contentType string
		var status int
		if err := rs.Scan(&host, &rawURL, &contentType, &status); err != nil {
			return nil, err
		}
		if slices.Contains(hosts, host) {
			continue
		}
		if is, _ := isJSResponse(rawURL, contentType, status); is {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	return hosts, rs.Err()
}

// jsSource returns the decoded script of an exchange, the hash of its body as
// recorded, how much was decoded, and what is missing of it. src is nil when
// nothing could be read, or when the same body is in seen, where jsSource notes
// each body it looks at.
func (t *Traffic) jsSource(r jsRow, seen map[string]string) (src []byte, hash string, size int, gap string) {
	var head string
	var stored []byte
	var blob sql.NullString
	err := t.db.QueryRow(`SELECT resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, r.id).Scan(&head, &stored, &blob)
	if err == nil && blob.String != "" {
		hash = blob.String
		if gap, ok := seen[hash]; ok {
			return nil, hash, 0, gap
		}
		stored, _, err = t.BlobRange(hash, 0, maxJSBody+1)
	} else if errors.Is(err, sql.ErrNoRows) && r.legacy != "" {
		_, _, head, stored, err = t.loadFullExchange(r.id, r.legacy)
	}
	if err != nil {
		return nil, hash, 0, "its body could not be read from the traffic store"
	}
	if len(stored) == 0 {
		return nil, hash, 0, fmt.Sprintf(jsNoBody+" was sent (method %s, status %d); request it again without cache headers", r.method, r.status)
	}
	if hash == "" {
		sum := sha256.Sum256(stored)
		hash = hex.EncodeToString(sum[:])
		if gap, ok := seen[hash]; ok {
			return nil, hash, 0, gap
		}
	}
	src, size, gap = decodeJS(head, stored, r.respLen)
	if r.status == 206 && gap == "" {
		gap = "only the part that a range request asked for is recorded (status 206)"
	}
	seen[hash] = gap
	return src, hash, size, gap
}

func decodeJS(head string, stored []byte, respLen int) (src []byte, size int, gap string) {
	if len(stored) < respLen && len(stored) <= maxJSBody {
		gap = fmt.Sprintf("only the first %d of %d bytes are in the traffic store", len(stored), respLen)
	}
	src = stored
	_, _, headers := parseStoredResponseHead(head)
	var encodings []string
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			encodings = append(encodings, strings.ToLower(strings.TrimSpace(h.Value)))
		}
	}
	if enc := strings.Join(encodings, ","); enc != "" && enc != "identity" {
		var err error
		src, err = decodeEncoding(enc, stored, maxJSBody+1)
		switch {
		case errors.Is(err, errEncoding):
			return nil, 0, "its Content-Encoding is not one that can be decoded"
		case err != nil && len(src) == 0:
			return nil, 0, "its compressed body is damaged"
		case err != nil:
			gap = fmt.Sprintf("its compressed body is damaged or cut: only the first %d bytes were decoded", len(src))
		}
	}
	size = len(src)
	if size > maxJSBody {
		src, gap = src[:maxJSBody], fmt.Sprintf("only its first %d bytes were read", maxJSBody)
	}
	if bytes.IndexByte(clipBytes(src, 512), 0) >= 0 {
		return nil, size, "it is not UTF-8 text"
	}
	return src, size, gap
}
