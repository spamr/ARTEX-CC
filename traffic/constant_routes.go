package traffic

import (
	"cmp"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"path"
	"slices"
	"strings"
)

const (
	// constantMinInputs is how many distinct inputs a route must have answered
	// identically before it is reported as constant.
	constantMinInputs = 5
	// constantCandidates bounds how many routes have their bodies compared.
	constantCandidates = 100
	constantMaxRoutes  = 10
	// constantRowCap is how many of a route's latest exchanges are compared, so
	// a long fuzz run costs the same as a short one.
	constantRowCap = 200
	maxLocationLen = 256
)

// staticExts are path extensions of static assets, whose identical answer to
// cache-busting query strings is expected.
var staticExts = []string{
	".css", ".js", ".mjs", ".map",
	".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp",
	".woff", ".woff2", ".ttf", ".otf", ".eot",
	".mp3", ".mp4", ".webm",
}

// ConstantRoute is a route (host, method and url_template) whose latest
// exchanges all got the same status, Location and body although they carried
// distinct inputs (URL, so path parameters and query string, plus request
// body; headers are not inputs).
type ConstantRoute struct {
	Host       string `json:"host"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Inputs     int    `json:"distinct_inputs"`
	Requests   int    `json:"requests"`
	Status     int    `json:"status"`
	RespLen    int    `json:"resp_len"`
	BodySHA256 string `json:"body_sha256"`
	Location   string `json:"location,omitempty"`
	SampleID   string `json:"sample_id"`
}

// constantRoutes finds routes where every exchange got one status and one body
// length and whose latest constantRowCap exchanges carry at least
// constantMinInputs distinct inputs and a single Location and response body,
// returning the constantMaxRoutes with the most distinct inputs. Candidates
// come from one scan of the exchanges table, aggregated here rather than by a
// GROUP BY, whose sort costs several times the scan. Up to constantCandidates
// of them have their bodies compared, routes whose URL or request length ever
// changed first. Exchanges kept in the legacy on-disk tree (a non-empty path)
// are left out, and so are routes whose path is longer than a list shows.
func (t *Traffic) constantRoutes(host string) ([]ConstantRoute, error) {
	q := fmt.Sprintf(`SELECT host, method, url_template, url, status, resp_len, req_len FROM exchanges
WHERE path = '' AND method NOT IN ('HEAD', 'OPTIONS') AND max(length(host), length(method), length(url_template)) <= %d`, maxListField)
	var args []any
	if h := strings.TrimSpace(host); h != "" {
		q += ` AND host LIKE ? ESCAPE '\'`
		args = append(args, containsPattern(h))
	}
	type route struct {
		ConstantRoute
		url     uint64 // hash of the first URL
		reqLen  int
		varies  bool
		unequal bool
	}
	type key struct{ host, method, path string }
	routes := map[key]*route{}
	seed := maphash.MakeSeed()
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k key
		var rawURL string
		var status, respLen, reqLen int
		if err := rows.Scan(&k.host, &k.method, &k.path, &rawURL, &status, &respLen, &reqLen); err != nil {
			rows.Close()
			return nil, err
		}
		urlHash := maphash.String(seed, rawURL)
		r := routes[k]
		if r == nil {
			routes[k] = &route{ConstantRoute: ConstantRoute{Host: k.host, Method: k.method, Path: k.path, Status: status, RespLen: respLen, Requests: 1}, url: urlHash, reqLen: reqLen}
			continue
		}
		r.Requests++
		r.unequal = r.unequal || status != r.Status || respLen != r.RespLen
		r.varies = r.varies || urlHash != r.url || reqLen != r.reqLen
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var candidates []*route
	for _, r := range routes {
		if r.unequal || r.Requests < constantMinInputs || r.Status < 200 || r.Status == 204 || r.Status == 304 || isStaticPath(r.Path) {
			continue
		}
		candidates = append(candidates, r)
	}
	slices.SortFunc(candidates, func(a, b *route) int {
		if a.varies != b.varies {
			if a.varies {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	var out []ConstantRoute
	for _, r := range candidates[:min(len(candidates), constantCandidates)] {
		c := r.ConstantRoute
		ok, err := t.constantResponse(&c)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b ConstantRoute) int { return cmp.Compare(b.Inputs, a.Inputs) })
	return out[:min(len(out), constantMaxRoutes)], nil
}

func isStaticPath(p string) bool {
	return slices.Contains(staticExts, strings.ToLower(path.Ext(p)))
}

// constantResponse reads the latest constantRowCap exchanges of c's route and
// reports whether they all have the same body and Location and at least
// constantMinInputs distinct inputs, filling in the input count, body hash,
// Location and the latest exchange's id. A stream exchange (WebSocket or SSE)
// among them disqualifies the route.
func (t *Traffic) constantResponse(c *ConstantRoute) (bool, error) {
	rows, err := t.db.Query(`SELECT e.id, e.url, b.req_body, b.req_blob, b.resp_head, b.resp_body, b.resp_blob,
  EXISTS (SELECT 1 FROM stream_messages s WHERE s.exchange_id = e.id)
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.host = ? AND e.method = ? AND e.url_template = ? AND e.path = ''
ORDER BY e.ts DESC, e.id DESC LIMIT ?`, c.Host, c.Method, c.Path, constantRowCap)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	inputs := map[[sha256.Size]byte]bool{}
	for rows.Next() {
		var id, rawURL, head string
		var reqBody, respBody []byte
		var reqBlob, respBlob sql.NullString
		var stream bool
		if err := rows.Scan(&id, &rawURL, &reqBody, &reqBlob, &head, &respBody, &respBlob, &stream); err != nil {
			return false, err
		}
		if stream {
			return false, nil
		}
		sum := respBlob.String
		if !respBlob.Valid {
			h := sha256.Sum256(respBody)
			sum = hex.EncodeToString(h[:])
		}
		_, _, headers := parseStoredResponseHead(head)
		loc := findHeaderValue(headers, "Location")
		if c.SampleID == "" {
			c.SampleID, c.BodySHA256, c.Location = id, sum, loc
		} else if sum != c.BodySHA256 || loc != c.Location {
			return false, nil
		}
		in := sha256.New()
		in.Write([]byte(rawURL))
		if reqBlob.Valid {
			in.Write([]byte{1})
			in.Write([]byte(reqBlob.String))
		} else {
			in.Write([]byte{0})
			in.Write(reqBody)
		}
		inputs[[sha256.Size]byte(in.Sum(nil))] = true
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	c.Inputs = len(inputs)
	c.Location = truncateUTF8([]byte(c.Location), maxLocationLen)
	return c.Inputs >= constantMinInputs, nil
}
