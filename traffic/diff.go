package traffic

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
)

// Limits of one Diff call.
const (
	maxDiffBody   = 5 << 20 // of a request or response body, as stored and decoded
	maxDiffJSON   = 2 << 20 // of a response of which the fields are compared
	maxDiffFields = 50      // entries of Diff.Fields
	maxDiffPath   = 1024    // bytes of a field's path
)

// How the two requests of a Diff relate.
const (
	RequestsSame            = "same"
	RequestsSameButLogin    = "same_except_credentials"
	RequestsDifferent       = "different"
	RequestsUnknown         = "unknown"
	CredentialsSame         = "same"
	CredentialsDifferent    = "different"
	CredentialsOnlyBaseline = "only_in_baseline"
	CredentialsOnlyCompared = "only_in_comparison"
	CredentialsNone         = "none"
	CredentialsUnknown      = "unknown"
	BodiesIdentical         = "identical"
	BodiesSameJSON          = "same_json"
	BodiesDifferent         = "different"
	BodiesEmpty             = "both_empty"
	BodiesNotCompared       = "not_compared"
)

// DiffSide is one of the two exchanges of a Diff. The addresses are without
// logins, fragments and the values of parameters.
type DiffSide struct {
	ExchangeID  string
	Method, URL string
	Status      int // 0 when no answer is recorded
	ContentType string
	Location    string
	BodyBytes   int  // of the response, decoded; -1 when it was not read whole
	Cached      bool // the response says that it came from a cache
}

// DiffField is where the JSON of two responses differs. Path has [] for every
// position in an array.
type DiffField struct {
	Path   string
	Change string // value, type, length, only_in_baseline or only_in_comparison
	Count  int    // how often, at different positions
}

// Diff says how two recorded exchanges relate. It names headers, cookies, query
// parameters and fields, and holds none of their values.
type Diff struct {
	Baseline, Comparison DiffSide

	Requests       string
	RequestDiffers []string // other than in credentials

	Credentials       string
	CredentialsDiffer []string
	CredentialsSame   []string
	CredentialsShared []string // where the same login value stands in both, apart from CredentialsSame

	Bodies       string
	Fields       []DiffField
	FieldsCut    bool // there were more than maxDiffFields
	ValuesSame   int  // JSON values that are equal in both
	ValuesDiffer int

	Unknown []string // what could not be compared, and why
}

// diffExchange is what Diff keeps of an exchange.
type diffExchange struct {
	DiffSide
	address          string              // in full
	headers, cookies map[string][]string // by name, headers in lower case
	request          diffBody
	response         diffBody
	respHeaders      []HARHeader
	rewritten        bool
	cut              bool // the response body is not whole
	lost             bool // only the method and address of the request were kept
}

// diffBody is a stored body, without data when gap says why.
type diffBody struct {
	data []byte
	hash string // in the blob store, "" when it is not there
	gap  string
}

// Diff compares two recorded exchanges. It sends nothing.
func (t *Traffic) Diff(ctx context.Context, baseline, comparison string) (*Diff, error) {
	// The bodies are held in memory, so these calls share the places of the
	// text searches.
	done, err := startTextSearch(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()
	var sides []diffExchange
	err = t.ReadEvidence(ctx, []string{baseline, comparison}, func(e EvidenceExchange) error {
		x, err := readDiffExchange(e)
		if err != nil {
			return err
		}
		// A rule for responses changes what the client got, not the record.
		err = t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exchange_rewrites WHERE exchange_id=? AND outcome=? AND phase=?)`, e.ID, rewrite.OutcomeApplied, string(rewrite.PhaseRequest)).Scan(&x.rewritten)
		sides = append(sides, x)
		return err
	})
	if err != nil {
		return nil, err
	}
	a, b := &sides[0], &sides[1]
	d := &Diff{}
	d.compareRequests(a, b)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.compareResponses(a, b)
	d.Baseline, d.Comparison = a.DiffSide, b.DiffSide
	return d, nil
}

func readDiffExchange(e EvidenceExchange) (diffExchange, error) {
	x := diffExchange{DiffSide: DiffSide{ExchangeID: e.ID, Method: e.Method, URL: withoutValues(e.URL), Status: e.Status, ContentType: e.ContentType}, address: e.URL}
	var err error
	if x.request, err = readDiffBody(e.Request, e.ReqLen, e.ReqHash); err != nil {
		return x, err
	}
	if e.Status == http.StatusSwitchingProtocols && e.ReqLen > 0 {
		x.request.gap = isStream // ReqLen counts the messages of the client
	}
	if x.response, err = readDiffBody(e.Response, e.RespLen, e.RespHash); err != nil {
		return x, err
	}
	x.lost = strings.Contains(e.ReqHead, "\n"+unavailableMarker)
	_, reqHeaders := parseStoredRequestHead(e.ReqHead)
	x.headers, x.cookies = map[string][]string{}, map[string][]string{}
	for _, h := range reqHeaders {
		name := strings.ToLower(h.Name)
		if name != "cookie" {
			x.headers[name] = append(x.headers[name], h.Value)
			continue
		}
		for c := range strings.SplitSeq(h.Value, ";") {
			if k, v := cutPair(strings.TrimSpace(c)); v != "" {
				x.cookies[k] = append(x.cookies[k], v)
			}
		}
	}
	_, _, x.respHeaders = parseStoredResponseHead(e.RespHead)
	if x.request.gap == "" && len(x.request.data) == 0 && announcesBody(reqHeaders) {
		x.request.gap = noBody
	}
	if x.response.gap == "" && len(x.response.data) == 0 && e.Method != http.MethodHead && announcesBody(x.respHeaders) {
		x.response.gap = noBody
	}
	x.Location = withoutValues(findHeaderValue(x.respHeaders, "Location"))
	x.Cached = fromCache(x.respHeaders)
	return x, nil
}

// readDiffBody reads a body of size bytes. The store holds less of it when
// writing it to the blob store failed.
func readDiffBody(r io.Reader, size int64, hash string) (diffBody, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDiffBody+1))
	switch {
	case err != nil:
		return diffBody{}, err
	case len(data) > maxDiffBody:
		return diffBody{hash: hash, gap: fmt.Sprintf("it is larger than %d MiB", maxDiffBody>>20)}, nil
	case int64(len(data)) < size:
		return diffBody{gap: fmt.Sprintf("only the first %d of %d bytes are in the traffic store", len(data), size)}, nil
	}
	return diffBody{data: data, hash: hash}, nil
}

const (
	noBody   = "the record does not have the body that its Content-Length announces"
	cutBody  = "its compressed body is damaged or cut"
	isStream = "it is a stream; read both with traffic_messages"
)

// announcesBody reports whether the headers of a message give a length above 0.
func announcesBody(headers []HARHeader) bool {
	return strings.Trim(findHeaderValue(headers, "Content-Length"), "0 ") != ""
}

// cutPair splits a cookie or query parameter. One without a name is all value,
// and so is what looks like base64 with its padding.
func cutPair(s string) (name, value string) {
	k, v, _ := strings.Cut(s, "=")
	if k == s || k == "" || strings.Trim(v, "=") == "" && (v != "" || len(s) >= 16 && len(s)%4 == 0) {
		return noName, s
	}
	return k, v
}

const noName = "(without a name)"

// pathParameter is one such as ;jsessionid=1 in the path of an address.
var pathParameter = regexp.MustCompile(`(;[^/;=]*=)[^/;]+`)

// withoutValues returns an address without login, fragment and the values of
// parameters.
func withoutValues(address string) string {
	address, _, _ = strings.Cut(redactURLUserinfo(address), "#")
	address, query, ok := strings.Cut(address, "?")
	address = pathParameter.ReplaceAllString(address, "${1}"+cutMark)
	if !ok {
		return address
	}
	pairs := strings.Split(query, "&")
	for i, p := range pairs {
		if k, _ := cutPair(p); k != noName {
			pairs[i] = k + "=" + cutMark
		} else if p != "" {
			pairs[i] = cutMark
		}
	}
	return address + "?" + strings.Join(pairs, "&")
}

// sameStored reports whether two bodies are the same bytes, also when they are
// too large to read.
func sameStored(a, b diffBody) bool {
	if a.gap == "" && b.gap == "" {
		return bytes.Equal(a.data, b.data)
	}
	return a.hash != "" && a.hash == b.hash
}

// fromCache reports whether a response says that a cache sent it.
func fromCache(headers []HARHeader) bool {
	for _, h := range headers {
		name, value := strings.ToLower(h.Name), strings.ToLower(h.Value)
		switch {
		case name == "age", strings.HasSuffix(name, "cache-hits"):
			if strings.Trim(value, "0, ") != "" {
				return true
			}
		case name == "x-varnish": // has the id of the cached answer too
			if len(strings.Fields(value)) > 1 {
				return true
			}
		case strings.HasSuffix(name, "cache-control"), strings.Contains(name, "cache-key"), strings.Contains(name, "cache-tag"):
		case strings.Contains(name, "cache"), name == "server-timing" && strings.Contains(value, "cdn-cache"):
			for _, word := range strings.FieldsFunc(value, func(r rune) bool { return r < 'a' || r > 'z' }) {
				if slices.Contains([]string{"hit", "refreshhit", "stale", "updating", "revalidated"}, word) {
					return true
				}
			}
		}
	}
	return false
}

// diffIgnored are the request headers that describe the connection or how the
// body travels, and not what is asked for. Host is compared on its own.
var diffIgnored = map[string]bool{
	"accept-encoding": true, "connection": true, "content-length": true, "expect": true, "host": true, "keep-alive": true,
	"proxy-connection": true, "sec-websocket-key": true, "te": true, "trailer": true, "transfer-encoding": true,
}

// loginName reports whether a header or cookie, in lower case, may say who sends
// a request. Of names that end in token or key only those of loginParams do: an
// unknown one can be the next page or the object.
func loginName(name string) bool {
	if strings.Contains(name, "idempotency") || strings.Contains(name, "cache") {
		return false
	}
	// An author is not who sends the request.
	name = strings.NewReplacer("authoriz", "authoriz", "authoris", "authoris", "author", "writer").Replace(name)
	if credentialWord(name) || slices.ContainsFunc([]string{"session", "csrf", "xsrf", "jwt"}, func(s string) bool { return strings.Contains(name, s) }) {
		return true
	}
	if strings.HasSuffix(name, ".idtoken") || strings.HasSuffix(name, ".accesstoken") || strings.HasSuffix(name, ".refreshtoken") { // Cognito
		return true
	}
	for _, prefix := range []string{"x-", "__host-", "__secure-"} {
		name = strings.TrimPrefix(name, prefix)
	}
	words := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	return loginParam(name) || loginParam(strings.Join(words[max(0, len(words)-2):], ""))
}

// unknownToken reports whether a header or cookie, in lower case, is named as a
// token or key that loginName does not know. With another value in each request it
// is better shown as a difference. With the same one it can be the login of both.
func unknownToken(name string) bool {
	return !loginName(name) && (strings.HasSuffix(name, "token") || strings.HasSuffix(name, "key")) &&
		!strings.Contains(name, "idempotency") && !strings.Contains(name, "cache")
}

// loginParams are the query parameters that carry a login, in lower case and
// without - and _, and the last two words of headers and cookies that do. Other
// tokens can be the next page or the object.
var loginParams = map[string]bool{
	"accesskey": true, "accesstoken": true, "admintoken": true, "antiforgerytoken": true, "apikey": true, "apitoken": true,
	"auth": true, "authenticitytoken": true, "authkey": true, "authorization": true, "authtoken": true, "bearertoken": true,
	"cftoken": true, "connect.sid": true, "consultoken": true, "csrf": true, "csrftoken": true, "functionskey": true, "gitlabtoken": true, "idtoken": true,
	"jobtoken": true, "jsessionid": true, "jwt": true, "logintoken": true, "ltpatoken": true, "ltpatoken2": true, "masterkey": true, "oauthtoken": true, "phpsessid": true,
	"privatetoken": true, "refreshtoken": true, "remembertoken": true, "requestverificationtoken": true, "securitytoken": true,
	"servicetoken": true, "session": true, "sessionid": true, "sessiontoken": true, "sid": true, "sig": true, "signature": true, "ssotoken": true,
	"subscriptionkey": true, "token": true, "usertoken": true, "vaulttoken": true, "xamzcredential": true,
	"xamzsecuritytoken": true, "xamzsignature": true, "xsrftoken": true,
}

func loginParam(name string) bool {
	return loginParams[strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))]
}

// heldLogin is where a request has a value.
type heldLogin struct {
	place string
	login bool // the place has the name of a login, and is not just any cookie
}

// antiForgery are the names of tokens against CSRF, which do not say who sends a
// request.
var antiForgery = regexp.MustCompile(`(?i)csrf|xsrf|request-?verification|anti-?forgery|authenticity`)

// loginValue returns a credential without quotes, escapes and the word before it,
// such as Bearer, or "" when users have it in common: a short value or a word.
func loginValue(v string) string {
	if s, err := url.PathUnescape(v); err == nil {
		v = s
	}
	v = strings.Trim(v, `" `)
	if words := strings.Fields(v); len(words) == 2 {
		v = words[1]
	}
	if len(v) < 5 || slices.Contains([]string{"false", "undefined", "anonymous", "guest", "default"}, strings.ToLower(v)) {
		return ""
	}
	return v
}

// sharedLogins names the places of the values that both requests have, when at
// least one of the two places has the name of a login.
func sharedLogins(a, b map[string]heldLogin) []string {
	var out []string
	for v, x := range a {
		y, ok := b[v]
		switch {
		case !ok || !x.login && !y.login:
		case x.place == y.place:
			out = append(out, x.place)
		default:
			out = append(out, x.place+" (baseline) and "+y.place+" (comparison)")
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Diff) compareRequests(a, b *diffExchange) {
	d.Requests, d.Credentials = RequestsUnknown, CredentialsUnknown
	for _, x := range []*diffExchange{a, b} {
		if x.rewritten || x.lost {
			d.Unknown = append(d.Unknown, fmt.Sprintf("A rewrite rule changed exchange %s: what the target received is not on record, so whose login it saw is not known.", x.ExchangeID))
		}
	}
	if a.lost || b.lost {
		return
	}
	hasLogin := [2]bool{}
	held := [2]map[string]heldLogin{{}, {}}
	hold := func(name string, login bool, x, y []string) {
		for i, values := range [][]string{x, y} {
			for _, v := range values {
				if v = loginValue(v); v != "" && !antiForgery.MatchString(name) && !held[i][v].login {
					held[i][v] = heldLogin{name, login}
				}
			}
		}
	}
	note := func(name string, login bool, x, y []string) {
		inX, inY := strings.Join(x, "") != "", strings.Join(y, "") != ""
		hasLogin[0] = hasLogin[0] || inX
		hasLogin[1] = hasLogin[1] || inY
		switch {
		case !inX && !inY:
		case slices.Equal(x, y):
			d.CredentialsSame = append(d.CredentialsSame, name)
		default:
			d.CredentialsDiffer = append(d.CredentialsDiffer, name+oneSided(inX, inY))
			hold(name, login, x, y)
		}
	}
	other := func(name string, token bool, x, y []string) {
		if token {
			hold(name, false, x, y)
		}
		if !slices.Equal(x, y) {
			d.RequestDiffers = append(d.RequestDiffers, name+oneSided(x != nil, y != nil))
		}
	}
	for _, name := range bothKeys(a.headers, b.headers) {
		x, y, shown := a.headers[name], b.headers[name], "header "+http.CanonicalHeaderKey(name)
		switch {
		case diffIgnored[name]:
		case loginName(name):
			note(shown, true, x, y)
		case unknownToken(name) && slices.Equal(x, y):
			note(shown, false, x, y)
		default:
			other(shown, unknownToken(name), x, y)
		}
	}
	for _, name := range bothKeys(a.cookies, b.cookies) {
		// Any cookie can be the session.
		x, y, lower := a.cookies[name], b.cookies[name], strings.ToLower(name)
		if unknownToken(lower) && !slices.Equal(x, y) {
			other("cookie "+name, true, x, y)
		} else {
			note("cookie "+name, loginName(lower), x, y)
		}
	}
	p, q := QueryOf(a.address), QueryOf(b.address)
	for _, name := range bothKeys(p, q) {
		if loginParam(name) {
			note("query parameter "+name, true, p[name], q[name])
		}
	}
	note("login in the address", true, userOf(a.address), userOf(b.address))
	d.CredentialsShared = sharedLogins(held[0], held[1])
	switch {
	case a.rewritten || b.rewritten:
	case !hasLogin[0] && !hasLogin[1]:
		d.Credentials = CredentialsNone
	case !hasLogin[1]:
		d.Credentials = CredentialsOnlyBaseline
	case !hasLogin[0]:
		d.Credentials = CredentialsOnlyCompared
	case len(d.CredentialsDiffer) > 0:
		d.Credentials = CredentialsDifferent
	default:
		d.Credentials = CredentialsSame
	}

	differs := urlDiffers(a.address, b.address)
	if a.hostHeader() != b.hostHeader() && !slices.Contains(differs, "host") {
		differs = append(differs, "header Host")
	}
	if a.Method != b.Method {
		differs = append([]string{"method"}, differs...)
	}
	d.RequestDiffers = append(differs, d.RequestDiffers...)
	known := len(d.Unknown) == 0
	if !sameStored(a.request, b.request) {
		if gap := a.request.gap + b.request.gap; gap == "" {
			d.RequestDiffers = append(d.RequestDiffers, "body")
		} else {
			known = false
			d.gaps("request", a.ExchangeID, a.request.gap, b.ExchangeID, b.request.gap)
		}
	}
	switch {
	case len(d.RequestDiffers) > 0:
		d.Requests = RequestsDifferent
	case !known:
	case len(d.CredentialsDiffer) > 0:
		d.Requests = RequestsSameButLogin
	default:
		d.Requests = RequestsSame
	}
}

func (d *Diff) gaps(what, idA, gapA, idB, gapB string) {
	for _, g := range [][2]string{{idA, gapA}, {idB, gapB}} {
		if g[1] != "" {
			d.Unknown = append(d.Unknown, fmt.Sprintf("The %s body of exchange %s was not compared: %s.", what, g[0], g[1]))
		}
	}
}

func bothKeys(a, b map[string][]string) []string {
	return slices.Compact(slices.Sorted(func(yield func(string) bool) {
		for _, m := range []map[string][]string{a, b} {
			for k := range maps.Keys(m) {
				if !yield(k) {
					return
				}
			}
		}
	}))
}

// oneSided says which of the two requests has something, "" when both do.
func oneSided(inA, inB bool) string {
	switch {
	case !inB:
		return " (only in baseline)"
	case !inA:
		return " (only in comparison)"
	}
	return ""
}

// hostHeader returns the Host of the request, that of the address when the
// record has none.
func (x *diffExchange) hostHeader() string {
	u, err := url.Parse(x.address)
	if err != nil {
		u = &url.URL{}
	}
	if h := strings.Join(x.headers["host"], ","); h != "" {
		return hostPort(u.Scheme, h)
	}
	return hostPort(u.Scheme, u.Host)
}

// hostPort returns host in lower case, without the port that scheme implies.
func hostPort(scheme, host string) string {
	host = strings.ToLower(host)
	return strings.TrimSuffix(host, map[string]string{"http": ":80", "https": ":443"}[scheme])
}

// queryPairs returns the query parameters of an address in their order.
func queryPairs(address string) (pairs [][2]string) {
	address, _, _ = strings.Cut(address, "#")
	_, query, _ := strings.Cut(address, "?")
	for p := range strings.SplitSeq(query, "&") {
		if p != "" {
			k, v := cutPair(p)
			pairs = append(pairs, [2]string{k, v})
		}
	}
	return pairs
}

// QueryOf returns the query parameters of an address grouped by name, in their order.
func QueryOf(address string) map[string][]string {
	m := map[string][]string{}
	for _, p := range queryPairs(address) {
		m[p[0]] = append(m[p[0]], p[1])
	}
	return m
}

func userOf(address string) []string {
	if u, err := url.Parse(address); err == nil && u.User != nil {
		return []string{u.User.String()}
	}
	return nil
}

// urlDiffers names the parts in which two URLs differ, apart from logins.
func urlDiffers(a, b string) []string {
	if a == b {
		return nil
	}
	x, errX := url.Parse(a)
	y, errY := url.Parse(b)
	if errX != nil || errY != nil {
		return []string{"url"}
	}
	var out []string
	for _, p := range []struct{ name, x, y string }{
		{"scheme", x.Scheme, y.Scheme}, {"host", hostPort(x.Scheme, x.Host), hostPort(y.Scheme, y.Host)},
		{"path", cmp.Or(x.EscapedPath(), "/"), cmp.Or(y.EscapedPath(), "/")},
	} {
		if p.x != p.y {
			out = append(out, p.name)
		}
	}
	p, q := QueryOf(a), QueryOf(b)
	for _, k := range bothKeys(p, q) {
		if !loginParam(k) && !slices.Equal(p[k], q[k]) {
			out = append(out, "query parameter "+k+oneSided(p[k] != nil, q[k] != nil))
		}
	}
	isLogin := func(p [2]string) bool { return loginParam(p[0]) }
	if len(out) == 0 && !slices.Equal(slices.DeleteFunc(queryPairs(a), isLogin), slices.DeleteFunc(queryPairs(b), isLogin)) {
		out = append(out, "order of the query parameters")
	}
	return out
}

func (d *Diff) compareResponses(a, b *diffExchange) {
	a.BodyBytes, b.BodyBytes = -1, -1
	d.Bodies = BodiesNotCompared
	encA, encB := contentEncoding(a.respHeaders), contentEncoding(b.respHeaders)
	stored := encA == encB && sameStored(a.response, b.response)
	gapA, gapB := a.openResponse(encA), b.openResponse(encB)
	x, y := a.response.data, b.response.data
	switch {
	case gapA == "" && gapB == "" && len(x)+len(y) == 0:
		d.Bodies = BodiesEmpty
	case stored && !a.partial() && !b.partial() && !a.cut && !b.cut:
		d.Bodies = BodiesIdentical
	case gapA+gapB != "":
		d.gaps("response", a.ExchangeID, gapA, b.ExchangeID, gapB)
	case bytes.Equal(x, y):
		d.Bodies = BodiesIdentical
	default:
		d.Bodies = BodiesDifferent
		d.compareJSON(x, y, a.looksLikeJSON() && b.looksLikeJSON())
	}
}

// streams reports whether the messages of the response are stored, and no body.
func (x *diffExchange) streams() bool {
	return x.Status == http.StatusSwitchingProtocols || strings.Contains(strings.ToLower(x.ContentType), "text/event-stream")
}

// partial reports whether the record of a response never has the whole body.
func (x *diffExchange) partial() bool {
	return x.streams() || x.Status == http.StatusNotModified || x.Status == http.StatusPartialContent || x.Status == 0
}

func contentEncoding(headers []HARHeader) string {
	var all []string
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			all = append(all, strings.ToLower(strings.TrimSpace(h.Value)))
		}
	}
	return strings.Join(all, ",")
}

// openResponse decodes the response body and returns why it cannot be
// compared, or "".
func (x *diffExchange) openResponse(encoding string) (gap string) {
	r := &x.response
	switch {
	case x.Status == http.StatusNotModified:
		return "the answer was 304, which says to use an earlier copy; send the request again without If-None-Match and If-Modified-Since"
	case x.Status == 0:
		return "no answer is recorded"
	case x.streams():
		return isStream
	case r.gap != "":
		return r.gap
	case x.Status == http.StatusPartialContent:
		return "it is only the part that a range request asked for (206); send the request again without Range"
	}
	if encoding != "" && encoding != "identity" && len(r.data) > 0 {
		data, err := decodeEncoding(encoding, r.data, maxDiffBody+1)
		switch {
		case err != nil && utf8.Valid(r.data): // not encoded, whatever the header says
			data = r.data
		case errors.Is(err, errEncoding):
			return "its Content-Encoding is not one that can be decoded"
		case err != nil:
			x.cut = true
			return cutBody
		case len(data) > maxDiffBody:
			return fmt.Sprintf("it is larger than %d MiB when decoded", maxDiffBody>>20)
		}
		r.data = data
	} else if n, err := strconv.Atoi(findHeaderValue(x.respHeaders, "Content-Length")); err == nil && n > len(r.data) && len(r.data) > 0 {
		x.cut = true
		return fmt.Sprintf("the record has %d of the %d bytes that its Content-Length names", len(r.data), n)
	}
	x.BodyBytes = len(r.data)
	return ""
}

// compareJSON compares two bodies that differ. expected says that both seem to be
// JSON, so that it is a gap when they cannot be parsed.
func (d *Diff) compareJSON(x, y []byte, expected bool) {
	why := fmt.Sprintf("a body is larger than %d MiB", maxDiffJSON>>20)
	if len(x) <= maxDiffJSON && len(y) <= maxDiffJSON {
		a, okA := parseJSON(x)
		b, okB := parseJSON(y)
		if okA && okB {
			w := jsonWalk{d: d, at: map[string]int{}}
			w.walk(a, b)
			if d.ValuesDiffer == 0 {
				d.Bodies = BodiesSameJSON
			}
			return
		}
		why = "a body is not plain JSON, repeats a key in an object, or has text that is not valid Unicode"
	}
	if expected {
		d.Unknown = append(d.Unknown, "The JSON fields were not compared: "+why+".")
	}
}

func (x *diffExchange) looksLikeJSON() bool {
	b := bytes.TrimLeft(x.response.data, " \t\r\n\ufeff")
	return len(b) > 0 && (b[0] == '{' || b[0] == '[' || strings.Contains(strings.ToLower(x.ContentType), "json"))
}

// parseJSON parses a body that is one JSON value. Numbers keep their digits. What
// the decoder would make the same as another body is refused: text that is not
// Unicode, and an object that repeats a key.
func parseJSON(b []byte) (v any, ok bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	members, unicode := scanJSON(b)
	return v, unicode && members == countMembers(v)
}

// scanJSON counts the members of all objects in valid JSON text, and reports
// whether every \u escape of half a character has its other half.
func scanJSON(b []byte) (members int, unicode bool) {
	half := func(i int) (r uint64) { // of the escape at i, or 0
		if i+6 <= len(b) && b[i] == '\\' && b[i+1] == 'u' {
			if r, _ = strconv.ParseUint(string(b[i+2:i+6]), 16, 16); r >= 0xd800 && r < 0xe000 {
				return r
			}
		}
		return 0
	}
	inString := false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			inString = !inString
		case c == ':' && !inString:
			members++
		case c == '\\':
			if r := half(i); r != 0 {
				if r >= 0xdc00 || half(i+6) < 0xdc00 {
					return 0, false
				}
				i += 6
			}
			i++
		}
	}
	return members, true
}

func countMembers(v any) (n int) {
	switch v := v.(type) {
	case map[string]any:
		n = len(v)
		for _, e := range v {
			n += countMembers(e)
		}
	case []any:
		for _, e := range v {
			n += countMembers(e)
		}
	}
	return n
}

// jsonWalk notes in d where two JSON values differ.
type jsonWalk struct {
	d    *Diff
	path []byte
	at   map[string]int // index in d.Fields, by path and change
}

func (w *jsonWalk) walk(a, b any) {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			w.note("type")
			return
		}
		keys := slices.Collect(maps.Keys(x))
		for k := range y {
			if _, ok := x[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			u, inA := x[k]
			v, inB := y[k]
			w.in(jsonKey(k, len(w.path) == 0), func() {
				switch {
				case !inB:
					w.note("only_in_baseline")
				case !inA:
					w.note("only_in_comparison")
				default:
					w.walk(u, v)
				}
			})
		}
	case []any:
		y, ok := b.([]any)
		if !ok {
			w.note("type")
			return
		}
		if len(x) != len(y) {
			w.note("length")
		}
		for i := range min(len(x), len(y)) {
			w.in("[]", func() { w.walk(x[i], y[i]) })
		}
	default:
		switch {
		case jsonKind(a) != jsonKind(b):
			w.note("type")
		case a != b:
			w.note("value")
		default:
			w.d.ValuesSame++
		}
	}
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}

// in runs f with part added to the path.
func (w *jsonWalk) in(part string, f func()) {
	n := len(w.path)
	w.path = append(w.path, part[:min(len(part), maxDiffPath-n)]...)
	f()
	w.path = w.path[:n]
}

// jsonKey returns an object key as part of a path: .name, or ['a b'].
func jsonKey(k string, first bool) string {
	if k == "" || slices.ContainsFunc([]byte(k), func(c byte) bool { return !jsonNameChar(c) }) {
		return "['" + k + "']"
	}
	if first {
		return k
	}
	return "." + k
}

func jsonNameChar(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' || c == '_' || c == '-' || c == '$'
}

func (w *jsonWalk) note(change string) {
	w.d.ValuesDiffer++
	key := append(append(w.path, 0), change...)
	if i, ok := w.at[string(key)]; ok {
		w.d.Fields[i].Count++
		return
	}
	if len(w.d.Fields) >= maxDiffFields {
		w.d.FieldsCut = true
		return
	}
	w.at[string(key)] = len(w.d.Fields)
	w.d.Fields = append(w.d.Fields, DiffField{string(w.path), change, 1})
}
