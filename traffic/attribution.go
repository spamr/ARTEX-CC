package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// A proxy attribution tag is a Basic Proxy-Authorization credential whose
// user is a label such as chat/<conversation id> and whose password is a MAC
// of that label under the data directory's proxy-tag.key. A client of a
// proxy beyond loopback appends ".<ARTEX_PROXY_AUTH password>" to the MAC.
//
// The agent's own process carries the tag and can strip, change or replay
// it. A valid MAC says ARTEX minted the tag, not that this agent sent it, so
// a tag is a claimed label for triage and never enough for enforcement.
const tagDomain = "artex-proxy-tag-v1\x00"

// Labels of the tags ARTEX's own proxy clients carry.
const (
	TagExec   = "artex/exec"
	TagPlugin = "artex/plugin"
	TagReplay = "artex/replay"
)

var errNoTagKey = errors.New("no proxy tag key configured")

// MintProxyTag returns the MAC that goes in the password of a tagged proxy
// URL for label, which must be a valid identity name.
func MintProxyTag(key []byte, label string) (string, error) {
	if len(key) == 0 {
		return "", errNoTagKey
	}
	if err := identity.ValidateName(label); err != nil {
		return "", err
	}
	return tagMAC(key, label), nil
}

func tagMAC(key []byte, label string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(tagDomain + label))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// Attribution is what the proxy knows of who sent an exchange. TagValid is
// nil for untagged traffic, false when the tag's MAC did not verify.
type Attribution struct {
	Identity   string `json:"identity,omitempty"`
	TagValid   *bool  `json:"tag_valid,omitempty"`
	ClientAddr string `json:"client_addr,omitempty"`
}

// connAttr is the attribution of a client connection. A CONNECT sets it for
// every flow inside the tunnel; plain HTTP sets it per request.
type connAttr struct {
	Attribution
	tunnel bool
	// connect is the authority of the connection's CONNECT as the client
	// sent it, the server its intercepted requests are sent to.
	connect string
}

// SetTagKey sets the key tags are minted and verified with. Without one
// every tag is invalid.
func (t *Traffic) SetTagKey(key []byte) {
	k := append([]byte(nil), key...)
	t.tagKey.Store(&k)
}

// SetRequireTag makes the proxy answer 407 to a CONNECT or plain-HTTP
// request without a valid tag, loopback clients included.
func (t *Traffic) SetRequireTag(on bool) { t.requireTag.Store(on) }

// TaggedProxyAddr is ProxyAddr carrying a tag for label, for a client whose
// traffic should be attributed to it.
func (t *Traffic) TaggedProxyAddr(label string) (string, error) {
	kp := t.tagKey.Load()
	if kp == nil {
		return "", errNoTagKey
	}
	mac, err := MintProxyTag(*kp, label)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(t.ProxyAddr())
	if err != nil {
		return "", err
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		mac += "." + pass
	}
	u.User = url.UserPassword(label, mac)
	return u.String(), nil
}

// InternalProxyAddr is the proxy URL for one of ARTEX's own clients: tagged
// when a key is set, so they still pass when tags are required.
func (t *Traffic) InternalProxyAddr(label string) string {
	if addr, err := t.TaggedProxyAddr(label); err == nil {
		return addr
	}
	return t.ProxyAddr()
}

// tagCheck is a Proxy-Authorization credential read as a tag.
type tagCheck struct {
	sent   bool   // Basic credentials other than the ARTEX_PROXY_AUTH pair
	label  string // the user, when it is a valid identity name
	valid  bool
	secret string // what follows the MAC, the ARTEX_PROXY_AUTH password for a remote client
}

func proxyBasic(h http.Header) (user, pass string, ok bool) {
	enc, ok := strings.CutPrefix(h.Get("Proxy-Authorization"), "Basic ")
	if !ok {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(dec), ":")
}

func (t *Traffic) readTag(h http.Header) tagCheck {
	user, pass, ok := proxyBasic(h)
	if !ok {
		return tagCheck{}
	}
	return t.tagOf(user, pass)
}

// tagOf reads a proxy credential, user and pass, as a tag.
func (t *Traffic) tagOf(user, pass string) tagCheck {
	if t.isProxyCredential(user, pass) {
		return tagCheck{}
	}
	c := tagCheck{sent: true}
	mac, secret, _ := strings.Cut(pass, ".")
	c.secret = secret
	if identity.ValidateName(user) != nil {
		return c
	}
	c.label = user
	if kp := t.tagKey.Load(); kp != nil {
		c.valid = hmac.Equal([]byte(mac), []byte(tagMAC(*kp, user)))
	}
	return c
}

func (c tagCheck) attribution() Attribution {
	if !c.sent {
		return Attribution{}
	}
	valid := c.valid
	return Attribution{Identity: c.label, TagValid: &valid}
}

// attribute reads the tag of a CONNECT or plain-HTTP request before the
// header is stripped. Flows inside a CONNECT tunnel keep the tunnel's.
func (t *Traffic) attribute(f *mproxy.Flow) {
	cc := f.ConnContext
	if cc == nil || cc.ClientConn == nil {
		return
	}
	connect := f.Request.Method == http.MethodConnect
	if v, ok := t.conns.Load(cc.ClientConn); ok && !connect && v.(*connAttr).tunnel {
		return
	}
	a := &connAttr{Attribution: t.readTag(f.Request.Header).attribution(), tunnel: connect}
	if raw := f.Request.Raw(); connect && raw != nil {
		a.connect = raw.Host
	}
	a.ClientAddr = clientIP(cc.ClientConn)
	t.conns.Store(cc.ClientConn, a)
}

func (t *Traffic) attributionOf(f *mproxy.Flow) Attribution {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return Attribution{}
	}
	if v, ok := t.conns.Load(f.ConnContext.ClientConn); ok {
		return v.(*connAttr).Attribution
	}
	return Attribution{ClientAddr: clientIP(f.ConnContext.ClientConn)}
}

func clientIP(cc *mproxy.ClientConn) string {
	if cc.Conn == nil || cc.Conn.RemoteAddr() == nil {
		return ""
	}
	addr := cc.Conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// attributionAttrs adds the audit fields of a. A tag is claimed: the agent's
// process supplied it. One whose MAC fails carries no identity.
func attributionAttrs(attrs map[string]any, a Attribution) {
	if a.ClientAddr != "" {
		attrs["client.address"] = a.ClientAddr
		attrs["artex.attribution.client_address_source"] = "proxy_socket"
		attrs["artex.attribution.client_address_trust"] = "server"
	}
	switch {
	case a.TagValid == nil:
		attrs["artex.attribution.identity_trust"] = "none"
	case *a.TagValid:
		attrs["artex.identity"] = a.Identity
		attrs["artex.attribution.identity_source"] = "proxy_tag"
		attrs["artex.attribution.identity_trust"] = "claimed"
	default:
		attrs["artex.attribution.identity_source"] = "proxy_tag_invalid"
		attrs["artex.attribution.identity_trust"] = "none"
	}
}

func ensureExchangeAttributionColumns(ctx context.Context, conn *sql.Conn) error {
	if err := ensureAttributionColumns(ctx, conn, "exchanges"); err != nil {
		return err
	}
	_, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_identity ON exchanges(identity, ts)`)
	return err
}

func ensureAttributionColumns(ctx context.Context, conn *sql.Conn, table string) error {
	existing, err := tableColumns(ctx, conn, table)
	if err != nil {
		return err
	}
	for _, col := range []string{"identity TEXT", "tag_valid INTEGER", "client_addr TEXT"} {
		name, _, _ := strings.Cut(col, " ")
		if existing[name] {
			continue
		}
		if _, err := conn.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+col); err != nil {
			return err
		}
	}
	return nil
}

func tableColumns(ctx context.Context, conn *sql.Conn, table string) (map[string]bool, error) {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	existing := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		existing[name] = true
	}
	return existing, rows.Err()
}

// attributionArgs are the identity, tag_valid and client_addr column values.
func attributionArgs(a Attribution) (identity, tagValid, client any) {
	if a.Identity != "" {
		identity = a.Identity
	}
	if a.TagValid != nil {
		tagValid = *a.TagValid
	}
	if a.ClientAddr != "" {
		client = a.ClientAddr
	}
	return identity, tagValid, client
}

func scanAttribution(identity, client sql.NullString, tagValid sql.NullBool) Attribution {
	a := Attribution{Identity: identity.String, ClientAddr: client.String}
	if tagValid.Valid {
		v := tagValid.Bool
		a.TagValid = &v
	}
	return a
}

// metaColumns are the columns of a list, and detailColumns those of one
// exchange, whose URL is whole.
var (
	metaColumns   = metaColumnsWith(listColumn("url"))
	detailColumns = metaColumnsWith("url")
)

func metaColumnsWith(url string) string {
	return `id,ts,` + listColumn("host") + `,` + listColumn("method") + `,` + listColumn("url_template") + `,` + url + `,status,` + listColumn("content_type") +
		`,resp_len,path,` + rewrittenExistsSQL + `,identity,tag_valid,client_addr`
}

func scanMeta(r interface{ Scan(...any) error }, list bool) (ExchangeMeta, error) {
	var m ExchangeMeta
	var identity, client sql.NullString
	var tagValid sql.NullBool
	err := r.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten,
		&identity, &tagValid, &client)
	m.Attribution = scanAttribution(identity, client, tagValid)
	for _, f := range []struct {
		name  string
		value *string
	}{{"host", &m.Host}, {"method", &m.Method}, {"url_template", &m.URLTemplate}, {"url", &m.URL}, {"content_type", &m.ContentType}} {
		if f.name == "url" && !list {
			continue
		}
		var cut bool
		if *f.value, cut = cutField(*f.value); cut {
			m.Cut = append(m.Cut, f.name)
		}
	}
	return m, err
}

// Tag filter values of PageQuery.Tag.
const (
	TagFilterValid    = "valid"
	TagFilterInvalid  = "invalid"
	TagFilterUntagged = "untagged"
)

func tagFilterSQL(s string) (cond string, err error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case TagFilterValid:
		return "tag_valid=1", nil
	case TagFilterInvalid:
		return "tag_valid=0", nil
	case TagFilterUntagged:
		return "tag_valid IS NULL", nil
	}
	return "", fmt.Errorf("%w: tag %q is not %s, %s or %s", ErrFilter, s, TagFilterValid, TagFilterInvalid, TagFilterUntagged)
}

// ExchangeAttribution returns the attribution recorded with an exchange.
func (t *Traffic) ExchangeAttribution(id string) (Attribution, error) {
	var identity, client sql.NullString
	var tagValid sql.NullBool
	err := t.db.QueryRow(`SELECT identity, tag_valid, client_addr FROM exchanges WHERE id=?`, id).Scan(&identity, &tagValid, &client)
	if err != nil {
		return Attribution{}, err
	}
	return scanAttribution(identity, client, tagValid), nil
}
