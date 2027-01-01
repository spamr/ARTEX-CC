package store

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/jackc/pgx/v5/pgconn"
)

const redactedPassword = "***"

var (
	// pgx reads a # as part of the value, ignores spaces around the key and
	// decodes it, so the value of any key with an escape in it is masked too.
	urlPasswordParam = regexp.MustCompile(`(?i)([?&](?:\s*(?:ssl)?password\s*|[^?&=]*%[^?&=]*)=)[^&]*`)
	// A backslash escapes the next character in both quoted and unquoted
	// values, so password=pa\ ss is one value. An unterminated quote runs to
	// the end: a malformed DSN must not show the rest of its secret.
	kvPassword = regexp.MustCompile(`(?i)(\b(?:ssl)?password\s*=\s*)('(?:\\.|[^'\\])*(?:'|\\?$)|(?:\\.|\\$|[^\s\\])+)`)
)

// RedactDSN masks the password and sslpassword in a PostgreSQL connection
// string, in either URL form (userinfo, ?password= or ?sslpassword=) or
// key=value form, keeping the rest intact.
func RedactDSN(dsn string) string {
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		dsn = kvPassword.ReplaceAllString(dsn, "${1}"+redactedPassword)
	}
	start, _ := tools.URLAuthority(dsn)
	if start < 0 {
		return dsn
	}
	if stripped, userinfo, found := tools.SplitURLUserinfo(dsn); found {
		if user, _, hasPass := strings.Cut(userinfo, ":"); hasPass {
			dsn = stripped[:start] + user + ":" + redactedPassword + "@" + stripped[start:]
		}
	}
	return urlPasswordParam.ReplaceAllString(dsn, "${1}"+redactedPassword)
}

// DSNDatabase names the database a PostgreSQL connection string connects to,
// without the user or password.
func DSNDatabase(dsn string) string {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return "unknown"
	}
	return fmt.Sprintf("%s on %s", cfg.Database, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
}

// DSNEndpoints lists the host:port of every server a PostgreSQL connection
// string names, fallbacks included, leaving out Unix sockets.
func DSNEndpoints(dsn string) ([]string, error) {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	var out []string
	add := func(host string, port uint16) {
		ep := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if host != "" && !strings.HasPrefix(host, "/") && !slices.Contains(out, ep) {
			out = append(out, ep)
		}
	}
	add(cfg.Host, cfg.Port)
	for _, f := range cfg.Fallbacks {
		add(f.Host, f.Port)
	}
	return out, nil
}
