package traffic

import (
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

// largeBody is the size a request body, or what a client sends over a SOCKS5
// stream, must exceed to raise body.large.
const largeBody = 64 << 10

var bodyLargeRule = audit.Rule{Name: "body.large", Description: "Large request body to a host outside the scope", Category: "exfil"}

// ExfilCorrelation raises scope.out and body.large to high when one identity
// raises both within five minutes.
var ExfilCorrelation = audit.Correlation{
	Name:     "exfil.out_of_scope_body",
	Signals:  []string{scopeOutRule.Name, bodyLargeRule.Name},
	Window:   5 * time.Minute,
	Severity: audit.AlertHigh,
}

// checkBodySize raises body.large when size bytes, reported as sizeKey, go to
// a host outside the scope and not on ARTEX_EGRESS_ALLOW. It runs where they
// are sent, not on the exchange's record, since an exchange with a body over
// go-mitmproxy's streaming threshold either way, or that fails, has none.
func (t *Traffic) checkBodySize(host string, port int, sizeKey string, size int64, v egressVerdict, attr Attribution) {
	if size <= largeBody || v.class != destOther {
		return
	}
	t.alertDestination(audit.Alert{
		Rule:     bodyLargeRule,
		Severity: audit.AlertWarning,
		Reason:   "large upload to " + audit.CutHost(host) + ", outside the scope",
		Attrs:    map[string]any{sizeKey: size},
	}, host, port, v, attr)
}
