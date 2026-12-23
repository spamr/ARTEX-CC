package oob

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// Bounds on what is kept of one callback. Its sender chooses every field, so
// none may grow the store without limit.
const (
	maxText        = 4096
	maxHeaders     = 64
	maxHeaderName  = 256
	maxHeaderValue = 4096
	maxBody        = 64 << 10
)

// wireInteraction is a callback as interactsh reports it.
type wireInteraction struct {
	Protocol      string    `json:"protocol"`
	UniqueID      string    `json:"unique-id"`
	FullID        string    `json:"full-id"`
	QType         string    `json:"q-type"`
	RawRequest    string    `json:"raw-request"`
	SMTPFrom      string    `json:"smtp-from"`
	RemoteAddress string    `json:"remote-address"`
	Timestamp     time.Time `json:"timestamp"`
}

// builtinRedaction masks ARTEX's own credentials, which a command an agent
// ran could carry to a callback, in headers and cookies. It holds only the
// builtin rules, which always compile.
var builtinRedaction = func() *redact.Engine {
	e, err := redact.Compile(nil, redact.Options{})
	if err != nil {
		panic("oob: compiling the builtin redaction rules: " + err.Error())
	}
	return e
}()

// toInteraction maps a callback to what the store keeps, cut to the bounds
// above. domain is the server's, to spell out the name a DNS query asked for.
func toInteraction(w wireInteraction, domain string) tools.OOBInteraction {
	in := tools.OOBInteraction{
		Protocol:   strings.ToLower(clip(strings.TrimSpace(w.Protocol), 32)),
		UniqueID:   clip(w.UniqueID, maxText),
		FullID:     clip(w.FullID, maxText),
		SourceIP:   clip(sourceHost(w.RemoteAddress), maxText),
		ReceivedAt: w.Timestamp,
	}
	raw := w.RawRequest
	switch in.Protocol {
	case "http", "https":
		var head []tools.OOBHeader
		in.HTTPMethod, in.HTTPPath, head, raw = parseHTTP(raw)
		in.Headers = head
	case "dns":
		if w.FullID != "" {
			in.QueryName = clip(w.FullID+"."+domain, maxText)
		}
		in.DNSQType = clip(w.QType, 32)
	case "smtp":
		if w.SMTPFrom != "" {
			in.Headers = []tools.OOBHeader{{Name: "MAIL FROM", Value: clip(w.SMTPFrom, maxHeaderValue)}}
		}
	}
	in.BodySize = int64(len(raw))
	if raw != "" {
		in.Body = []byte(raw[:min(len(raw), maxBody)])
	}
	return in
}

// parseHTTP splits a raw HTTP request into its method, request target,
// headers in the order the server wrote them, and body. It never fails: a
// line it cannot read as a header is kept with an empty name. Headers past
// maxHeaders are dropped.
func parseHTTP(raw string) (method, target string, headers []tools.OOBHeader, body string) {
	head, body, ok := strings.Cut(raw, "\r\n\r\n")
	if !ok {
		head, body, _ = strings.Cut(raw, "\n\n")
	}
	lines := strings.Split(head, "\n")
	if first := strings.Fields(strings.TrimRight(lines[0], "\r")); len(first) > 0 {
		method = clip(first[0], 32)
		if len(first) > 1 {
			target = clip(first[1], maxText)
		}
	}
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if len(headers) == maxHeaders {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			name, value = "", line
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name != "" {
			value = maskSecret(name, value)
		}
		headers = append(headers, tools.OOBHeader{Name: clip(name, maxHeaderName), Value: clip(value, maxHeaderValue)})
	}
	return method, target, headers, body
}

// maskSecret applies the builtin redaction rules to one header value.
func maskSecret(name, value string) string {
	key := http.CanonicalHeaderKey(name)
	h := http.Header{key: {value}}
	builtinRedaction.Header(h)
	if v := h[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// sourceHost drops the port interactsh may report with the sender's address.
func sourceHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// clip cuts s to at most n bytes, dropping a UTF-8 sequence the cut split. It
// copies, since a substring would keep the whole raw request in memory for as
// long as the callback is held.
func clip(s string, n int) string {
	if len(s) <= n {
		return strings.Clone(s)
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}
