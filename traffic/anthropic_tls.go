package traffic

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The proxy skips upstream certificate checks so it can record targets with
// self-signed certificates. Anthropic hosts receive Claude Code's credential,
// so their upstream certificate is verified against the system roots, and a
// request to one is never sent over a connection that failed or skipped the
// check: anyone answering for the host on the engagement network would get
// the credential otherwise.

type upstreamCheck struct {
	leaf *x509.Certificate // nil when the check failed
	err  error
}

var errAnthropicWebSocket = errors.New("a WebSocket to an Anthropic host is not supported through the proxy, which cannot verify its upstream certificate")

func (t *Traffic) anthropicHost(hostport string) bool {
	u := &url.URL{Scheme: "https", Host: hostport}
	if a := t.anthropic.Load(); a != nil {
		return a.match.match(u)
	}
	return defaultAnthropicMatcher.match(u)
}

func (t *Traffic) anthropicRoots() *x509.CertPool {
	if a := t.anthropic.Load(); a != nil {
		return a.roots
	}
	return nil
}

func (t *Traffic) verifyUpstream(hostport string, state *tls.ConnectionState) upstreamCheck {
	if state == nil || len(state.PeerCertificates) == 0 {
		return upstreamCheck{err: errors.New("no upstream certificate")}
	}
	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	leaf := state.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: hostOnly(hostport), Roots: t.anthropicRoots(), Intermediates: inter}); err != nil {
		return upstreamCheck{err: fmt.Errorf("upstream certificate of %s: %w", hostOnly(hostport), err)}
	}
	return upstreamCheck{leaf: leaf}
}

// TlsEstablishedServer runs once the proxy's TLS handshake with an upstream
// completes and before any request goes over it. A connection to an Anthropic
// host whose certificate fails the check is closed.
func (s *sink) TlsEstablishedServer(cc *mproxy.ConnContext) {
	endHandshake(cc)
	if s.t == nil || cc == nil || cc.ServerConn == nil || cc.ClientConn == nil || !s.t.anthropicHost(cc.ServerConn.Address) {
		return
	}
	check := s.t.verifyUpstream(cc.ServerConn.Address, cc.ServerConn.TlsState())
	s.t.upstreamTLS.Store(cc.ClientConn, check)
	if check.err != nil {
		slog.Warn("anthropic upstream certificate rejected; nothing is sent to it", "host", hostOnly(cc.ServerConn.Address), "err", check.err)
		if cc.ServerConn.Conn != nil {
			_ = cc.ServerConn.Conn.Close()
		}
	}
}

// anthropicUpstreamErr is why an Anthropic flow must not be sent upstream, or
// nil. An intercepted HTTPS request needs a verified upstream for its host;
// one whose upstream is not dialed yet is checked when it is, before the
// request is written.
func (t *Traffic) anthropicUpstreamErr(f *mproxy.Flow) error {
	if f.Request.URL == nil || f.Request.URL.Scheme != "https" || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return nil
	}
	if strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		return errAnthropicWebSocket
	}
	v, ok := t.upstreamTLS.Load(f.ConnContext.ClientConn)
	if !ok {
		if sc := f.ConnContext.ServerConn; sc != nil && sc.TlsState() != nil {
			return errors.New("upstream certificate was not verified")
		}
		return nil
	}
	check := v.(upstreamCheck)
	if check.err != nil {
		return check.err
	}
	return check.leaf.VerifyHostname(f.Request.URL.Hostname())
}

// refuseAnthropic answers an Anthropic flow from the proxy instead of
// sending it upstream.
func (t *Traffic) refuseAnthropic(f *mproxy.Flow, err error) {
	t.failAnthropic(f, err)
	f.Response = &mproxy.Response{
		StatusCode: http.StatusBadGateway,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte("ARTEX recording proxy: " + err.Error() + "\n"),
	}
}

// dropConnectionClose removes the close token from h's Connection header and
// returns the values it had, nil when there was none to remove.
func dropConnectionClose(h http.Header) []string {
	orig := h.Values("Connection")
	var keep []string
	dropped := false
	for _, v := range orig {
		for tok := range strings.SplitSeq(v, ",") {
			tok = strings.TrimSpace(tok)
			switch {
			case strings.EqualFold(tok, "close"):
				dropped = true
			case tok != "":
				keep = append(keep, tok)
			}
		}
	}
	if !dropped {
		return nil
	}
	orig = append([]string(nil), orig...)
	if len(keep) == 0 {
		h.Del("Connection")
	} else {
		h.Set("Connection", strings.Join(keep, ", "))
	}
	return orig
}

// StreamRequestModifier is the last hook before go-mitmproxy copies the
// request's headers for upstream. An Anthropic request loses Connection:
// close there: when upstream closes too, go-mitmproxy closes the client
// connection of a streamed response before the end of its chunked body, and
// Claude Code reads an unexpected EOF. The client connection still closes
// after the response, and Responseheaders puts the header back before the
// exchange is recorded. It also sees every body about to be sent, and one at
// or over libraryStreamBody nowhere else, so the size check is here.
func (s *sink) StreamRequestModifier(f *mproxy.Flow, in io.Reader) io.Reader {
	if v := egressOf(f); v.checked {
		size := int64(len(f.Request.Body))
		if f.Stream {
			size = max(f.Request.Raw().ContentLength, libraryStreamBody)
		}
		s.t.checkBodySize(v.host, v.port, "http.request.body.size", size, v, s.t.attributionOf(f))
	}
	if s.t.anthropicOwns(f) {
		if orig := dropConnectionClose(f.Request.Header); orig != nil {
			s.connHeader.Store(f, orig)
		}
	}
	watchOf(f).large = f.Stream
	sendTunnelURL(f)
	return in
}

func (s *sink) restoreConnection(f *mproxy.Flow) {
	if v, ok := s.connHeader.LoadAndDelete(f); ok {
		f.Request.Header["Connection"] = v.([]string)
	}
}

func (s *sink) Responseheaders(f *mproxy.Flow) {
	if f.Request.Method == http.MethodConnect {
		s.readTunnelHeader(f)
		return
	}
	s.restoreConnection(f)
	restoreTunnelURL(f)
	if err := failedAnswer(f); err != nil {
		s.answerFailed(f, err)
		return
	}
	restoreLocation(f)
	if s.t != nil {
		s.t.noteRedirect(f)
	}
}
