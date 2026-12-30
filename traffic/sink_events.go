package traffic

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// paceWaitMax bounds how long one request waits for its host's pacing. Past it
// the request goes out unpaced, so a slow profile never hangs a command.
const paceWaitMax = 30 * time.Second

// Requestheaders runs before a request goes upstream. Every request through the
// proxy is traffic to a target, so each one is paced by the current noise
// profile: per request inside an intercepted tunnel and for plain HTTP, and once
// per connection for a tunnel passed through without interception, whose
// requests the proxy never sees.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil {
		return
	}
	limitStreamBody(f)
	if s.t != nil {
		s.t.attribute(f)
	}
	f.Request.Header.Del("Proxy-Authorization")
	if f.Request.URL == nil {
		return
	}
	if f.Request.Method != http.MethodConnect && s.t != nil {
		if s.t.gateRequest(f) || s.t.refuseRequest(f) {
			return
		}
		s.t.carryAttribution(f)
	}
	if f.Request.Method == http.MethodConnect && (f.ConnContext == nil || f.ConnContext.Intercept) {
		s.noteRawTunnel(f)
		return
	}
	if f.Request.Method == http.MethodConnect && s.t != nil {
		s.t.openTunnel(f, TunnelReasonMITMFailed)
	}
	if otherUpstream(f) {
		f.UseSeparateClient = true
	}
	if s.t.anthropicOwns(f) {
		if err := s.t.anthropicUpstreamErr(f); err != nil {
			s.t.refuseAnthropic(f, err)
		}
		return
	}
	pace(f)
}

// otherUpstream reports whether a plain-HTTP request goes elsewhere than the
// upstream connection go-mitmproxy keeps for its client connection, and so
// has to go out over the separate client: it names another host:port.
// go-mitmproxy dials that connection for the first plain-HTTP request's host
// and sends every later request of the client connection over it, so a
// keep-alive client sharing one proxy connection across hosts would have host
// b's request, with its Cookie and Authorization headers, delivered to host a.
// Requests inside an intercepted TLS tunnel are left alone, since the tunnel
// names its server, except an absolute http:// URL: the tunnel's client would
// dial that host itself, where nothing checks the address it connects to.
func otherUpstream(f *mproxy.Flow) bool {
	cc := f.ConnContext
	if f.Request.Method == http.MethodConnect || cc == nil || cc.ClientConn == nil || !strings.EqualFold(f.Request.URL.Scheme, "http") {
		return false
	}
	if cc.ClientConn.Tls {
		return true
	}
	if cc.ServerConn == nil {
		return false
	}
	port := f.Request.URL.Port()
	if port == "" {
		port = "80"
	}
	return !strings.EqualFold(net.JoinHostPort(f.Request.URL.Hostname(), port), cc.ServerConn.Address)
}

// ServerConnected closes a connection to a refused address before anything
// is sent over it, and has the proxy use any other through an upstreamConn.
func (s *sink) ServerConnected(cc *mproxy.ConnContext) {
	if s.t != nil {
		s.t.checkServerConn(cc)
	}
	if cc.ServerConn != nil && cc.ServerConn.Conn != nil {
		host := hostOnly(cc.ServerConn.Address)
		c := &upstreamConn{Conn: cc.ServerConn.Conn, host: host, flows: &cc.FlowCount, before: cc.FlowCount.Load(),
			meter: messageMeter{all: &s.unfinished, site: siteOf(host), cut: cutConn(cc.ServerConn.Conn)}}
		if r, ok := s.clients.Load(cc.ClientConn); ok {
			c.client = r.(*clientReader)
		}
		cc.ServerConn.Conn = c
	}
}

func (s *sink) ClientDisconnected(cc *mproxy.ClientConn) {
	s.clients.Delete(cc)
	if s.t != nil {
		s.t.snaps.requestSweep()
		s.t.closeTunnel(cc, nil)
		s.t.conns.Delete(cc)
		s.t.upstreamTLS.Delete(cc)
	}
}

// HTTPConnectError fires when a CONNECT cannot be set up, which for a
// passthrough tunnel means it never carried anything.
func (s *sink) HTTPConnectError(f *mproxy.Flow, err error) {
	if s.t != nil && f.ConnContext != nil && !f.ConnContext.Intercept {
		s.t.closeTunnel(f.ConnContext.ClientConn, err)
	}
}

func pace(f *mproxy.Flow) {
	client := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		client = raw.Context()
	}
	if client.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(client, paceWaitMax)
	defer cancel()
	host := paceKey(f.Request)
	if err := egress.Wait(ctx, host); err != nil && client.Err() == nil {
		if errors.Is(err, egress.ErrPaceBacklog) {
			slog.Warn("pacing backlog over the wait limit, sending unpaced", "host", host, "limit", paceWaitMax)
		} else {
			slog.Warn("pacing wait ended early, sending unpaced", "host", host, "err", err)
		}
	}
}

// paceKey is the pacing bucket of a request. A CONNECT target carries no scheme,
// so host:443 would get a bucket apart from the https requests to the same host
// once a tunnel is intercepted. Give it the scheme its port implies, and the
// host the client named, which a passthrough tunnel's pinned address replaces.
func paceKey(r *mproxy.Request) string {
	u := r.URL
	if r.Method == http.MethodConnect && u.Scheme == "" {
		host := u.Host
		if raw := r.Raw(); raw != nil && raw.Host != "" {
			host = raw.Host
		}
		return connectPaceKey(host)
	}
	return egress.HostKey(u)
}

// connectPaceKey is the pacing bucket of a CONNECT to host:port.
func connectPaceKey(hostport string) string {
	u := &url.URL{Scheme: "https", Host: hostport}
	if u.Port() == "80" {
		u.Scheme = "http"
	}
	return egress.HostKey(u)
}
