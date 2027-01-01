package traffic

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

// The first request in a tunnel is recorded, however long its path is, in
// how many pieces it arrives, and also when nothing more follows it.
func TestFirstRequestInTunnel(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	target.Config.MaxHeaderBytes = 2 * maxClientHeaderBytes
	target.Start()
	t.Cleanup(target.Close)
	host := strings.TrimPrefix(target.URL, "http://")
	for _, tc := range []struct {
		name, path string
		piece      int
		status     int
	}{
		{"short", "/a", 0, http.StatusOK},
		{"over 4 KiB", "/" + strings.Repeat("a", 4200), 0, http.StatusOK},
		{"over 100 KiB", "/" + strings.Repeat("a", 100<<10), 0, http.StatusOK},
		{"byte by byte", "/a", 1, http.StatusOK},
		{"malformed", "/%zz", 0, http.StatusBadRequest},
		{"too long", "/" + strings.Repeat("a", 300<<10), 0, http.StatusRequestHeaderFieldsTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			tr := startProxy(t)
			fa := &fakeAuditor{}
			tr.SetAudit(fa)
			c, br := openConnect(t, tr, host)
			send := "GET " + tc.path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
			for tc.piece > 0 && len(send) > tc.piece {
				_, _ = io.WriteString(c, send[:tc.piece])
				send = send[tc.piece:]
			}
			_, _ = io.WriteString(c, send)
			res, err := http.ReadResponse(br, nil)
			if err != nil {
				if tc.status == http.StatusRequestHeaderFieldsTooLarge { // closed before the client had sent all
					return
				}
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			if res.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", res.StatusCode, tc.status)
			}
			if tc.status != http.StatusOK {
				if _, err := br.ReadByte(); err == nil || hits.Load() != 0 {
					t.Errorf("the tunnel is open, or the target got %d requests", hits.Load())
				}
				return
			}
			_, _ = io.WriteString(c, "GET /after HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
			if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("second request: %v, %v", res, err)
			}
			if n, err := tr.Count(); n != 2 || err != nil || fa.count(audit.EventTunnel) != 0 {
				t.Errorf("recorded %d exchanges, %v, and %d raw tunnels", n, err, fa.count(audit.EventTunnel))
			}
		})
	}
}

// A header that does not arrive in time ends the tunnel, and what looks like
// the start of a request but is not one is passed on.
func TestUnfinishedRequestInTunnel(t *testing.T) {
	prev := tunnelHeaderWait
	tunnelHeaderWait = 2 * time.Second
	t.Cleanup(func() { tunnelHeaderWait = prev })
	target := serveConns(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	for name, tc := range map[string]struct{ send, want string }{
		"no end":        {"GET / HTTP/1.1\r\nHost: x\r\n", "HTTP/1.1 408 "},
		"no line end":   {"GET /" + strings.Repeat("a", 5000), "HTTP/1.1 408 "},
		"another start": {"HELLO", "HELLO"},
	} {
		t.Run(name, func(t *testing.T) {
			c, br := openConnect(t, startProxy(t), target)
			_, _ = io.WriteString(c, tc.send)
			got := make([]byte, len(tc.want))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != tc.want {
				t.Errorf("got %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}
