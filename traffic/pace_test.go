package traffic

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/egress"
)

func startProxy(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tr.Start()
	t.Cleanup(func() {
		_ = tr.Shutdown(context.Background())
		tr.Close()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", tr.Addr())
		if err == nil {
			c.Close()
			return tr
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never listened: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func startPacedProxy(t *testing.T) (*http.Client, string) {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	tr := startProxy(t)
	proxyURL, _ := url.Parse("http://" + tr.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	return client, target.URL
}

func sendThroughProxy(t *testing.T, client *http.Client, target string, n int) time.Duration {
	t.Helper()
	start := time.Now()
	for range n {
		sendOne(t, client, target)
	}
	return time.Since(start)
}

func sendOne(t *testing.T, client *http.Client, target string) {
	t.Helper()
	res, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d through the proxy", res.StatusCode)
	}
}

// sendPaced is sendThroughProxy, returning how many requests the host's
// bucket counted. It reads the counter after each request, so a minute
// report resetting it mid-test loses none.
func sendPaced(t *testing.T, client *http.Client, target string, g *egress.Governor, n int) (time.Duration, int) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	host := egress.HostKey(u)
	start := time.Now()
	total, prev := 0, 0
	for range n {
		sendOne(t, client, target)
		snap := g.Snapshot()
		var rpm int
		found := false
		for _, s := range snap {
			if s.Host != host {
				t.Fatalf("noise counters = %+v, want only %s", snap, host)
			}
			rpm, found = s.RPM, true
		}
		if !found {
			t.Fatalf("noise counters = %+v, want %s", snap, host)
		}
		switch {
		case rpm == prev+1:
			prev = rpm
		case rpm == 0: // the minute report reset it after this request counted
			total += prev + 1
			prev = 0
		case rpm == 1: // it reset before this request counted
			total += prev
			prev = 1
		default:
			t.Fatalf("noise counter for %s went from %d to %d", host, prev, rpm)
		}
	}
	return time.Since(start), total + prev
}

// Requests through the proxy are paced per host by the noise profile, and off
// leaves them alone. Not parallel: the profile is process-wide.
func TestProxyPacesRequestsPerHost(t *testing.T) {
	t.Cleanup(func() { egress.SetProfile(egress.Profile{Name: "off"}) })
	client, target := startPacedProxy(t)
	u, _ := url.Parse(target)

	g := egress.SetProfile(egress.Profile{Name: "test", RPS: 10, Burst: 1, MaxPerHost: 1, MaxGlobal: 4})
	took, got := sendPaced(t, client, target, g, 4)
	if took < 250*time.Millisecond {
		t.Errorf("4 requests at 10/s with a burst of 1 took %v, want about 300ms", took)
	}
	if got != 4 {
		t.Errorf("noise counter for %s = %d, want 4 requests", egress.HostKey(u), got)
	}

	off := egress.SetProfile(egress.Profile{Name: "off"})
	sendThroughProxy(t, client, target, 4)
	if snap := off.Snapshot(); len(snap) != 0 {
		t.Errorf("off counted requests: %+v", snap)
	}
}

// An https target is paced per request inside its tunnel, in the bucket of the
// target host.
func TestProxyPacesTunnels(t *testing.T) {
	t.Cleanup(func() { egress.SetProfile(egress.Profile{Name: "off"}) })
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	u, _ := url.Parse(target.URL)
	client := proxyClient(t, startProxy(t))
	client.Transport.(*http.Transport).DisableKeepAlives = false
	t.Cleanup(client.CloseIdleConnections)

	g := egress.SetProfile(egress.Profile{Name: "test", RPS: 10, Burst: 1, MaxPerHost: 1, MaxGlobal: 4})
	took, got := sendPaced(t, client, target.URL, g, 4)
	if took < 250*time.Millisecond {
		t.Errorf("4 requests at 10/s with a burst of 1 took %v, want about 300ms", took)
	}
	if got != 4 {
		t.Errorf("noise counter for %s = %d, want 4 requests", egress.HostKey(u), got)
	}
}

// A SOCKS5 CONNECT to host:443 shares the bucket of https://host.
func TestPaceKeyOfConnect(t *testing.T) {
	for _, tc := range []struct{ connect, same string }{
		{"example.com:443", "https://example.com/"},
		{"Example.COM.:443", "https://example.com/"},
		{"example.com:80", "http://example.com/"},
		{"example.com:8443", "https://example.com:8443/"},
		{"[::ffff:10.0.0.1]:443", "https://10.0.0.1/"},
	} {
		same, _ := url.Parse(tc.same)
		if got, want := connectPaceKey(tc.connect), egress.HostKey(same); got != want {
			t.Errorf("CONNECT %s keys as %q, want %q", tc.connect, got, want)
		}
	}
}
