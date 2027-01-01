package traffic

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What the proxy holds for a complete exchange ends with it, however long the
// client then keeps its connection open.
func TestIdleConnectionsHoldNoExchange(t *testing.T) {
	const conns = 10
	body := make([]byte, 4900<<10)
	event := []byte("data: " + strings.Repeat("x", 1<<20) + "\n\n")
	servers := tunnelTargets(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/download":
			_, _ = w.Write(body)
		case "/large":
			_, _ = w.Write(body)
			_, _ = w.Write(body)
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			for range 4 {
				_, _ = w.Write(event)
			}
		case "/location":
			w.Header().Set("Location", "/%zz"+strings.Repeat("x", 1<<20))
		}
	})
	exchange := func(t *testing.T, client *http.Client, url, what string) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		method, path, upload := http.MethodGet, what, 0
		switch what {
		case "upload":
			method, upload = http.MethodPost, len(body)
		case "large upload":
			method, path, upload = http.MethodPost, "upload", 2*len(body)
		case "left":
			path = "large"
		}
		req, err := http.NewRequestWithContext(ctx, method, url+"/"+path, io.LimitReader(io.MultiReader(bytes.NewReader(body), bytes.NewReader(body)), int64(upload)))
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = int64(upload)
		if upload == 0 {
			req.Body = nil
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if what == "left" {
			return
		}
		if _, err := io.Copy(io.Discard, res.Body); err != nil || res.StatusCode != http.StatusOK {
			t.Fatal(res.Status, err)
		}
	}
	for _, kind := range []string{"plain", "http", "https", "h2"} {
		bound := int64(8 << 20)
		if kind == "h2" {
			bound = 32 << 20 // Go keeps up to 2 MiB of buffers for each connection
		}
		for _, what := range []string{"upload", "download", "large upload", "large", "events", "location", "left"} {
			if what == "left" && kind != "h2" || what == "location" && kind != "plain" {
				continue // the first closes the connection, the second is slow with -race
			}
			t.Run(kind+"/"+what, func(t *testing.T) {
				tr := startProxy(t)
				target := servers[strings.Replace(kind, "plain", "http", 1)]
				var clients []*http.Client
				for range conns {
					client := proxyClient(t, tr)
					client.Transport.(*http.Transport).DisableKeepAlives = false
					if kind != "plain" {
						client = connectTunnel(t, tr, target, kind == "h2")
					}
					client.Timeout = time.Minute
					t.Cleanup(client.CloseIdleConnections)
					exchange(t, client, target.URL, what) // sizes the buffers of HTTP/2
					exchange(t, client, target.URL, "")
					clients = append(clients, client)
				}
				before, held := liveHeap(), int64(0)
				for range 2 {
					for _, client := range clients {
						exchange(t, client, target.URL, what)
					}
				}
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
					if held = liveHeap() - before; held < bound {
						return
					}
				}
				t.Errorf("%d idle connections still hold %d MiB", conns, held>>20)
			})
		}
	}
}
