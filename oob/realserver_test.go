package oob

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAgainstRealInteractshServer checks package oob against the server itself
// rather than oobtest's reading of it: that a server takes the registration and
// says so when it already holds it, that every minted name is one it keeps
// callbacks for, and that its replies open. CI's interactsh job runs it against
// v1.4.1. Elsewhere it is skipped unless these name a server:
//
//	ARTEX_OOB_IT_URL     base URL of its API
//	ARTEX_OOB_IT_DOMAIN  the -domain it serves
//	ARTEX_OOB_IT_TOKEN   its -token, if it has one
//	ARTEX_OOB_IT_HTTP    host:port of its HTTP listener
//	ARTEX_OOB_IT_DNS     host:port of its DNS listener, over UDP
//
// The listeners are contacted directly, so the domain need not resolve.
func TestAgainstRealInteractshServer(t *testing.T) {
	serverURL := os.Getenv("ARTEX_OOB_IT_URL")
	if serverURL == "" {
		t.Skip("ARTEX_OOB_IT_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, err := New(ctx, Config{
		ServerURL: serverURL,
		Token:     os.Getenv("ARTEX_OOB_IT_TOKEN"),
		Domain:    os.Getenv("ARTEX_OOB_IT_DOMAIN"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	if err := c.Register(ctx); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !c.Losses().RegistrationLostAt.IsZero() {
		t.Error("registering again reads as a lost registration")
	}

	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", os.Getenv("ARTEX_OOB_IT_DNS"))
	}}
	request := func(host, body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+os.Getenv("ARTEX_OOB_IT_HTTP")+"/probe", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	// Several names: a nonce the server does not take can pass by chance.
	want := map[string]bool{}
	for range 25 {
		sub, err := c.NewSubdomain()
		if err != nil {
			t.Fatal(err)
		}
		host := sub + "." + c.Domain()
		if _, err := resolver.LookupHost(ctx, host+"."); err != nil {
			t.Fatalf("resolving %s: %v", host, err)
		}
		request(host, "hello")
		want["dns "+sub], want["http "+sub] = true, true
	}
	// One too large to keep, ahead of the key in the same reply.
	big, _ := c.NewSubdomain()
	request(big+"."+c.Domain(), strings.Repeat("A", maxPollItem))

	unread := 0
	for len(want) > 0 || unread == 0 {
		res, err := c.Poll(ctx)
		if err != nil {
			t.Fatalf("%v; still missing %d callbacks, %d unread", err, len(want), unread)
		}
		unread += res.Unread
		for _, in := range res.Items {
			if in.Protocol == "http" && string(in.Body) != "hello" {
				t.Errorf("http body = %q", in.Body)
			}
			delete(want, in.Protocol+" "+in.UniqueID)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if unread != 1 {
		t.Errorf("%d callbacks unread, want only the large one", unread)
	}

	// The server forgets a client that deregisters, as it does on a restart.
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(ctx); err == nil || !strings.Contains(err.Error(), ErrNotRegistered.Error()) {
		t.Errorf("Poll once forgotten: err = %v, want %v", err, ErrNotRegistered)
	}
	if err := c.Register(ctx); err != nil || c.Losses().RegistrationLostAt.IsZero() {
		t.Errorf("Register once forgotten: %v, lost at %v; want the loss noticed", err, c.Losses().RegistrationLostAt)
	}
}
