package oob

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/oob/oobtest"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestClientRegistersMintsAndPolls(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "s3cret")
	c, err := New(ctx, Config{ServerURL: srv.URL + "/", Domain: "OOB.Example.Test.", Token: "s3cret"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.Domain() != "oob.example.test" {
		t.Errorf("Domain = %q", c.Domain())
	}
	if !srv.Registered(c.correlationID) {
		t.Fatal("the client did not register its correlation id")
	}

	sub, err := c.NewSubdomain()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := c.NewSubdomain()
	if len(sub) != SubdomainLength || !strings.HasPrefix(sub, c.correlationID) || sub == other {
		t.Errorf("subdomains %q, %q: want %d characters under %q, distinct", sub, other, SubdomainLength, c.correlationID)
	}
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	srv.Hit(t, "data."+sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns", QType: "TXT", RemoteAddress: "203.0.113.4", Timestamp: at})
	srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{
		Protocol: "http", RemoteAddress: "198.51.100.2:51234", Timestamp: at,
		RawRequest: "GET /x?y=1 HTTP/1.1\r\nHost: " + sub + ".oob.example.test\r\nUser-Agent: curl\r\n\r\n",
	})

	res, err := c.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	got := res.Items
	if len(got) != 2 {
		t.Fatalf("Poll returned %d callbacks, want 2: %+v", len(got), got)
	}
	if got[0].Protocol != "dns" || got[0].QueryName != "data."+sub+".oob.example.test" || got[0].DNSQType != "TXT" || !got[0].ReceivedAt.Equal(at) {
		t.Errorf("dns callback = %+v", got[0])
	}
	if got[1].HTTPMethod != "GET" || got[1].HTTPPath != "/x?y=1" || got[1].SourceIP != "198.51.100.2" || len(got[1].Headers) != 2 {
		t.Errorf("http callback = %+v", got[1])
	}
	if again, err := c.Poll(ctx); err != nil || len(again.Items) != 0 {
		t.Errorf("second poll = %+v, %v; the server drops what it handed out", again, err)
	}
}

func TestClientRefusedToken(t *testing.T) {
	srv := oobtest.New(t, "right")
	_, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: srv.URL, Token: "wrong"})
	if err == nil || !strings.Contains(err.Error(), "ARTEX_OOB_TOKEN") {
		t.Errorf("New with a wrong token: err = %v", err)
	}
}

func TestClientServerURL(t *testing.T) {
	srv := oobtest.New(t, "")
	for _, bad := range []string{"", "ftp://oob.example.test", "https://", "oob.example.test"} {
		if _, err := New(context.Background(), Config{ServerURL: bad}); err == nil {
			t.Errorf("New(%q) accepted", bad)
		}
	}
	c, err := New(context.Background(), Config{ServerURL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/?ignored=1#frag"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain() != "localhost" {
		t.Errorf("Domain = %q, want the server's host", c.Domain())
	}
}

func TestPollErrors(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	sub, _ := c.NewSubdomain()
	srv.QueueRaw(c.correlationID, "not base64!")
	srv.Queue(t, c.correlationID, []byte("not json"))
	srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns"})
	got, err := c.Poll(ctx)
	if err != nil || len(got.Items) != 1 || got.Items[0].UniqueID != sub || got.Unread != 2 {
		t.Errorf("Poll with two broken items = %+v, %v; want the good one and 2 unread", got, err)
	}

	srv.Forget()
	if _, err := c.Poll(ctx); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("Poll after the server forgot the client: err = %v, want ErrNotRegistered", err)
	}
	if err := c.Register(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(ctx); err != nil {
		t.Errorf("Poll after registering again: %v", err)
	}

	srv.Close()
	_, err = c.Poll(ctx)
	if err == nil || errors.Is(err, ErrReplyLost) || strings.Contains(err.Error(), c.secret) {
		t.Errorf("Poll of a closed server: err = %v; want an error without the secret key, and no loss", err)
	}
}

func TestSessionResumesAcrossRuns(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	path := filepath.Join(t.TempDir(), "oob", "session.json")

	first, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("session file: %v, %v; want mode 0600", fi, err)
		}
	}
	if err := first.Close(ctx); err != nil || !srv.Registered(first.correlationID) {
		t.Fatalf("Close of a kept session: %v; it must stay registered", err)
	}

	// The server still holds the registration and refuses it again; the
	// resumed client still polls under it.
	second, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: path})
	if err != nil {
		t.Fatalf("resuming: %v", err)
	}
	if second.correlationID != first.correlationID || second.secret != first.secret {
		t.Fatal("the second run did not resume the first run's session")
	}
	sub, _ := first.NewSubdomain()
	srv.Hit(t, sub+"."+first.Domain(), oobtest.Interaction{Protocol: "dns"})
	if got, err := second.Poll(ctx); err != nil || len(got.Items) != 1 {
		t.Errorf("the resumed client polled %+v, %v", got, err)
	}

	other := oobtest.New(t, "")
	third, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: other.URL, SessionPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if third.correlationID == first.correlationID {
		t.Error("a session made for another server was reused")
	}
	var saved session
	raw, _ := os.ReadFile(path)
	if err := json.Unmarshal(raw, &saved); err != nil || saved.ServerURL != other.URL {
		t.Errorf("session file now = %+v, %v; want the new server's", saved, err)
	}
}

func TestConcurrentStartsShareOneSession(t *testing.T) {
	srv := oobtest.New(t, "")
	path := filepath.Join(t.TempDir(), "session.json")
	ids := make([]string, 4)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			c, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: path})
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = c.correlationID
		})
	}
	wg.Wait()
	for _, id := range ids[1:] {
		if id != ids[0] {
			t.Fatalf("concurrent starts used different sessions: %v", ids)
		}
	}
}

func TestCloseDeregistersInMemorySession(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if srv.Registered(c.correlationID) {
		t.Error("Close left an in-memory session registered")
	}
}

func TestCorruptSessionFile(t *testing.T) {
	srv := oobtest.New(t, "")
	path := filepath.Join(t.TempDir(), "session.json")
	bad := `{"server_url":"` + srv.URL + `","correlation_id":"short","secret_key":"x","private_key":"nope"}`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: path}); err == nil {
		t.Error("a session with no usable key was accepted")
	}
}

func TestIsPublicServer(t *testing.T) {
	for host, want := range map[string]bool{
		"oast.pro": true, "abc.OAST.FUN.": true, "interact.sh": true,
		"oob.example.com": false, "notoast.pro": false, "oast.pro.example.com": false, "": false,
	} {
		if got := IsPublicServer(host); got != want {
			t.Errorf("IsPublicServer(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCorrelationIDsAreXIDs(t *testing.T) {
	for range 200 {
		id, err := newCorrelationID()
		if err != nil {
			t.Fatal(err)
		}
		if !validCorrelationID(id) {
			t.Fatalf("newCorrelationID() = %q, not a valid xid", id)
		}
	}
	// An xid's last character carries one data bit; the other four must be
	// zero, so "1" ends no xid while "0" may.
	for id, want := range map[string]bool{
		"00000000000000000000": true, "0000000000000000000g": true, "00000000000000000001": false,
		"0000000000000000000w": false, "0000000000000000000": false, "000000000000000000000": false,
	} {
		if got := validCorrelationID(id); got != want {
			t.Errorf("validCorrelationID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestResumedSessionStillChecksTheToken(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "right")
	path := filepath.Join(t.TempDir(), "session.json")
	if _, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL, Token: "right", SessionPath: path}); err != nil {
		t.Fatal(err)
	}
	_, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL, Token: "wrong", SessionPath: path})
	if err == nil || !strings.Contains(err.Error(), "ARTEX_OOB_TOKEN") {
		t.Errorf("resuming with a wrong token: err = %v", err)
	}
}

func TestPollFailures(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := c.NewSubdomain()

	srv.PollStatus = http.StatusBadGateway
	_, err = c.Poll(ctx)
	var serr *statusError
	if !errors.As(err, &serr) || serr.status != http.StatusBadGateway || !errors.Is(err, ErrReplyLost) {
		t.Errorf("Poll on a 502: err = %v, want it with the callbacks lost", err)
	}
	if err != nil && strings.Contains(err.Error(), c.secret) {
		t.Errorf("the error carries the secret key the reply echoed: %v", err)
	}
	srv.PollStatus = 0

	srv.BadKey = true
	srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns"})
	if _, err := c.Poll(ctx); !errors.Is(err, ErrReplyLost) || !strings.Contains(err.Error(), "aes_key") {
		t.Errorf("Poll with a wrongly sealed key: err = %v", err)
	}
	srv.BadKey = false

	srv.TLDData = "not read"
	srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns"})
	if got, err := c.Poll(ctx); err != nil || len(got.Items) != 1 {
		t.Errorf("Poll of a reply with tlddata = %+v, %v; want it ignored", got, err)
	}
}

// The server throws away callbacks to a label it does not take for a
// correlation label, so every one minted must pass its check: the last 13
// characters may not hold 0, 2, l or v.
func TestEveryMintedNameIsOneTheServerKeeps(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	const names = 300
	for range names {
		sub, err := c.NewSubdomain()
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(sub[20:], "02lv") {
			t.Fatalf("%q has a character interactsh does not take in its nonce", sub)
		}
		if !srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns"}) {
			t.Fatalf("the server threw away a callback to %q", sub)
		}
	}
	if got, err := c.Poll(ctx); err != nil || len(got.Items) != names || got.Unread != 0 {
		t.Errorf("polled %d callbacks, %d unread, %v; want %d", len(got.Items), got.Unread, err, names)
	}
}

func TestPollKeepsTheRestOfAnOversizedReply(t *testing.T) {
	setPollLimits(t, 4096, 1<<20, 100)
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := c.NewSubdomain()
	host := sub + "." + c.Domain()
	srv.Hit(t, host, oobtest.Interaction{Protocol: "dns"})
	srv.Hit(t, host, oobtest.Interaction{Protocol: "http", RawRequest: "POST / HTTP/1.1\r\n\r\n" + strings.Repeat("A", 1<<20)})
	srv.Hit(t, host, oobtest.Interaction{Protocol: "smtp"})
	got, err := c.Poll(ctx)
	if err != nil || len(got.Items) != 2 || got.Unread != 1 || got.Items[1].Protocol != "smtp" {
		t.Errorf("Poll = %+v, %v; want the dns and smtp callbacks and 1 unread", got, err)
	}
	// One left out counts even when the others cannot be opened.
	srv.BadKey = true
	srv.Hit(t, host, oobtest.Interaction{Protocol: "dns"})
	srv.Hit(t, host, oobtest.Interaction{Protocol: "http", RawRequest: strings.Repeat("A", 1<<20)})
	if got, err := c.Poll(ctx); !errors.Is(err, ErrReplyLost) || got.Unread != 1 {
		t.Errorf("Poll with a wrongly sealed key = %+v, %v; want 1 unread and the rest lost", got, err)
	}
}

func setPollStall(t *testing.T, d time.Duration) {
	t.Helper()
	old := pollStall
	pollStall = d
	t.Cleanup(func() { pollStall = old })
}

func TestPollOfABrokenOffReply(t *testing.T) {
	setPollStall(t, 200*time.Millisecond)
	ctx := context.Background()
	half := func(w http.ResponseWriter, body []byte) {
		_, _ = w.Write(body[:len(body)/2])
		w.(http.Flusher).Flush()
	}
	for name, tc := range map[string]struct {
		reply func(w http.ResponseWriter, r *http.Request, body []byte)
		want  error
	}{
		"never begun": {func(http.ResponseWriter, *http.Request, []byte) { panic(http.ErrAbortHandler) }, io.EOF},
		"no callbacks or key": {func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			_, _ = w.Write([]byte(`{"error":"maintenance"}`))
		}, ErrReplyLost},
		"cut":     {func(w http.ResponseWriter, _ *http.Request, body []byte) { half(w, body); panic(http.ErrAbortHandler) }, io.ErrUnexpectedEOF},
		"stalled": {func(w http.ResponseWriter, r *http.Request, body []byte) { half(w, body); <-r.Context().Done() }, errPollStalled},
		"silent":  {func(_ http.ResponseWriter, r *http.Request, _ []byte) { <-r.Context().Done() }, errPollStalled},
	} {
		t.Run(name, func(t *testing.T) {
			srv := oobtest.New(t, "")
			polls := 0
			srv.Reply = func(w http.ResponseWriter, r *http.Request, body []byte) {
				// Only the first breaks off, so a silent repeat would succeed.
				if polls++; polls == 1 {
					tc.reply(w, r, body)
				}
				_, _ = w.Write(body)
			}
			c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Poll(ctx)
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrReplyLost) || strings.Contains(err.Error(), c.secret) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Only silence ends a poll: the server has dropped what a slow reply is still
// bringing.
func TestPollOfASlowReply(t *testing.T) {
	setPollStall(t, 400*time.Millisecond)
	ctx := context.Background()
	srv := oobtest.New(t, "")
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv.Reply = func(w http.ResponseWriter, _ *http.Request, body []byte) {
		for part := range slices.Chunk(body, len(body)/10) {
			_, _ = w.Write(part)
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond)
		}
	}
	sub, _ := c.NewSubdomain()
	srv.Hit(t, sub+"."+c.Domain(), oobtest.Interaction{Protocol: "dns"})
	if got, err := c.Poll(ctx); err != nil || len(got.Items) != 1 {
		t.Errorf("Poll = %+v, %v; want the callback", got, err)
	}
}

func TestRegistrationLoss(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	cfg := Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: filepath.Join(t.TempDir(), "session.json")}
	start := func() *Client {
		t.Helper()
		c, err := New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := start()
	if err := c.Register(ctx); err != nil || !c.Losses().RegistrationLostAt.IsZero() {
		t.Errorf("registering twice: %v, lost at %v", err, c.Losses().RegistrationLostAt)
	}
	other := start()
	if !other.Losses().RegistrationLostAt.IsZero() {
		t.Error("a normal restart reads as a lost registration")
	}

	srv.Forget()
	if err := c.Register(ctx); err != nil || c.Losses().RegistrationLostAt.IsZero() || !srv.Registered(c.correlationID) {
		t.Fatalf("after the server forgot: %v, lost at %v", err, c.Losses().RegistrationLostAt)
	}
	first := c.Losses().RegistrationLostAt
	if got := other.Losses().RegistrationLostAt; !got.Equal(first) {
		t.Errorf("another serve on the same data directory has it lost at %v, want %v", got, first)
	}
	if c = start(); !c.Losses().RegistrationLostAt.Equal(first) {
		t.Errorf("after a restart it was lost at %v, want %v", c.Losses().RegistrationLostAt, first)
	}
	srv.Forget()
	if c = start(); !c.Losses().RegistrationLostAt.After(first) {
		t.Error("a restart did not notice the server forgot again")
	}
}

// The other losses outlast serve and reach another one on the same data
// directory, as a lost registration does, and each serve adds to them.
func TestLossesAreKept(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	cfg := Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: filepath.Join(t.TempDir(), "session.json")}
	start := func() *Client {
		t.Helper()
		c, err := New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c, other := start(), start()
	if got := start().Losses(); got != (tools.OOBLosses{}) {
		t.Errorf("a new session has losses: %+v", got)
	}
	before := time.Now()
	c.NoteLosses(3, 0)
	unstoredAt := c.Losses().UnstoredAt
	other.NoteLosses(0, 1)
	other.NoteLosses(2, 0)
	for name, client := range map[string]*Client{"the first": c, "the other": other, "a later run": start()} {
		got := client.Losses()
		if got.Unstored != 5 || got.RepliesLost != 1 || !got.UnstoredAt.After(unstoredAt) || got.ReplyLostAt.Before(before) || !got.RegistrationLostAt.IsZero() {
			t.Errorf("%s: %+v; want 5 unstored and 1 reply lost", name, got)
		}
	}
	// Registering again must not forget them.
	srv.Forget()
	if err := other.Register(ctx); err != nil {
		t.Fatal(err)
	}
	if got := start().Losses(); got.Unstored != 5 || got.RepliesLost != 1 || got.RegistrationLostAt.IsZero() {
		t.Errorf("after registering again: %+v", got)
	}
	if fi, err := os.Stat(cfg.SessionPath); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("session file: %v, %v; want it owner-only", fi.Mode(), err)
	}

	mem, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	mem.NoteLosses(1, 1)
	if got := mem.Losses(); got.Unstored != 1 || got.RepliesLost != 1 {
		t.Errorf("without a session file: %+v", got)
	}
}

// Another serve that read the file before a loss was noted, and wrote it after,
// takes the note away. The serve that knows puts it back, whichever loss it is.
func TestLossesSurviveAnOverwrite(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		lose                            func(srv *oobtest.Server, c *Client) error
		registration, unstored, replies int
	}{
		"unstored":     {func(_ *oobtest.Server, c *Client) error { c.NoteLosses(1, 0); c.NoteLosses(2, 0); return nil }, 0, 3, 0},
		"replies":      {func(_ *oobtest.Server, c *Client) error { c.NoteLosses(0, 1); c.NoteLosses(0, 2); return nil }, 0, 0, 3},
		"registration": {func(srv *oobtest.Server, c *Client) error { srv.Forget(); return c.Register(ctx) }, 1, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			srv := oobtest.New(t, "")
			path := filepath.Join(t.TempDir(), "session.json")
			cfg := Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: path}
			c, err := New(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			stale, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.lose(srv, c); err != nil {
				t.Fatal(err)
			}
			want := c.Losses()
			if err := os.WriteFile(path, stale, 0o600); err != nil {
				t.Fatal(err)
			}
			c.Losses()
			later, err := New(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := later.Losses()
			if got.Unstored != tc.unstored || got.RepliesLost != tc.replies || !got.RegistrationLostAt.Equal(want.RegistrationLostAt) ||
				!got.UnstoredAt.Equal(want.UnstoredAt) || !got.ReplyLostAt.Equal(want.ReplyLostAt) {
				t.Errorf("a later run has %+v, want %+v", got, want)
			}
			// Each time belongs to its own loss: one says which tests to repeat.
			if got.RegistrationLostAt.IsZero() != (tc.registration == 0) || got.UnstoredAt.IsZero() != (tc.unstored == 0) || got.ReplyLostAt.IsZero() != (tc.replies == 0) {
				t.Errorf("times of losses that did not happen: %+v", got)
			}

			// A file that holds another session is not this client's to write.
			if err := os.WriteFile(path, []byte(`{"correlation_id":"another"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			c.NoteLosses(1, 0)
			if raw, _ := os.ReadFile(path); string(raw) != `{"correlation_id":"another"}` {
				t.Errorf("overwrote another session: %s", raw)
			}
			if got := c.Losses(); got.Unstored != tc.unstored+1 {
				t.Errorf("then has %+v, want %d unstored", got, tc.unstored+1)
			}
		})
	}
}

// Two serves share one registration, so what one knows of it counts for both,
// and neither writes over what the other noted meanwhile.
func TestServesShareWhatTheyKnow(t *testing.T) {
	ctx := context.Background()
	srv := oobtest.New(t, "")
	cfg := Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: filepath.Join(t.TempDir(), "session.json")}
	start := func() *Client {
		t.Helper()
		c, err := New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c, other := start(), start()
	c.session.Registered = false // as when the server was down at its start
	srv.Forget()
	srv.Registering = func(http.ResponseWriter) { other.NoteLosses(2, 1) }
	if err := c.Register(ctx); err != nil || c.Losses().RegistrationLostAt.IsZero() {
		t.Errorf("Register: %v, losses %+v; want the loss of the other's registration noticed", err, c.Losses())
	}
	srv.Registering = nil
	if got := start().Losses(); got.Unstored != 2 || got.RepliesLost != 1 || got.RegistrationLostAt.IsZero() {
		t.Errorf("a later run has %+v, want both serves' losses", got)
	}
	first := c.Losses().RegistrationLostAt
	other.setDoubt()
	if err := c.Register(ctx); err != nil || !c.Losses().RegistrationLostAt.After(first) {
		t.Errorf("Register: %v, losses %+v; want the other's doubt to count", err, c.Losses())
	}
	lost := c.Losses().RegistrationLostAt
	if err := other.Register(ctx); err != nil || !other.Losses().RegistrationLostAt.Equal(lost) {
		t.Errorf("Register: %v, losses %+v; want a doubt already settled counted once, at %v", err, other.Losses(), lost)
	}
}

// The server may take the registration anew without the client hearing of it.
// The next one then reads "already exists", as if nothing had happened.
func TestRegistrationLossSeenLate(t *testing.T) {
	ctx := context.Background()
	abort := func(http.ResponseWriter) { panic(http.ErrAbortHandler) }
	timeout := func(w http.ResponseWriter) { w.WriteHeader(http.StatusGatewayTimeout) }
	for name, answer := range map[string]func(http.ResponseWriter){
		"the answer never came":        abort,
		"a proxy gave up":              timeout,
		"another client registered it": nil,
	} {
		t.Run(name, func(t *testing.T) {
			var failing atomic.Bool
			srv := oobtest.New(t, "")
			srv.Registering = func(w http.ResponseWriter) {
				if failing.Load() {
					answer(w)
				}
			}
			cfg := Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: filepath.Join(t.TempDir(), "session.json")}
			c, err := New(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			srv.Forget()
			if answer != nil {
				failing.Store(true)
				if err := c.Register(ctx); err == nil {
					t.Fatal("Register returned no error")
				}
				failing.Store(false)
			} else {
				if _, err := c.Poll(ctx); !errors.Is(err, ErrNotRegistered) {
					t.Fatal(err)
				}
				if err := c.register(ctx); err != nil {
					t.Fatal(err)
				}
			}
			// It may be the next run that finds out.
			if c, err = New(ctx, cfg); err != nil || c.Losses().RegistrationLostAt.IsZero() {
				t.Fatalf("New: %v; want the loss noticed", err)
			}
			lost := c.Losses().RegistrationLostAt
			if err := c.Register(ctx); err != nil || !c.Losses().RegistrationLostAt.Equal(lost) {
				t.Errorf("Register: %v, lost at %v; want it counted once, at %v", err, c.Losses().RegistrationLostAt, lost)
			}
		})
	}
}

// ARTEX's own recording proxy is what HTTPS_PROXY usually names, and it would
// store the secret key and the token. ProxyFromEnvironment reads the environment
// once and skips loopback, so the setting itself is checked.
func TestClientIgnoresProxyVariables(t *testing.T) {
	c, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: oobtest.New(t, "").URL})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Transport.(*http.Transport).Proxy != nil {
		t.Error("the client takes a proxy from the environment")
	}
}

func TestErrorBodyHidesACutOffSecret(t *testing.T) {
	c, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: oobtest.New(t, "").URL, Token: "a-rather-long-token-value"})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{c.secret, c.token} {
		for pad := range maxErrorBody + len(secret) {
			got := c.errorBody(strings.NewReader(secret + strings.Repeat(".", pad) + secret + strings.Repeat(".", 600)))
			if strings.Contains(got, secret[:4]) || len(got) > maxErrorBody {
				t.Fatalf("pad %d: %q", pad, got)
			}
		}
	}
	if got := c.errorBody(strings.NewReader(" short ")); got != "short" {
		t.Errorf("a short body = %q", got)
	}
}

func TestFirstRegistrationIsNotALoss(t *testing.T) {
	ctx := context.Background()
	var up atomic.Bool
	srv := oobtest.New(t, "")
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer front.Close()
	cfg := Config{Domain: oobtest.Domain, ServerURL: front.URL, SessionPath: filepath.Join(t.TempDir(), "session.json")}
	c, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New with the server down: %v", err)
	}
	if err := c.Register(ctx); err == nil {
		t.Error("Register with the server down returned no error")
	}
	if c, err = New(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	up.Store(true)
	if err := c.Register(ctx); err != nil || !c.Losses().RegistrationLostAt.IsZero() {
		t.Errorf("the first registration: %v, lost at %v; want none lost", err, c.Losses().RegistrationLostAt)
	}
}

func TestNewRefusesADomainNamesCannotBePutUnder(t *testing.T) {
	srv := oobtest.New(t, "")
	for _, domain := range []string{"", "203.0.113.7", "2001:db8::1", "https://oob.example.com", "oob.example.com/x", "oob..example.com", "-a.example", strings.Repeat("a.", 115) + "test"} {
		_, err := New(context.Background(), Config{ServerURL: srv.URL, Domain: domain})
		if err == nil || !strings.Contains(err.Error(), "ARTEX_OOB_DOMAIN") {
			t.Errorf("Domain %q with the server at %s: err = %v; want one naming ARTEX_OOB_DOMAIN", domain, srv.URL, err)
		}
	}
}

func TestBadServerURLHidesPassword(t *testing.T) {
	for _, raw := range []string{"https://user:hunter2@[::1", "ftp://user:hunter2@oob.example.test"} {
		_, err := New(context.Background(), Config{ServerURL: raw})
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("New(%q): err = %v; want an error without the password", raw, err)
		}
	}
}

func TestUnreadableSessionFileNamesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := New(context.Background(), Config{Domain: oobtest.Domain, ServerURL: oobtest.New(t, "").URL, SessionPath: path})
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v; want one naming %s", err, path)
	}
}

// A doubt that could not be written down must not be taken for settled because
// the file does not have it.
func TestDoubtOutlastsAFailedSave(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory this user cannot write to")
	}
	ctx := context.Background()
	srv := oobtest.New(t, "")
	dir := t.TempDir()
	c, err := New(ctx, Config{Domain: oobtest.Domain, ServerURL: srv.URL, SessionPath: filepath.Join(dir, "session.json")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a directory needs its x bit
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // so that it can be removed
	srv.Forget()
	if _, err := c.Poll(ctx); !errors.Is(err, ErrNotRegistered) {
		t.Fatal(err)
	}
	if err := c.register(ctx); err != nil { // as another client would
		t.Fatal(err)
	}
	if err := c.Register(ctx); err != nil || c.Losses().RegistrationLostAt.IsZero() {
		t.Errorf("Register: %v, losses %+v; want the loss noticed", err, c.Losses())
	}
}
