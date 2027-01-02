package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

type anonymousOut struct {
	ExchangeID string   `json:"exchange_id"`
	Removed    []string `json:"credentials_removed"`
	Sent       []string `json:"sent_as_recorded"`
	Note       string   `json:"credentials_note"`
	Warning    string   `json:"warning"`
	Dropped    []string `json:"dropped_headers"`
}

func TestTrafficReplayAnonymous(t *testing.T) {
	type captured struct {
		method, path string
		header       http.Header
	}
	var mu sync.Mutex
	var got captured
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = captured{r.Method, r.URL.RequestURI(), r.Header.Clone()}
		mu.Unlock()
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = captured{r.Method, r.URL.RequestURI(), r.Header.Clone()}
		mu.Unlock()
	}))
	defer other.Close()
	host, otherHost := hostOfURL(t, target.URL), hostOfURL(t, other.URL)
	tr := startReplayProxy(t)
	add := func(id, path, headers string) {
		t.Helper()
		insertExchange(t, tr, id, target.URL+path, "GET "+path+" HTTP/1.1\nHost: "+host+"\n"+headers)
	}
	add("alice", "/one?ticket=secretA&sessid=secretA&page=2",
		"Cookie: sid=secretA; theme=dark\nCookie: _ga=GA1.2.123\nAuthorization: Bearer secretA\napikey: app-key\nX-CSRF-Token: secretA\nX-User-Id: 1\nX-Sessid: secretA\nReferer: http://app.test/?token=secretA\nAccept: text/json\nSec-Fetch-Mode: navigate\nUser-Agent: repro\nProxy-Authorization: Basic secretA\n")
	add("tracking", "/tracking", "Cookie: _ga=GA1.2.123\nUser-Agent: repro\n")
	add("connect", "/connect", "Cookie: connect.sid=abc123\n")
	add("unknown-cookie", "/unknown-cookie", "Cookie: acme=xyz\n")
	add("bare", "/bare", "Accept: text/json\n")
	add("csrf", "/csrf", "Cookie: csrftoken=abc; sid=\nX-CSRF-Token: abc\nAuthorization: Bearer undefined\n")
	add("custom", "/custom", "Cookie: sid=secretA\napikey: app-key\nX-User-Id: 1\n")
	add("moved", "/move?keep=1&gone=1", "Cookie: sid=secretA\nAuthorization: Bearer secretA\nProxy-Authorization: Basic secretA\nX-User-Id: 1\n")
	add("space-cookie", "/space-cookie", "Cookie:  sid =1 ;; \n")
	add("named-cookie", "/named-cookie", "Cookie: =orphan; sid=1\n")
	add("header-only", "/header-only", "Authorization: Bearer secretA\n")
	add("custom-cookie", "/custom-cookie", "Cookie: sid=secretA\nAuthorization: Bearer secretA\n")
	add("query-noname", "/query-noname?SECRETVALUE", "Cookie: sid=secretA\n")
	add("cookie-noname", "/cookie-noname", "Cookie: SECRETVALUE\n")
	add("cookie-b64", "/cookie-b64", "Cookie: QUJDRA==\n")
	add("query-semicolon", "/query-semicolon?a=1;ticket=S", "Cookie: sid=secretA\n")
	add("query-escape", "/query-escape?ticket=%zz", "Cookie: sid=secretA\n")
	add("changed-value", "/changed-value?id=1", "Cookie: sid=secretA\n")
	add("header-and-ga", "/header-and-ga", "Authorization: Bearer SECRETHEADER\nCookie: _ga=GA1.2.123\n")
	add("empty-sid-ga", "/empty-sid-ga", "Cookie: sid=; _ga=GA1.2.123\n")
	add("override-apikey", "/override-apikey", "apikey: app-key\nCookie: _ga=GA1.2.123\n")
	add("override-cookie", "/override-cookie", "Cookie: sid=secretA\nX-CSRF-Token: secretA\n")
	add("consent", "/consent", "Cookie: _ga=GA1.2.123; CookieConsent=yes\n")
	add("hop", "/hop", "Connection: close, X-Hop\nX-Hop: hop\nX-User-Id: 7\nCookie: sid=secretA\n")
	add("duplicate-cookie", "/duplicate-cookie", "Cookie: sid=1; sid=2\n")
	add("empty-auth", "/empty-auth", "Authorization: Bearer secretA\nCookie: _ga=GA1.2.123\n")
	add("empty-cookie", "/empty-cookie", "Cookie: sid=secretA; _ga=GA1.2.123\n")
	add("replace-cookie", "/replace-cookie", "Cookie: sid=secretA\n")
	scope := map[string]bool{host: true, otherHost: true}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: scope}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	run := func(in string) (Result, anonymousOut, captured, bool) {
		t.Helper()
		mu.Lock()
		got = captured{}
		mu.Unlock()
		r, err := tool.Run(context.Background(), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		c := got
		mu.Unlock()
		var out anonymousOut
		if !r.IsError {
			if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
				t.Fatal(r.Content)
			}
		}
		if strings.Contains(r.Content, "secretA") || strings.Contains(r.Content, "abc123") || strings.Contains(r.Content, "xyz") ||
			strings.Contains(r.Content, "SECRETVALUE") || strings.Contains(r.Content, "QUJDRA") || strings.Contains(r.Content, "SECRETHEADER") {
			t.Errorf("%s: result shows a value: %s", in, r.Content)
		}
		return r, out, c, c.method != ""
	}

	r, out, c, sent := run(`{"id":"alice","anonymous":true}`)
	if r.IsError || !sent || c.path != "/one?ticket=secretA&sessid=secretA&page=2" || c.header.Get("Cookie") != "" ||
		c.header.Get("Authorization") != "" || c.header.Get("Apikey") != "" || c.header.Get("X-Csrf-Token") != "" ||
		c.header.Get("X-User-Id") != "1" || c.header.Get("X-Sessid") != "secretA" || c.header.Get("Referer") == "" ||
		!slices.Equal(out.Removed, []string{"Apikey", "Authorization", "Cookie _ga", "Cookie sid", "Cookie theme", "X-Csrf-Token"}) ||
		!slices.Equal(out.Sent, []string{"header Referer", "header X-Sessid", "header X-User-Id", "query parameter page", "query parameter sessid", "query parameter ticket"}) ||
		out.Warning != "" || out.Note == "" || !strings.Contains(out.Note, "removed header") || !strings.Contains(out.Note, "address or the body") ||
		!strings.Contains(out.Note, "whole Cookie header") || !strings.Contains(out.Note, "Accept, User-Agent and Content-Type") || !strings.Contains(out.Note, "application's own login") {
		t.Errorf("alice: %s, target %+v", r.Content, c)
	}
	for _, tc := range []struct {
		id, path, warning string
		removed, sent     []string
	}{
		{"tracking", "/tracking", "nothing in credentials_removed is known as a login", []string{"Cookie _ga"}, nil},
		{"connect", "/connect", "", []string{"Cookie connect.sid"}, nil},
		{"unknown-cookie", "/unknown-cookie", "nothing in credentials_removed is known as a login", []string{"Cookie acme"}, nil},
		{"space-cookie", "/space-cookie", "", []string{"Cookie sid"}, nil},
		{"named-cookie", "/named-cookie", "", []string{"Cookie (without a name)", "Cookie sid"}, nil},
		{"header-only", "/header-only", "", []string{"Authorization"}, nil},
		{"cookie-noname", "/cookie-noname", "nothing in credentials_removed is known as a login", []string{"Cookie (without a name)"}, nil},
		{"cookie-b64", "/cookie-b64", "nothing in credentials_removed is known as a login", []string{"Cookie (without a name)"}, nil},
		{"query-noname", "/query-noname?SECRETVALUE", "", []string{"Cookie sid"}, []string{"query parameter (without a name)"}},
		{"query-semicolon", "/query-semicolon?a=1;ticket=S", "", []string{"Cookie sid"}, []string{"query parameter a"}},
		{"query-escape", "/query-escape?ticket=%zz", "", []string{"Cookie sid"}, []string{"query parameter ticket"}},
		{"header-and-ga", "/header-and-ga", "", []string{"Authorization", "Cookie _ga"}, nil},
		{"empty-sid-ga", "/empty-sid-ga", "nothing in credentials_removed is known as a login", []string{"Cookie _ga", "Cookie sid"}, nil},
		{"consent", "/consent", "nothing in credentials_removed is known as a login", []string{"Cookie CookieConsent", "Cookie _ga"}, nil},
		{"duplicate-cookie", "/duplicate-cookie", "", []string{"Cookie sid"}, nil},
	} {
		r, out, c, sent := run(`{"id":"` + tc.id + `","anonymous":true}`)
		if r.IsError || !sent || c.path != tc.path || c.header.Get("Cookie") != "" || !slices.Equal(out.Removed, tc.removed) ||
			!slices.Equal(out.Sent, tc.sent) || (out.Warning != "") != (tc.warning != "") || (tc.warning != "" && !strings.Contains(out.Warning, tc.warning)) ||
			strings.Contains(r.Content, `"warning"`) != (tc.warning != "") {
			t.Errorf("%s: %s, target %+v", tc.id, r.Content, c)
		}
	}
	for _, id := range []string{"bare", "csrf"} {
		if r, _, _, sent := run(`{"id":"` + id + `","anonymous":true}`); !r.IsError || !strings.Contains(r.Content, "anonymous has no login to leave out") || sent {
			t.Errorf("%s: %v %s, sent %v", id, r.IsError, r.Content, sent)
		}
	}
	r, out, c, sent = run(`{"id":"custom","anonymous":true,"modify_headers":{"apikey":"app-key","X-User-Id":""}}`)
	if r.IsError || !sent || c.header.Get("Apikey") != "app-key" || c.header.Get("X-User-Id") != "" || !slices.Equal(out.Removed, []string{"Cookie sid"}) || slices.Contains(out.Sent, "header Apikey") || slices.Contains(out.Sent, "header X-User-Id") {
		t.Errorf("custom: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"custom-cookie","anonymous":true,"modify_headers":{"Cookie":"sid=other"}}`)
	if r.IsError || !sent || c.header.Get("Cookie") != "sid=other" || c.header.Get("Authorization") != "" ||
		!slices.Equal(out.Removed, []string{"Authorization"}) || out.Sent != nil || out.Warning != "" {
		t.Errorf("custom-cookie: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"moved","anonymous":true,"modify_url":"` + other.URL + `/b?keep=1&extra=2"}`)
	if r.IsError || !sent || c.path != "/b?keep=1&extra=2" || c.header.Get("Cookie") != "" || c.header.Get("Authorization") != "" || c.header.Get("Proxy-Authorization") != "" ||
		!slices.Equal(out.Removed, []string{"Authorization", "Cookie sid"}) || !slices.Equal(out.Dropped, []string{"Proxy-Authorization"}) ||
		!slices.Equal(out.Sent, []string{"header X-User-Id", "query parameter keep"}) {
		t.Errorf("moved: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"changed-value","anonymous":true,"modify_url":"` + other.URL + `/changed-value?id=9"}`)
	if r.IsError || !sent || c.path != "/changed-value?id=9" || !slices.Equal(out.Removed, []string{"Cookie sid"}) || out.Sent != nil {
		t.Errorf("changed-value: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"override-apikey","anonymous":true,"modify_headers":{"apikey":"app-key"}}`)
	if r.IsError || !sent || c.header.Get("Apikey") != "app-key" || !slices.Equal(out.Removed, []string{"Cookie _ga"}) ||
		!strings.Contains(out.Warning, "nothing in credentials_removed is known as a login") {
		t.Errorf("override-apikey: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"override-cookie","anonymous":true,"modify_headers":{"Cookie":"sid=other"}}`)
	if r.IsError || !sent || c.header.Get("Cookie") != "sid=other" || c.header.Get("X-Csrf-Token") != "" ||
		!slices.Equal(out.Removed, []string{"X-Csrf-Token"}) || !strings.Contains(out.Warning, "nothing in credentials_removed is known as a login") {
		t.Errorf("override-cookie: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"hop","anonymous":true}`)
	if r.IsError || !sent || c.header.Get("X-Hop") != "" || c.header.Get("X-User-Id") != "7" ||
		!slices.Equal(out.Removed, []string{"Cookie sid"}) || !slices.Equal(out.Sent, []string{"header X-User-Id"}) {
		t.Errorf("hop: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"empty-auth","anonymous":true,"modify_headers":{"Authorization":""}}`)
	if r.IsError || !sent || c.header.Get("Authorization") != "" || c.header.Get("Cookie") != "" ||
		!slices.Equal(out.Removed, []string{"Authorization", "Cookie _ga"}) || out.Warning != "" {
		t.Errorf("empty-auth: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"empty-cookie","anonymous":true,"modify_headers":{"Cookie":""}}`)
	if r.IsError || !sent || c.header.Get("Cookie") != "" ||
		!slices.Equal(out.Removed, []string{"Cookie _ga", "Cookie sid"}) || out.Warning != "" {
		t.Errorf("empty-cookie: %s, target %+v", r.Content, c)
	}
	r, out, c, sent = run(`{"id":"replace-cookie","anonymous":true,"modify_headers":{"Cookie":"lang=en"}}`)
	if r.IsError || !sent || c.header.Get("Cookie") != "lang=en" || len(out.Removed) != 0 ||
		!strings.Contains(out.Warning, "nothing in credentials_removed is known as a login; unless modify_headers replaced it, the recorded request may have had none") {
		t.Errorf("replace-cookie: %s, target %+v", r.Content, c)
	}
	// Without anonymous nothing changes.
	r, out, c, sent = run(`{"id":"alice"}`)
	if r.IsError || !sent || c.header.Get("Cookie") == "" || c.header.Get("Authorization") != "Bearer secretA" || len(out.Removed) != 0 || out.Note != "" {
		t.Errorf("as recorded: %s, target %+v", r.Content, c)
	}
}

func TestTrafficReplayAnonymousWithDiff(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if r.URL.Path == "/checked" && (err != nil || c.Value != "alice-secret") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "denied")
			return
		}
		_, _ = io.WriteString(w, `{"owner":"alice"}`)
	}))
	defer target.Close()
	host := hostOfURL(t, target.URL)
	tr := startReplayProxy(t)
	for _, path := range []string{"/open", "/checked"} {
		insertExchange(t, tr, path, target.URL+path, "GET "+path+" HTTP/1.1\nHost: "+host+"\nCookie: sid=alice-secret\n")
	}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, &replayScopeStore{inScope: map[string]bool{host: true}}, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	replay := func(in string) string {
		t.Helper()
		r, err := tool.Run(context.Background(), json.RawMessage(in))
		var out anonymousOut
		if err != nil || r.IsError || json.Unmarshal([]byte(r.Content), &out) != nil || out.ExchangeID == "" {
			t.Fatalf("%s: %v %s", in, err, r.Content)
		}
		return out.ExchangeID
	}
	for _, c := range []struct {
		path, bodies, credentials string
		status                    int
	}{
		{"/open", "identical", "only_in_baseline", 200},
		{"/checked", "different", "only_in_baseline", 401},
	} {
		out, raw := runDiff(t, reg, replay(`{"id":"`+c.path+`"}`), replay(`{"id":"`+c.path+`","anonymous":true}`))
		if out.Requests != "same_except_credentials" || out.Credentials != c.credentials || out.Bodies != c.bodies || out.Comparison.Status != c.status || strings.Contains(raw, "alice-secret") {
			t.Errorf("%s: %s", c.path, raw)
		}
	}
}
