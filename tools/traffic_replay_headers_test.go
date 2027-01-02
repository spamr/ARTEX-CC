package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestTrafficReplayRepeatsHeaderLines(t *testing.T) {
	var mu sync.Mutex
	var got http.Header
	var hit string
	record := func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got, hit = r.Header.Clone(), r.Host+r.URL.Path
		mu.Unlock()
	}
	target := httptest.NewServer(http.HandlerFunc(record))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(record))
	defer other.Close()
	targetHost, otherHost := hostOfURL(t, target.URL), hostOfURL(t, other.URL)

	tr := startReplayProxy(t)
	repeated := "X-Forwarded-For: 10.0.0.1\nX-Forwarded-For: 10.0.0.2\nCookie: sid=A\nCookie: theme=dark\nAuthorization: Bearer A\nAuthorization: Bearer B\n"
	insertExchange(t, tr, "repeat", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+targetHost+"\n"+repeated)
	insertExchange(t, tr, "host-last-in", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+otherHost+"\nHost: "+targetHost+"\n")
	insertExchange(t, tr, "host-last-out", target.URL+"/a", "GET /a HTTP/1.1\nHost: "+targetHost+"\nHost: "+otherHost+"\n")

	scope := &replayScopeStore{inScope: map[string]bool{targetHost: true}}
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, scope, 1, 1, nil)
	tool, _ := reg.Lookup("traffic_replay")
	type reply struct {
		content string
		isErr   bool
		headers http.Header
		hit     string
	}
	run := func(in string) reply {
		t.Helper()
		mu.Lock()
		got, hit = nil, ""
		mu.Unlock()
		r, err := tool.Run(context.Background(), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return reply{r.Content, r.IsError, got, hit}
	}
	check := func(name string, h http.Header, want ...string) {
		t.Helper()
		if got := h.Values(name); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	res := run(`{"id":"repeat"}`)
	if res.isErr || res.hit != targetHost+"/a" {
		t.Fatalf("as recorded: %q, hit %q", res.content, res.hit)
	}
	check("X-Forwarded-For", res.headers, "10.0.0.1", "10.0.0.2")
	check("Cookie", res.headers, "sid=A", "theme=dark")
	check("Authorization", res.headers, "Bearer A", "Bearer B")

	res = run(`{"id":"repeat","modify_headers":{"x-forwarded-for":""}}`)
	if res.isErr {
		t.Fatalf("remove repeated: %q", res.content)
	}
	check("X-Forwarded-For", res.headers)
	check("Cookie", res.headers, "sid=A", "theme=dark")

	res = run(`{"id":"repeat","modify_headers":{"COOKIE":"sid=B","authorization":"Bearer C"}}`)
	if res.isErr {
		t.Fatalf("replace repeated: %q", res.content)
	}
	check("Cookie", res.headers, "sid=B")
	check("Authorization", res.headers, "Bearer C")
	check("X-Forwarded-For", res.headers, "10.0.0.1", "10.0.0.2")

	res = run(`{"id":"host-last-in"}`)
	if res.isErr || res.hit != targetHost+"/a" {
		t.Errorf("repeated Host ending in scope: %q, hit %q", res.content, res.hit)
	}
	res = run(`{"id":"host-last-out"}`)
	if !res.isErr || !strings.Contains(res.content, "out of scope") || res.hit != "" {
		t.Errorf("repeated Host ending out of scope: %q, hit %q", res.content, res.hit)
	}

	scope.inScope[otherHost] = true
	res = run(`{"id":"repeat","modify_url":"` + other.URL + `/b"}`)
	if res.isErr || res.hit != otherHost+"/b" {
		t.Fatalf("moved: %q, hit %q", res.content, res.hit)
	}
	check("Cookie", res.headers)
	check("Authorization", res.headers)
	check("X-Forwarded-For", res.headers, "10.0.0.1", "10.0.0.2")
	var out struct {
		Dropped []string `json:"dropped_headers"`
	}
	if err := json.Unmarshal([]byte(res.content), &out); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Dropped, []string{"Cookie", "Authorization"}) {
		t.Errorf("dropped_headers = %q, want Cookie and Authorization", out.Dropped)
	}
}
