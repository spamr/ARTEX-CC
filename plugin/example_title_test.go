package plugin

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func probePage(t *testing.T, page []byte) (tools.Result, *graphStore, time.Duration) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "title-test/1.0")
		_, _ = w.Write(page)
	}))
	defer srv.Close()
	cfg := PluginConfig{
		Engagement: Engagement{ID: 1, ExplorationID: 1, Name: "title"},
		InScope:    []tools.ScopeRule{{Kind: "ip", Value: "127.0.0.1/32"}},
	}
	start := time.Now()
	result, store := runExamplePlugin(t, cfg, `{"urls":["`+srv.URL+`/"]}`)
	return result, store, time.Since(start)
}

func TestExamplePlugin_TitleSearchStopsAt64KiB(t *testing.T) {
	const limit = 64 * 1024
	title := []byte("<title>T</title>")
	exact := append(bytes.Repeat([]byte("a"), limit-len(title)), title...)
	over := append(bytes.Repeat([]byte("a"), limit-len(title)+1), title...)
	manyOpen := bytes.Repeat([]byte("<title>"), limit/7+1)[:limit]
	if len(exact) != limit {
		t.Fatalf("exact case length = %d, want %d", len(exact), limit)
	}
	if len(over) != limit+1 {
		t.Fatalf("over case length = %d, want %d", len(over), limit+1)
	}
	cases := []struct {
		name string
		page []byte
		want string
	}{
		{"title within limit", []byte("<html><head><title>Early</title></head></html>"), "Early"},
		{"closing tag ends at 64 KiB", exact, "T"},
		{"closing tag one byte past 64 KiB", over, ""},
		{"closing tag after many open titles past 64 KiB", append(append([]byte{}, manyOpen...), []byte("<title>late</title>")...), ""},
		{"opening tag after 64 KiB", append(bytes.Repeat([]byte("a"), limit), []byte("<title>late</title>")...), ""},
		{"uppercase tags", []byte("<HTML><TITLE>Upper</tItLe></HTML>"), "Upper"},
		{"attributes and spaces", []byte(`<title data-x="1">  A &amp; B  </title>`), "A &amp; B"},
		{"closing tag before opening", []byte("</title><title>after</title>"), "after"},
		{"empty title", []byte("<title></title>"), ""},
		{"first of two titles", []byte("<title>one</title><title>two</title>"), "one"},
		{"second opening inside first title", []byte("<title>one <title>two</title>"), "one <title>two"},
		{"greater-than before title", []byte("a > b <title>after</title>"), "after"},
		{"utf-8 title", []byte("<title>Café — 日本語</title>"), "Café — 日本語"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, store, _ := probePage(t, tc.page)
			if result.IsError {
				t.Fatalf("unexpected error result: %s", result.Content)
			}
			if len(store.assets) != 1 {
				t.Fatalf("assets = %+v, want 1", store.assets)
			}
			if got := store.assets[0].PageTitle; got != tc.want {
				t.Errorf("page title = %q, want %q", got, tc.want)
			}
			if tc.want != "" && !strings.Contains(result.Content, "["+tc.want+"]") {
				t.Errorf("content missing [%s]:\n%s", tc.want, result.Content)
			}
			if !strings.Contains(result.Content, fmt.Sprintf("[%d]", len(tc.page))) {
				t.Errorf("content does not report the full %d-byte body:\n%s", len(tc.page), result.Content)
			}
		})
	}
}

func TestExamplePlugin_ManyOpenTitlesWithoutClosingTagStayFast(t *testing.T) {
	// The old pattern took about 30 seconds for this page, so the limit can be
	// loose enough for a busy machine.
	const size = 256 * 1024
	const limit = 10 * time.Second
	page := bytes.Repeat([]byte("<title>"), size/7+1)[:size]
	result, store, elapsed := probePage(t, page)
	if result.IsError {
		t.Fatalf("unexpected error result: %s", result.Content)
	}
	if len(store.assets) != 1 || store.assets[0].PageTitle != "" {
		t.Errorf("assets = %+v, want one with no title", store.assets)
	}
	if elapsed > limit {
		t.Errorf("probing a %d-byte page of unclosed <title tags took %s, want under %s", size, elapsed, limit)
	}
}
