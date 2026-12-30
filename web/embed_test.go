package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestScriptPolicy(t *testing.T) {
	index := `<head><script>
  a()
</script><script type="module" src="/assets/index.js"></script></head>`
	want := "script-src 'self' 'sha256-XrdTP8w9c7chErqwKZtQigpcknxM1M8OQbe/Sw5+Yls='"
	if got := scriptPolicy([]byte(index)); got != want {
		t.Errorf("policy = %s, want %s", got, want)
	}
	if got := scriptPolicy([]byte("placeholder")); got != "script-src 'self'" {
		t.Errorf("policy without an inline script = %s", got)
	}
}

func TestHandlerKeepsServerPolicy(t *testing.T) {
	h := Handler()
	for _, path := range []string{"/", "/settings"} {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		got := rec.Header().Values("Content-Security-Policy")
		if len(got) != 2 || got[0] != "frame-ancestors 'none'" || got[1] != h.(*spaHandler).scriptPolicy {
			t.Errorf("%s: policies = %q", path, got)
		}
	}
}
