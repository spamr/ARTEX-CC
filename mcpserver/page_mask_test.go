package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// No page of a longer text shows a part of a stored password, wherever it
// starts and ends: what a page shows also stands in the masked whole.
func TestPagesMaskPasswordsAtTheirEdges(t *testing.T) {
	const password, other = `Tr0ub4dor/&"Hörse`, "&\"Hörse-Battery"
	const marker = "[REDACTED:credential]"
	quoted, _ := json.Marshal(password)
	text := "..: " + password + " :.. " + string(quoted) + " , _" + password + "- " + password[:strings.Index(password, "&")] + other + " ;"
	pad := strings.Repeat(".", 300)
	text = pad + text + pad

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	body := text + strings.Repeat(" ", 300<<10)
	if err := tr.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "http://a.test/", ResponseBody: body}); err != nil {
		t.Fatal(err)
	}
	var hash string
	if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	stream, err := tr.RecordRawTCPStream(traffic.RawTCPCapture{Host: "a.test", Port: 21, S2CData: []byte(text), S2CBytes: int64(len(text))}, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := &credStore{creds: []tools.Credential{{Password: password}, {Password: other}}}
	reg := tools.NewRegistry()
	tools.RegisterTrafficTools(reg, tr, st, 1, 1, nil)
	srv := New(reg, WithEngagement(st, 1, 1), WithMaskCredentials(true))

	e, err := srv.credentialMasker(t.Context(), []int64{1}, "")
	if err != nil {
		t.Fatal(err)
	}
	whole := strings.Split(maskText(e, text), marker)
	// The one after _ is not a whole token, so masking leaves it.
	if len(whole) < 4 || strings.Count(strings.Join(whole, ""), "Tr0ub4dor") != 1 {
		t.Fatalf("masked whole = %q", whole)
	}
	blob := func(offset, limit int) string {
		got, isErr := callTextArgs(t, srv, "traffic_blob", fmt.Sprintf(`{"hash":%q,"offset":%d,"limit":%d}`, hash, offset, limit))
		var out struct{ Data string }
		if err := json.Unmarshal([]byte(got), &out); err != nil || isErr {
			t.Fatalf("traffic_blob: %v, %s", err, got)
		}
		return out.Data
	}
	tcp := func(offset, limit int) string {
		got, isErr := callTextArgs(t, srv, "traffic_get", fmt.Sprintf(`{"id":%q,"direction":"s2c","offset":%d,"limit":%d}`, stream, offset, limit))
		_, got, _ = strings.Cut(got, "--- SERVER TO CLIENT ---\n")
		got, _, ok := strings.Cut(got, "\n[[END_TARGET_DATA")
		if isErr || !ok {
			t.Fatalf("traffic_get: %s", got)
		}
		return got
	}
	for name, read := range map[string]func(offset, limit int) string{"traffic_blob": blob, "traffic_get": tcp} {
		edges := 0
		for offset := len(pad); offset < len(text)-len(pad); offset++ {
			for _, limit := range []int{1, 3, 20, 200} {
				got := read(offset, limit)
				if strings.HasPrefix(got, marker) || strings.HasSuffix(got, marker) {
					edges++
				}
				for _, part := range strings.Split(got, marker) {
					part = strings.Trim(part, "�") // half a character at an edge
					part = strings.NewReplacer(`\x{C3}`, "", `\x{B6}`, "").Replace(part)
					shown := false
					for _, w := range whole {
						shown = shown || strings.Contains(w, part)
					}
					if !shown {
						t.Fatalf("%s at %d, %d bytes, shows %q: %q", name, offset, limit, part, got)
					}
				}
			}
		}
		if edges < 100 {
			t.Errorf("%s: only %d pages with a password at an edge", name, edges)
		}
	}

	st.err = errors.New("db down")
	if got, isErr := callTextArgs(t, srv, "traffic_blob", fmt.Sprintf(`{"hash":%q}`, hash)); !isErr || strings.Contains(got, "Tr0ub") {
		t.Errorf("without the passwords: %q (error %v)", got, isErr)
	}
}
