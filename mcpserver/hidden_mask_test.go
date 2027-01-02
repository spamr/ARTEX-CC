package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type scopeStore struct{ *credStore }

func (scopeStore) IsInScope(_ context.Context, _ int64, target string) (bool, string, string, error) {
	return true, "", target, nil
}

// A stored password is masked also when it has characters that the tools write
// out, beside others of them too.
func TestPasswordsWithHiddenCharactersAreMasked(t *testing.T) {
	passwords := []string{"Horse\u200bBattery7", "\ufeffStaple\u202e", "Correct\\x{41}9", "\x01Trombone\x02", "Paper\ufe0f\ufe0fClip"}
	st := &credStore{}
	for _, p := range passwords {
		st.creds = append(st.creds, tools.Credential{Password: p})
	}
	body := "\u200b" + strings.Join(passwords, "\u200b \u200b") + "\u200b ign\u202eore"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	t.Cleanup(target.Close)
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	go func() { _ = tr.Start() }()
	host := strings.TrimPrefix(target.URL, "http://")
	record := func(request, response string) (id string) {
		if err := tr.RecordExternal(traffic.ExternalExchange{Method: "POST", URL: target.URL, Status: 200, RequestHeaders: map[string]string{"Host": host}, RequestBody: request, ResponseBody: response}); err != nil {
			t.Fatal(err)
		}
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	small := record(body, body)
	const limit = 32 * 1024 // of traffic_get
	cut := record("", strings.Repeat("a", limit-60)+" "+body)
	blob := record("", body+strings.Repeat(" ", 1<<20))
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,truncated) VALUES(?,1,1,'s2c',1,?,?,0,1,?,0)`, small, body, body, []byte(body)); err != nil {
		t.Fatal(err)
	}
	stream, err := tr.RecordRawTCPStream(traffic.RawTCPCapture{Host: "a.test", Port: 21, S2CData: []byte(body), S2CBytes: int64(len(body))}, 0)
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterTrafficTools(reg, tr, scopeStore{st}, 1, 1, nil)
	srv := New(reg, WithEngagement(st, 1, 1), WithMaskCredentials(true))
	run := func(name, args string, whole bool) string {
		t.Helper()
		got, isErr := callTextArgs(t, srv, name, args)
		if isErr {
			t.Fatalf("%s: %s", name, got)
		}
		for _, part := range []string{"Horse", "Battery7", "Staple", "Correct", "Trombone", "Paper", "Clip"} {
			if strings.Contains(got, part) {
				t.Errorf("%s %s shows %s", name, args, part)
			}
		}
		if n := strings.Count(got, "[REDACTED:credential]"); whole && (n < len(passwords) || !strings.Contains(got, `x{E2 80 AE}ore`)) {
			t.Errorf("%s %s: %d masked: %.900s", name, args, n, got)
		}
		return got
	}
	run("traffic_get", fmt.Sprintf(`{"id":%q}`, small), true)
	run("traffic_get", fmt.Sprintf(`{"id":%q}`, stream), true)
	run("traffic_messages", fmt.Sprintf(`{"id":%q}`, small), true)
	run("traffic_get", fmt.Sprintf(`{"id":%q}`, cut), false)
	hash := regexp.MustCompile(`sha256:([0-9a-f]{64})`).FindStringSubmatch(run("traffic_get", fmt.Sprintf(`{"id":%q}`, blob), false))
	if hash == nil {
		t.Fatal("no blob")
	}
	run("traffic_blob", fmt.Sprintf(`{"hash":%q}`, hash[1]), true)
	run("traffic_replay", fmt.Sprintf(`{"id":%q}`, small), true)

	// traffic_diff shows the names of JSON fields, a long one cut.
	field := func(value int) string {
		out := map[string]int{"ign\u202eore": value}
		for _, p := range passwords {
			out[p], out[strings.Repeat("a", 250)+" "+p] = value, value
		}
		b, _ := json.Marshal(out)
		id := record("", string(b))
		// The names of cookies and parameters can hold one too.
		head := fmt.Sprintf("GET / HTTP/1.1\nCookie: %s=%d\n", passwords[0], value)
		if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET req_head=? WHERE id=?`, head, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`UPDATE exchanges SET method=?, url=? WHERE id=?`, passwords[0], fmt.Sprintf("%s/?%s=%d", target.URL, passwords[0], value), id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	run("traffic_diff", fmt.Sprintf(`{"baseline_id":%q,"comparison_id":%q}`, field(1), field(2)), true)
}
