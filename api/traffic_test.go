package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestHandleTrafficDetail_Metadata(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	db := tr.DB()
	if _, err := db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,identity,tag_valid,client_addr)
VALUES('1700001200-0001',1700001200,'api.example.com','GET','/login','http://api.example.com/login',200,'text/html',0,2,'','chat/1',1,'127.0.0.1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body) VALUES('1700001200-0001','GET /login HTTP/1.1','HTTP/1.1 200 OK',?)`, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	h := New(&mockStore{}, tr, 1, 10).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/1700001200-0001", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}
	var got struct {
		ID         string `json:"id"`
		TS         int64  `json:"ts"`
		Host       string `json:"host"`
		Method     string `json:"method"`
		URL        string `json:"url"`
		Status     int    `json:"status"`
		Identity   string `json:"identity"`
		ClientAddr string `json:"client_addr"`
		Request    string `json:"request"`
		Response   string `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	if got.ID != "1700001200-0001" || got.TS != 1700001200 || got.Host != "api.example.com" || got.Method != "GET" ||
		got.URL != "http://api.example.com/login" || got.Status != 200 || got.Identity != "chat/1" || got.ClientAddr != "127.0.0.1" {
		t.Fatalf("metadata = %+v, body %s", got, rec.Body)
	}
	if got.Request == "" || got.Response != "HTTP/1.1 200 OK\nok" || strings.Contains(rec.Body.String(), "response_decoded") {
		t.Fatalf("bodies: %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown exchange = %d %s, want 404", rec.Code, rec.Body)
	}
}

func TestHandleTrafficDetail_DecodesResponse(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("<html>welcome admin</html>"))
	w.Close()
	if err := tr.RecordExternal(traffic.ExternalExchange{
		Method: "GET", URL: "http://api.example.com/home",
		ResponseHeaders: map[string]string{"content-type": "text/html", "content-encoding": "gzip"},
		ResponseBody:    gz.String(),
	}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := tr.Page(t.Context(), traffic.PageQuery{Host: "api.example.com", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("Page: %d rows, err=%v", len(rows), err)
	}
	rec := httptest.NewRecorder()
	New(&mockStore{}, tr, 1, 10).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/"+rows[0].ID, nil))
	var got struct {
		Response        string `json:"response"`
		ResponseDecoded bool   `json:"response_decoded"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	// The order of the headers is not fixed.
	if !strings.HasPrefix(got.Response, "HTTP 200\n") || !strings.Contains(got.Response, "\ncontent-encoding: gzip\n") ||
		!strings.HasSuffix(got.Response, "\n\n<html>welcome admin</html>") || !got.ResponseDecoded {
		t.Fatalf("detail = %+v, want the head and the decoded body", got)
	}
}

func TestHandleTCPStreams(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	valid := true
	big := bytes.Repeat([]byte("<script>\x00\xff"), 40000)
	var ids []string
	for i, c := range []traffic.RawTCPCapture{
		{Host: "db.test", Port: 5432, C2SData: []byte("\x00\x03"), C2SBytes: 2, S2CData: big, S2CBytes: 900000, Truncated: true, Attribution: traffic.Attribution{Identity: "chat/1", TagValid: &valid}},
		{Host: "ssh.test", Port: 22, S2CData: []byte("SSH-2.0"), S2CBytes: 7},
		{Host: "db.test", Port: 6379},
	} {
		c.StartedAt = time.Unix(1700000000+int64(i), 0)
		id, err := tr.RecordRawTCPStream(c, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	store := &mockStore{
		listFindings: []tools.Finding{{ID: 5}},
		listFindingTraff: []tools.TrafficBinding{
			{ID: 1, FindingID: 5, SnapshotID: ids[0], Role: "proof"},
			{ID: 2, FindingID: 5, SnapshotID: "tcp-1700000009000-0009", Role: "supporting"},
		},
	}
	h := New(store, tr, 1, 10).Handler()
	get := func(path string, code int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != code {
			t.Fatalf("%s = %d %s, want %d", path, rec.Code, rec.Body, code)
		}
		return rec
	}

	for query, want := range map[string][]string{
		"":                        {ids[2], ids[1], ids[0]},
		"?size=2&page=1":          {ids[0]},
		"?host=db.test":           {ids[2], ids[0]},
		"?host=db.test&port=22":   nil,
		"?port=22":                {ids[1]},
		"?identity=chat":          {ids[0]},
		"?tag=untagged&port=6379": {ids[2]},
	} {
		var page struct {
			Rows []struct {
				ID      string
				Preview []byte `json:"s2c_preview"`
			}
			Total int
		}
		if err := json.Unmarshal(get("/api/traffic/streams"+query, 200).Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range page.Rows {
			got = append(got, r.ID)
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("streams%s = %v of %d, want %v", query, got, page.Total, want)
		}
	}

	var detail map[string]any
	if err := json.Unmarshal(get("/api/traffic/streams/"+ids[0], 200).Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"host": "db.test", "port": 5432.0, "c2s_bytes": 2.0, "c2s_kept": 2.0, "s2c_bytes": 900000.0, "s2c_kept": 400000.0, "truncated": true, "identity": "chat/1", "s2c_preview": nil} {
		if detail[k] != want {
			t.Errorf("detail %s = %v, want %v", k, detail[k], want)
		}
	}

	data := "/api/traffic/streams/" + ids[0] + "/data?direction="
	rec := get(data+"s2c&offset=399999&limit=5", 200)
	if rec.Body.String() != "\xff" {
		t.Errorf("last byte = %q", rec.Body)
	}
	rec = get(data+"s2c&limit=99999999", 200)
	if !bytes.Equal(rec.Body.Bytes(), big[:maxStreamChunk]) {
		t.Errorf("unbounded read = %d bytes", rec.Body.Len())
	}
	if ct, cd := rec.Header().Get("Content-Type"), rec.Header().Get("Content-Disposition"); ct != "application/octet-stream" || cd != "attachment" {
		t.Errorf("target bytes served as %q, %q", ct, cd)
	}
	get(data+"both", 400)
	get("/api/traffic/streams/tcp-1-0001", 404)
	get("/api/traffic/streams/tcp-1-0001/data?direction=c2s", 404)

	var finding struct {
		Bindings []struct {
			SnapshotID string `json:"snapshot_id"`
			Missing    bool
			Stream     *struct {
				Port      int
				Truncated bool
				Preview   []byte `json:"s2c_preview"`
			} `json:"tcp_stream"`
		} `json:"traffic_bindings"`
	}
	raw := get("/api/findings/5", 200).Body.Bytes()
	if err := json.Unmarshal(raw, &finding); err != nil {
		t.Fatal(err)
	}
	b := finding.Bindings
	if len(b) != 2 || b[0].Missing || b[0].Stream == nil || b[0].Stream.Port != 5432 || !b[0].Stream.Truncated || b[0].Stream.Preview != nil || !b[1].Missing || b[1].Stream != nil {
		t.Errorf("bindings = %s", raw)
	}
}

func TestHandleTraffic_FilterThatCannotBeApplied(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	h := New(&mockStore{}, tr, 1, 10).Handler()
	for query, want := range map[string]string{
		"/api/traffic?body=id":          "body",
		"/api/traffic?body=+++":         "body",
		"/api/traffic?status=4x":        "status",
		"/api/traffic?tag=claimed":      "tag",
		"/api/traffic?resp_min=1k":      "resp_min",
		"/api/traffic?resp_max=-5":      "resp_max",
		"/api/traffic?since=14:05":      "since must be an RFC 3339 time",
		"/api/traffic?sort=size":        "sort",
		"/api/traffic/streams?tag=x":    "tag",
		"/api/traffic/streams?port=ssh": "port",
		"/api/traffic/streams?port=0":   "port",
		"/api/traffic?body=密码箱&status=4XX&tag=Valid&resp_min=0&resp_max=10": "",
		"/api/traffic?until=2026-01-01T12:00:00+02:00":                      "until must be an RFC 3339 time", // the plus sign is not escaped
		"/api/traffic?until=0001-01-01T00:00:00Z":                           "until is the zero time",
		"/api/traffic?since=0001-01-01T00:00:00%2B00:00":                    "since is the zero time",
		"/api/traffic?until=0001-01-01T05:00:00%2B05:00":                    "leaving it out means no limit",
		"/api/traffic?since=0000-12-31T19:00:00-05:00":                      "since is the zero time",
		"/api/traffic?q=id":            "",
		"/api/traffic?sort=resp_len":   "",
		"/api/traffic/streams?port=22": "",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, query, nil))
		code := http.StatusOK
		if want != "" {
			code = http.StatusBadRequest
		}
		if rec.Code != code || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s = %d %s, want %d naming %q", query, rec.Code, rec.Body, code, want)
		}
	}
}

func TestHandleTraffic_Time(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).Unix()
	for i := range 3 {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'a.test','GET','/','http://a.test/',200,'',0,0,'')`, string(rune('a'+i)), noon+int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	h := New(&mockStore{}, tr, 1, 10).Handler()
	for query, want := range map[string]string{
		"since=2026-01-01T12:00:01Z":                                   "cb",
		"until=2026-01-01T12:00:01.000Z":                               "a",
		"since=2026-01-01T14:00:01%2B02:00&until=2026-01-01T12:00:02Z": "b",
		"since=&until=": "cba",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic?"+query, nil))
		var page struct {
			Rows  []struct{ ID string }
			Total int
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		var got string
		for _, r := range page.Rows {
			got += r.ID
		}
		if got != want || page.Total != len(want) {
			t.Errorf("%s = %q of %d, want %q", query, got, page.Total, want)
		}
	}
}

func TestHandleTraffic_LongSearch(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	h := New(&mockStore{}, tr, 1, 10).Handler()
	for _, name := range []string{"q", "body", "path", "host", "identity"} {
		for size, want := range map[int]int{10000: http.StatusOK, 10001: http.StatusBadRequest} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic?"+name+"="+strings.Repeat("a", size), nil))
			if rec.Code != want || (want != http.StatusOK && !strings.Contains(rec.Body.String(), "at most 10000")) {
				t.Errorf("%s of %d characters = %d %s, want %d", name, size, rec.Code, rec.Body, want)
			}
		}
	}
}
