package store

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestToolsRefuseZonedAddress(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "zoned-address")
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "client.example", "", "manual"); err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	port := target.URL[strings.LastIndex(target.URL, ":")+1:]
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tr.Start() //nolint:errcheck // ends with Close
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-1',1,'t','GET','/x','http://www.client.example/x',200,'text/plain',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec("INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES('ex-1',?,?)",
		"GET http://www.client.example/x HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, _ := json.Marshal(in)
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	zoned := (&url.URL{Scheme: "http", Host: "[::ffff:127.0.0.1%.client.example]:" + port, Path: "/x"}).String()
	for _, target := range []string{zoned, "::ffff:127.0.0.1%.client.example", "[2001:db8::9%x.client.example]:443", "203.0.113.9%.client.example"} {
		if r := run("check_scope", map[string]any{"target": target}); !strings.Contains(r.Content, `"in_scope":false`) && !strings.Contains(r.Content, `"in_scope": false`) {
			t.Errorf("check_scope %s = %s, want out of scope", target, r.Content)
		}
	}
	replay := map[string]any{"id": "ex-1", "modify_url": zoned}
	if r := run("traffic_replay", replay); !r.IsError || !strings.Contains(r.Content, "replay blocked: target is out of scope") {
		t.Errorf("traffic_replay out of scope = %s, want it blocked", r.Content)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the out-of-scope target got %d requests", n)
	}

	if _, err := s.AddTaskScope(ctx, taskID, "ip", "127.0.0.1", "", "manual"); err != nil {
		t.Fatal(err)
	}
	if r := run("traffic_replay", replay); !r.IsError || hits.Load() != 0 {
		t.Errorf("traffic_replay to a zoned address an IP rule names = %s, %d requests, want it blocked", r.Content, hits.Load())
	}
	replay["modify_url"] = "http://[::ffff:127.0.0.1]:" + port + "/x"
	if r := run("traffic_replay", replay); r.IsError || hits.Load() != 1 {
		t.Errorf("traffic_replay to the address without a zone = %s, %d requests, want 1", r.Content, hits.Load())
	}
	check := func(task int64, target string) bool {
		t.Helper()
		in, reason, _, err := s.IsInScope(ctx, task, target)
		if err != nil || reason == "could not parse target" {
			t.Fatalf("%s: %s %v", target, reason, err)
		}
		return in
	}
	open, _ := testEngagement(t, s, "zoned-address-open")
	for _, target := range []string{
		"::ffff:127.0.0.1%lo",
		"::ffff:127.0.0.1%30",
		"::ffff:127.0.0.1%1/104",
		"::ffff:127.0.0.1%1,203.0.113.9",
		"::ffff:127.0.0.1%1-::ffff:127.0.0.9",
		"::ffff:127.0.0.1%1 203.0.113.9",
		"http://[::ffff:127.0.0.1%251,203.0.113.9]/",
		"http://[::ffff:127.0.0.1%25br-1a2b3c]/",
		"::ffff:127.0.0.1%1-127.0.0.9",
	} {
		if check(taskID, target) {
			t.Errorf("%s is in scope", target)
		}
		if !check(open, target) {
			t.Errorf("%s is out of scope of an engagement without scope rules", target)
		}
	}
}
