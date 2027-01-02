package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestNULByteIsStoredVisibly(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "nul-byte")
	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, taskID, expID)
	run := func(name string, in map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil || r.IsError {
			t.Errorf("%s: %v %s", name, err, r.Content)
		}
		return r.Content
	}
	stored := func(query, want string) {
		t.Helper()
		var got string
		if err := s.QueryRowContext(ctx, query, taskID).Scan(&got); err != nil {
			t.Errorf("%s: %v", query, err)
		} else if got != want {
			t.Errorf("%s: got %q, want %q", query, got, want)
		}
	}
	const node = ` FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id WHERE t.id = $1 AND n.kind = `

	run("record_fact", map[string]any{"facts": []map[string]any{{"summary": "lfi", "evidence": "GET /get?file=passwd\x00.png and C:\\u0000"}}})
	stored(`SELECT payload->>'evidence'`+node+`'fact' AND payload ? 'evidence'`, `GET /get?file=passwd\x00.png and C:\u0000`)

	for range 2 {
		run("add_intent", map[string]any{"intents": []map[string]any{{"summary": "try a\x00b", "priority": 5}}})
	}
	stored(`SELECT string_agg(payload->>'summary', '|')`+node+`'intent'`, `try a\x00b`)
	var intent int64
	if err := s.QueryRowContext(ctx, `SELECT n.id`+node+`'intent'`, taskID).Scan(&intent); err != nil {
		t.Fatal(err)
	}
	run("complete_intent", map[string]any{"node_id": intent, "result": "b\x00c works", "owner": "tester"})
	stored(`SELECT payload->>'result'`+node+`'intent'`, `b\x00c works`)

	host, err := s.InsertAsset(ctx, taskID, tools.AssetInput{Type: AssetIP, IP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	finding := map[string]any{"asset_ids": []int64{host}, "vulnclass": "file-upload", "severity": "high", "name": "n\x00", "summary": "shell.php\x00.jpg runs",
		"evidence": "filename=\"shell.php\x00.jpg\"", "method": "POST", "path": "/up/shell.php\x00.jpg", "parameter": "f\x00"}
	run("report_finding", finding)
	stored(`SELECT concat_ws('|', name, summary, evidence, path, parameter) FROM findings WHERE task_id = $1`,
		`n\x00|shell.php\x00.jpg runs|filename="shell.php\x00.jpg"|/up/shell.php\x00.jpg|f\x00`)
	stored(`SELECT payload->>'summary'`+node+`'finding'`, `shell.php\x00.jpg runs`)
	finding["path"] = `/up/shell.php\x00.jpg`
	finding["parameter"] = `f\x00`
	if out := run("report_finding", finding); !strings.Contains(out, "duplicate_of") {
		t.Errorf("the finding reported with the visible form is not a duplicate: %s", out)
	}

	run("record_coverage", map[string]any{"surface": "/get?file=\x00", "risk_area": "lfi", "outcome": "no_issue_found", "evidence": "a\x00b"})
	stored(`SELECT surface || evidence FROM coverage_ledger WHERE task_id = $1`, `/get?file=\x00a\x00b`)

	run("log_activity", map[string]any{"action": "note", "summary": "sent \x00"})
	stored(`SELECT a.summary FROM activity a JOIN tasks t USING (exploration_id) WHERE t.id = $1 AND a.summary LIKE 'sent%'`, `sent \x00`)

	line, _ := json.Marshal(map[string]any{"url": "http://portal.example/", "host": "portal.example", "port": "80", "status_code": 200, "title": "Log\x00in", "tech": []string{"PHP\x00"}})
	run("ingest_scanner_output", map[string]any{"scanner": "httpx", "output": string(line)})
	stored(`SELECT extra->>'page_title' || technologies[1] FROM assets WHERE task_id = $1 AND url LIKE '%portal%'`, `Log\x00inPHP\x00`)
	run("insert_assets", map[string]any{"assets": []map[string]any{{"type": "endpoint", "url": "http://portal.example/a\x00.png", "method": "GET"}}})
	stored(`SELECT url FROM assets WHERE task_id = $1 AND type = 'endpoint'`, `http://portal.example/a\x00.png`)
}

func TestBindFactMatchesNULByte(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "nul-byte-bind")
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-1',1,'t','GET','/','http://t/',200,'text/plain',0,64,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body) VALUES('ex-1',?,?,?)`,
		"GET / HTTP/1.1\r\nHost: t\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", []byte("opened passwd\x00.png\x00\x00\x00\x00 for you \x00 admin users found")); err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	tools.RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), s, taskID, expID, tools.ExecConfig{}, nil)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		tool, _ := reg.Lookup(name)
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	capture := func(command string) string {
		t.Helper()
		r := run("capture_command_output", map[string]any{"command": command})
		var c struct {
			EvidenceID string `json:"evidence_id"`
		}
		if err := json.Unmarshal([]byte(r.Content), &c); err != nil || c.EvidenceID == "" {
			t.Fatalf("capture_command_output: %v %s", err, r.Content)
		}
		return c.EvidenceID
	}
	computed := capture(`expr 31415926 \* 27182818 | tr '\n' '\0'; expr 271828 \* 314159`)
	echoed := capture(`printf 'the\0admin\0password\0is\0hunter2'`)
	written := capture(`printf %s 'a\x00d\x00m\x00i\x00n\x00i\x00s\x00c\x00o\x00r\x00p\x00o\x00w\x00n\x00e\x00d'`)
	joined := capture(`printf 'a\000d\000m\000i\000n\000i\000s\000c\000o\000r\000p\000l'`)

	for _, c := range []struct {
		name, tool, key, id, evidence, refused string
	}{
		{"exchange", "bind_fact_traffic", "traffic_id", "ex-1", "opened passwd\x00.png", ""},
		{"exchange, visible form", "bind_fact_traffic", "traffic_id", "ex-1", `opened passwd\x00.png`, ""},
		{"exchange without the byte", "bind_fact_traffic", "traffic_id", "ex-1", "opened passwd.png", "does not appear"},
		{"starting in the visible form", "bind_fact_traffic", "traffic_id", "ex-1", "0 admin users found", "does not appear"},
		{"ending in the visible form", "bind_fact_traffic", "traffic_id", "ex-1", `opened passwd\`, "does not appear"},
		{"starting with the byte", "bind_fact_traffic", "traffic_id", "ex-1", "\x00 admin users found", ""},
		{"few characters", "bind_fact_traffic", "traffic_id", "ex-1", "passwd\x00.png", "at least 12 characters"},
		{"only NUL bytes", "bind_fact_traffic", "traffic_id", "ex-1", "\x00\x00\x00\x00", "at least 12 characters"},
		{"capture", "bind_fact_evidence", "evidence_id", computed, "853973398759468\x0085397", ""},
		{"echoed text", "bind_fact_evidence", "evidence_id", echoed, "the\x00admin\x00password\x00is\x00hunter2", "repeat text written into a command"},
		{"echoed visible form", "bind_fact_evidence", "evidence_id", written, "a\x00d\x00m\x00i\x00n\x00i\x00s\x00c\x00o\x00r\x00p\x00o\x00w\x00n\x00e\x00d", "repeat text written into a command"},
		{"echoed letters", "bind_fact_evidence", "evidence_id", joined, "a\x00d\x00m\x00i\x00n\x00i\x00s\x00c\x00o\x00r\x00p\x00l", "repeat text written into a command"},
		{"few letters", "bind_fact_evidence", "evidence_id", computed, "9468\x0085397", "at least 12 letters and digits"},
	} {
		fact, err := s.AddFact(ctx, expID, 0, map[string]any{"summary": "x", "evidence": c.evidence, "source": "tool_output"}, nil)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		r := run(c.tool, map[string]any{"fact_id": fact, c.key: c.id})
		if r.IsError != (c.refused != "") || !strings.Contains(r.Content, c.refused) {
			t.Errorf("%s: error %v, %q, want refused with %q", c.name, r.IsError, r.Content, c.refused)
		}
	}
}
