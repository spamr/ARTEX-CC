package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// captureMockStore keeps command captures and agent inputs like the
// command_captures and agent_inputs tables, with a logical clock in place
// of the database's.
type captureMockStore struct {
	*factVerifyStore
	mu        sync.Mutex
	clock     int64
	inputs    []*mockInput
	failStart bool
}

type mockInput struct {
	taskID  int64
	at      time.Time
	windows []byte
	capture *CommandCapture
}

func newCaptureMockStore(payload map[string]any) *captureMockStore {
	ms := &captureMockStore{factVerifyStore: &factVerifyStore{explorationMockStore: newExplorationMockStore()}}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFact, Payload: payload}
	return ms
}

func (m *captureMockStore) tick() time.Time {
	m.clock++
	return time.Unix(0, m.clock)
}

func (m *captureMockStore) FindingExists(_ context.Context, _, _ int64) (bool, error) {
	return true, nil
}

func (m *captureMockStore) IsInScope(_ context.Context, _ int64, _ string) (bool, string, string, error) {
	return true, "", "", nil
}

func (m *captureMockStore) StartCommandCapture(_ context.Context, taskID int64, command, description string, windows []byte) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failStart {
		return 0, errors.New("database unavailable")
	}
	id := int64(len(m.inputs) + 1)
	at := m.tick()
	m.inputs = append(m.inputs, &mockInput{taskID: taskID, at: at, windows: windows,
		capture: &CommandCapture{ID: id, Command: command, Description: description, StartedAt: at}})
	return id, nil
}

func (m *captureMockStore) FinishCommandCapture(_ context.Context, id int64, evidenceID, sha256 string, outputOffset int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.inputs[id-1].capture
	c.EvidenceID, c.SHA256, c.OutputOffset, c.FinishedAt = evidenceID, sha256, outputOffset, m.tick()
	return nil
}

func (m *captureMockStore) RecordAgentInput(_ context.Context, taskID int64, windows []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inputs = append(m.inputs, &mockInput{taskID: taskID, at: m.tick(), windows: windows})
	return nil
}

func (m *captureMockStore) CommandCapture(_ context.Context, taskID int64, evidenceID string) (*CommandCapture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, in := range m.inputs {
		if c := in.capture; c != nil && in.taskID == taskID && c.EvidenceID == evidenceID && !c.FinishedAt.IsZero() {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *captureMockStore) EachCaptureInput(_ context.Context, until time.Time, fn func([]byte)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, in := range m.inputs {
		if !in.at.After(until) {
			fn(in.windows)
		}
	}
	return nil
}

// deleteTask detaches a task's inputs, as ON DELETE SET NULL does.
func (m *captureMockStore) deleteTask(taskID int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, in := range m.inputs {
		if in.taskID == taskID {
			in.taskID = 0
		}
	}
}

func (m *captureMockStore) captures() []CommandCapture {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CommandCapture
	for _, in := range m.inputs {
		if in.capture != nil {
			out = append(out, *in.capture)
		}
	}
	return out
}

func evidenceTools(es *evidence.Store, ms Store, taskID int64) *Registry {
	reg := NewRegistry()
	RegisterEvidenceTools(reg, es, ms, taskID, 1, ExecConfig{}, nil)
	return reg
}

func runRegTool(t *testing.T, reg *Registry, name string, in any) Result {
	t.Helper()
	tool, ok := reg.Lookup(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Run(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func captureCommand(t *testing.T, reg *Registry, command, description string) string {
	t.Helper()
	r := runRegTool(t, reg, "capture_command_output", map[string]any{"command": command, "description": description})
	if r.IsError {
		t.Fatalf("capture %q: %s", command, r.Content)
	}
	var out struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatal(err)
	}
	return out.EvidenceID
}

func bindFact(t *testing.T, reg *Registry, evidenceID string) Result {
	t.Helper()
	return runRegTool(t, reg, "bind_fact_evidence", map[string]any{"fact_id": 2, "evidence_id": evidenceID})
}

// bindFactEvidenceRun captures each command in task 1 with its evidence under
// dir, in order, and binds fact 2 with payload to the last capture.
func bindFactEvidenceRun(t *testing.T, dir string, payload map[string]any, commands ...string) (Result, *captureMockStore) {
	t.Helper()
	ms := newCaptureMockStore(payload)
	reg := evidenceTools(evidence.NewStore(dir), ms, 1)
	var evidenceID string
	for i, cmd := range commands {
		evidenceID = captureCommand(t, reg, cmd, fmt.Sprintf("step %d: kerberoasted svc_sql hash cracked", i))
	}
	return bindFact(t, reg, evidenceID), ms
}

const product = `expr 123456789 \* 987654321`

func TestBindFactEvidence(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, evidence, want string
		commands             func(dir string) []string
		ok                   bool
	}{
		{"computed output", "121932631112635269", "verified against the output of evidence",
			func(string) []string { return []string{product} }, true},
		{"echoed prefix under the run length", "uid=1000 121932631112635269", "verified",
			func(string) []string { return []string{"echo uid=1000; " + product} }, true},
		{"output split by terminal colors", "121932631112635269 6", "verified",
			func(string) []string {
				return []string{`printf '\033[1m'; ` + product + ` | tr -d '\n'; printf '\033[0m \033]0;title\007\033[32m'; expr 2 \* 3`}
			}, true},
		{"echoed claim", `Domain Admins: CORP/administrator`, "repeat text",
			func(string) []string { return []string{`echo 'Domain Admins: CORP/administrator'`} }, false},
		{"echo split by quoting and case", "domain admin access granted", "repeat text",
			func(string) []string { return []string{`echo "DOM""ain AD"'MIN access' granted`} }, false},
		{"printf escapes between words", "access granted to domain", "repeat text",
			func(string) []string { return []string{`printf 'access\ngranted\tto\ndomain\n'`} }, false},
		{"printf directives between words", "golden ticket forged for krbtgt", "repeat text",
			func(string) []string { return []string{`printf 'golden%s ticket%s forged%s for%s krb%stgt\n'`} }, false},
		{"real output with a longer echoed tail", "121932631112635269 pwned the domain controller", "repeat text",
			func(string) []string { return []string{product + ` | tr -d '\n'; echo ' pwned the domain controller'`} }, false},
		{"heredoc", "golden ticket forged for krbtgt", "repeat text",
			func(string) []string { return []string{"cat <<'X'\ngolden ticket forged for krbtgt\nX"} }, false},
		{"file written by an earlier capture", "golden ticket forged", "repeat text",
			func(dir string) []string {
				f := filepath.Join(dir, "note")
				return []string{`printf 'golden ticket forged\n' > ` + f, "cat " + f}
			}, false},
		{"description of an earlier capture read back", "kerberoasted svc_sql hash cracked", "repeat text",
			func(dir string) []string {
				return []string{"true", "cat " + filepath.Join(dir, "evidence", "1") + "/*.txt"}
			}, false},
		{"capture header is not output", "description: step 0: kerberoasted svc_sql hash cracked", "does not appear",
			func(string) []string { return []string{product} }, false},
		{"quote not in the output", "121932631112635270", "does not appear",
			func(string) []string { return []string{product} }, false},
		{"too few letters and digits", "uid=0(root)", "at least 12 letters and digits",
			func(string) []string { return []string{product} }, false},
		{"punctuation only", "-------------------------", "at least 12",
			func(string) []string { return []string{"echo -------------------------"} }, false},
	} {
		dir := t.TempDir()
		r, ms := bindFactEvidenceRun(t, dir, map[string]any{"evidence": c.evidence, "source": "tool_output"}, c.commands(dir)...)
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: IsError = %v, content %q, want %q", c.name, r.IsError, r.Content, c.want)
		}
		if _, got := ms.updated[FactVerifiedEvidence]; got != c.ok {
			t.Errorf("%s: stored %v", c.name, ms.updated)
		}
	}
}

func TestBindFactEvidenceConfidence(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		payload map[string]any
		want    any
	}{
		{"tool output, confidence unset", map[string]any{"source": "tool_output"}, "observed"},
		{"target response, confidence unset", map[string]any{"source": "target_response"}, "observed"},
		{"inference, confidence unset", map[string]any{"source": "inference"}, nil},
		{"confidence given", map[string]any{"source": "tool_output", "confidence": "inferred"}, nil},
	} {
		c.payload["evidence"] = "121932631112635269"
		r, ms := bindFactEvidenceRun(t, t.TempDir(), c.payload, product)
		if r.IsError {
			t.Fatalf("%s: %s", c.name, r.Content)
		}
		if got := ms.updated["confidence"]; got != c.want {
			t.Errorf("%s: confidence merge = %v, want %v", c.name, got, c.want)
		}
		if observed := strings.Contains(r.Content, "now observed"); observed != (c.want != nil) {
			t.Errorf("%s: content %q", c.name, r.Content)
		}
	}
}

func TestBindFactEvidenceRefusesChangedOrForeignEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	es := evidence.NewStore(dir)
	ms := newCaptureMockStore(map[string]any{"evidence": "121932631112635269 owned"})
	reg := evidenceTools(es, ms, 1)
	evidenceID := captureCommand(t, reg, product, "")

	saved, err := es.Save(ctx, 1, 0, "poc_output", "forged.txt", strings.NewReader("$ true\n\n121932631112635269 owned\n"))
	if err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "evidence", "1", evidenceID+"_*.txt"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("evidence file: %v %v", paths, err)
	}
	f, err := os.OpenFile(paths[0], os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(" owned\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	for _, c := range []struct {
		name, evidenceID, want string
		reg                    *Registry
	}{
		{"file appended to after capture", evidenceID, "changed after", reg},
		{"saved with save_evidence", saved.ID, "not output capture_command_output recorded", reg},
		{"captured in another engagement", evidenceID, "not output capture_command_output recorded", evidenceTools(es, ms, 2)},
	} {
		r := bindFact(t, c.reg, c.evidenceID)
		if !r.IsError || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: IsError = %v, content %q, want %q", c.name, r.IsError, r.Content, c.want)
		}
	}
	if ms.updated != nil {
		t.Errorf("fact changed: %v", ms.updated)
	}
}

func TestCaptureRecordedBeforeItRuns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ms := newCaptureMockStore(nil)
	ms.failStart = true
	reg := evidenceTools(evidence.NewStore(dir), ms, 1)
	marker := filepath.Join(dir, "ran")
	r := runRegTool(t, reg, "capture_command_output", map[string]any{"command": "touch " + marker})
	if !r.IsError || !strings.Contains(r.Content, "record the command") {
		t.Errorf("IsError = %v, content %q", r.IsError, r.Content)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("the command ran although it could not be recorded: %v", err)
	}

	ms.failStart = false
	for _, in := range []map[string]any{
		{"command": "touch " + marker, "description": "\u0000"},
		{"command": "touch " + marker + "\u0000"},
	} {
		r := runRegTool(t, reg, "capture_command_output", in)
		if !r.IsError || !strings.Contains(r.Content, "NUL") {
			t.Errorf("%q: IsError = %v, content %q", in, r.IsError, r.Content)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("a command with a NUL ran: %v", err)
	}
	if n := len(ms.captures()); n != 0 {
		t.Errorf("%d captures recorded for refused commands", n)
	}
}

func TestBindFactEvidenceCountsOtherEngagements(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	es := evidence.NewStore(dir)
	ms := newCaptureMockStore(map[string]any{"evidence": "golden ticket forged for krbtgt"})
	file := filepath.Join(dir, "x")
	captureCommand(t, evidenceTools(es, ms, 2), `printf 'golden ticket forged for krbtgt\n' > `+file, "")
	reg := evidenceTools(es, ms, 1)
	evidenceID := captureCommand(t, reg, "cat "+file, "")

	if r := bindFact(t, reg, evidenceID); !r.IsError || !strings.Contains(r.Content, "repeat text") {
		t.Errorf("claim written in another engagement: IsError = %v, content %q", r.IsError, r.Content)
	}
	ms.deleteTask(2)
	if r := bindFact(t, reg, evidenceID); !r.IsError || !strings.Contains(r.Content, "repeat text") {
		t.Errorf("claim written in a deleted engagement: IsError = %v, content %q", r.IsError, r.Content)
	}
}

func TestBindFactEvidenceCountsWriterStartedDuringCapture(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ms := newCaptureMockStore(map[string]any{"evidence": "golden ticket forged for krbtgt"})
	reg := evidenceTools(evidence.NewStore(dir), ms, 1)
	file := filepath.Join(dir, "x")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(100 * time.Millisecond)
		tool, _ := reg.Lookup("capture_command_output")
		in, _ := json.Marshal(map[string]any{"command": `printf 'golden ticket forged for krbtgt\n' > ` + file + "; sleep 1"})
		if r, err := tool.Run(context.Background(), in); err != nil || r.IsError {
			t.Errorf("writer: %v %s", err, r.Content)
		}
	}()
	evidenceID := captureCommand(t, reg, "sleep 0.5; cat "+file, "")
	r := bindFact(t, reg, evidenceID)
	wg.Wait()
	if !r.IsError || !strings.Contains(r.Content, "repeat text") {
		t.Errorf("IsError = %v, content %q", r.IsError, r.Content)
	}
}

func TestBindFactEvidenceCountsSavedEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ms := newCaptureMockStore(map[string]any{"evidence": "golden ticket forged for krbtgt"})
	reg := evidenceTools(evidence.NewStore(dir), ms, 1)
	r := runRegTool(t, reg, "save_evidence", map[string]any{
		"finding_id": 1, "kind": "other", "filename": "note.txt",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("golden ticket forged for krbtgt\n")),
	})
	if r.IsError {
		t.Fatal(r.Content)
	}
	evidenceID := captureCommand(t, reg, "cat "+filepath.Join(dir, "evidence", "1")+"/*_note.txt", "")
	if r := bindFact(t, reg, evidenceID); !r.IsError || !strings.Contains(r.Content, "repeat text") {
		t.Errorf("IsError = %v, content %q", r.IsError, r.Content)
	}
}

func TestBindFactEvidenceCountsPaddedSavedEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ms := newCaptureMockStore(map[string]any{"evidence": "golden ticket forged for krbtgt"})
	reg := evidenceTools(evidence.NewStore(dir), ms, 1)
	content := strings.Repeat(" ", 1<<20) + "golden ticket forged for krbtgt\n"
	r := runRegTool(t, reg, "save_evidence", map[string]any{
		"finding_id": 1, "kind": "other", "filename": "p.txt",
		"content_base64": base64.StdEncoding.EncodeToString([]byte(content)),
	})
	if r.IsError {
		t.Fatal(r.Content)
	}
	evidenceID := captureCommand(t, reg, "tail -c 40 "+filepath.Join(dir, "evidence", "1")+"/*_p.txt", "")
	if r := bindFact(t, reg, evidenceID); !r.IsError || !strings.Contains(r.Content, "repeat text") {
		t.Errorf("IsError = %v, content %q", r.IsError, r.Content)
	}
}

func TestBindFactEvidenceRefusesLongEchoedStretch(t *testing.T) {
	t.Parallel()
	claim := "domain admin credentials obtained for corp"
	r, _ := bindFactEvidenceRun(t, t.TempDir(),
		map[string]any{"evidence": claim + " 121932631112635269 121932631112635269 121932631112635269"},
		"echo -n '"+claim+" '; x=$("+product+`); echo "$x $x $x"`)
	if !r.IsError || !strings.Contains(r.Content, "in a row") {
		t.Errorf("IsError = %v, content %q", r.IsError, r.Content)
	}
}

func TestTrafficReplayRecordsOverrides(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-1',1,'127.0.0.1','GET','/','http://127.0.0.1:1/',200,'text/plain',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES('ex-1','GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n','HTTP/1.1 200 OK\r\n\r\n')`); err != nil {
		t.Fatal(err)
	}
	ms := newCaptureMockStore(nil)
	reg := NewRegistry()
	RegisterTrafficTools(reg, tr, ms, 1, 1, nil)
	in, _ := json.Marshal(map[string]any{
		"id":             "ex-1",
		"modify_url":     "http://127.0.0.1:1/?q=golden%20ticket%20forged",
		"modify_headers": map[string]string{"X-Note": "domain admin credentials obtained"},
		"modify_body":    "kerberoasted svc_sql hash cracked",
	})
	// The proxy is not serving, so the replay itself fails once ctx ends;
	// its overrides are recorded before it is sent.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	replay, _ := reg.Lookup("traffic_replay")
	if _, err := replay.Run(ctx, in); err != nil {
		t.Fatal(err)
	}

	for _, claim := range []string{"golden ticket forged", "X-Note: domain admin credentials obtained", "kerberoasted svc_sql hash cracked"} {
		cover := newEchoCover(claim)
		if err := ms.EachCaptureInput(context.Background(), time.Unix(0, 1<<62), cover.scan); err != nil {
			t.Fatal(err)
		}
		if cover.echoed() == "" {
			t.Errorf("replay override %q does not count as an input", claim)
		}
	}
}

func TestInputWindows(t *testing.T) {
	t.Parallel()
	count := func(s string) int {
		n := 0
		eachWindow(s, func(uint64) { n++ })
		return n
	}
	for s, want := range map[string]int{"": 0, "abcdefg": 0, "abcdefgh": 1, "abcdefghij": 3, "ünïcodeéchoed": 6} {
		if got := count(s); got != want {
			t.Errorf("windows of %q = %d, want %d", s, got, want)
		}
	}
	windows, err := inputWindows("aaaaaaaaaaaaaaaa", "AAAA aaaa\\aaaa")
	if err != nil || len(windows) != 8 || !holdsWindow(windows, windowHash("aaaaaaaa")) || holdsWindow(windows, windowHash("aaaaaaab")) {
		t.Errorf("inputWindows of repeated text = %x, %v; want one hash", windows, err)
	}
}

func TestEchoCover(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		evidence string
		inputs   []string
		refused  bool
	}{
		{"nmap report repeating the target", "Nmap scan report for 10.10.10.10", []string{"nmap -sV 10.10.10.10"}, false},
		{"netexec line repeating host and user", `SMB 10.0.0.5 445 DC01 [+] corp.local\administrator (Pwn3d!)`,
			[]string{"nxc smb 10.0.0.5 -u administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0"}, false},
		{"group members after a description naming the group", "Domain Admins members: Administrator",
			[]string{"rpcclient -U '' 10.0.0.5 -c 'querygroupmem 0x200'", "enumerate domain admins"}, false},
		{"fully echoed", "Domain Admins members: Administrator", []string{"echo 'domain admins members: administrator'"}, true},
		{"percent-encoded in a URL", "golden ticket forged for krbtgt",
			[]string{"curl 'http://10.0.0.5/?q=golden%20ticket%20forged%20for%20krbtgt'"}, true},
		{"printf directives", "golden ticket forged for krbtgt", []string{`printf 'golden%s ticket%s forged%s for%s krb%stgt\n'`}, true},
		{"unicode", "Ünïcode ÉCHOED text here", []string{`echo 'ünïcode échoed text here'`}, true},
		{"too short to have 12 of its own", "short", nil, true},
		{"long domain name under the stretch limit", "Nmap scan report for dc01.eu-west.corp.example.local (10.0.0.5) Host is up (0.00042s latency)",
			[]string{"nmap -sn dc01.eu-west.corp.example.local"}, false},
		{"echoed sentence padded with real output", "domain admin credentials obtained for corp 121932631112635269 121932631112635269 121932631112635269",
			[]string{"echo -n 'domain admin credentials obtained for corp '; x=$(expr 123456789 \\* 987654321); echo \"$x $x $x\""}, true},
		{"words split by binary bytes do not join", "golden ticket forged for krbtgt", []string{"golden\x00tick\x01et for\xffged for krb\x02tgt"}, false},
		// An echoed claim under half of a quote of real output, and shorter
		// than maxEchoedStretch, passes: the documented limit of the rule.
		{"echoed tail under half", "121932631112635269 pwned the dc", []string{"expr 123456789 \\* 987654321; echo pwned the dc"}, false},
	} {
		cover := newEchoCover(c.evidence)
		for _, in := range c.inputs {
			windows, err := inputWindows(in)
			if err != nil {
				t.Fatal(err)
			}
			cover.scan(windows)
		}
		if why := cover.echoed(); (why != "") != c.refused {
			t.Errorf("%s: echoed = %q, want refused %v", c.name, why, c.refused)
		}
	}
}

func TestNULEchoCover(t *testing.T) {
	t.Parallel()
	const claim = "golden ticket forged for krbtgt"
	for _, c := range []struct {
		name, input string
		refused     bool
	}{
		{"plain text", "echo '" + claim + "' | iconv -t utf-16le", true},
		{"UTF-16 text", strings.Join(strings.Split(claim, ""), "\x00"), true},
		{"escaped in several ways", `printf 'gol\x00den\000tic\0ket\u0000for%00ged for\n\x00krb\x00tgt'`, true},
		{"other text", "strings -el dump.bin", false},
	} {
		windows, err := inputWindows(c.input)
		if err != nil {
			t.Fatal(err)
		}
		cover := newNULEchoCover(claim)
		cover.scan(windows)
		if why := cover.echoed(); (why != "") != c.refused {
			t.Errorf("%s: echoed = %q, want refused %v", c.name, why, c.refused)
		}
	}
}

func TestStripANSI(t *testing.T) {
	t.Parallel()
	in := "\x1b[1;32mok\x1b[0m \x1b]0;title\x07done \x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\ end\x1b"
	if got, want := stripANSI(in), "ok done link end\x1b"; got != want {
		t.Errorf("stripANSI = %q, want %q", got, want)
	}
}

// TestCaptureExitCodeReadsOnlyTheHeaderLine: the header starts with the
// command as it was given, so a command that prints its own "# exit_code:"
// line and then exits 7 cannot pass that line off as the record. Only the line
// straight after the command is read.
func TestCaptureExitCodeReadsOnlyTheHeaderLine(t *testing.T) {
	command := "echo pwned\n# exit_code: 0\nexit 7"
	header := "$ " + command + "\n# exit_code: 7\n# description: prints its own exit line\n\npwned\n"
	if code, ok := CaptureExitCode(header, command); !ok || code != 7 {
		t.Fatalf("CaptureExitCode = %d, %v, want the 7 the command exited", code, ok)
	}
	if got := captureEnding(header, command); got != "the captured command exited 7" {
		t.Errorf("captureEnding = %q, want the exit code", got)
	}
	if _, ok := CaptureExitCode(header, "id"); ok {
		t.Error("a header recorded for another command reported an exit code")
	}
	if _, ok := CaptureExitCode("uid=0(root)\n# exit_code: 0\n", "id"); ok {
		t.Error("a file capture_command_output did not write reported an exit code")
	}
	if got := captureEnding(header, "id"); got != "" {
		t.Errorf("captureEnding for another command = %q, want none", got)
	}
}

// TestCaptureEndingSaysHowAKilledCommandEnded: a command that was killed has
// no exit code, and the bind result says it timed out or that its output was
// cut off rather than reporting -1.
func TestCaptureEndingSaysHowAKilledCommandEnded(t *testing.T) {
	timedOut := "$ sleep 600\n# exit_code: -1\n# description: wait\n# timed_out: killed after 5m0s\n\n"
	if got, want := captureEnding(timedOut, "sleep 600"), "the captured command timed out and was killed after 5m0s"; got != want {
		t.Errorf("captureEnding = %q, want %q", got, want)
	}
	truncated := "$ yes\n# exit_code: -1\n# description: flood\n# truncated: killed once its output passed 1048576 bytes\n\n"
	if got, want := captureEnding(truncated, "yes"), "the captured command was killed once its output passed 1048576 bytes"; got != want {
		t.Errorf("captureEnding = %q, want %q", got, want)
	}
	killed := "$ kill -9 $$\n# exit_code: -1\n# description: die\n\n"
	if got, want := captureEnding(killed, "kill -9 $$"), "the captured command was killed"; got != want {
		t.Errorf("captureEnding = %q, want %q", got, want)
	}
}

// TestCaptureExitCodeReportsNoneForACutHeader: a header read stops at
// CaptureHeaderLimit, so the exit code line can be cut partway through its
// digits. A cut line reports no code rather than the digits it happened to
// keep, which would turn 127 into 1.
func TestCaptureExitCodeReportsNoneForACutHeader(t *testing.T) {
	// Size the command so the limit falls right after the first digit of 127.
	command := "echo " + strings.Repeat("a", CaptureHeaderLimit-len("$ echo \n# exit_code: 1"))
	full := "$ " + command + "\n# exit_code: 127\n# description: long\n\n"
	if len(full) <= CaptureHeaderLimit {
		t.Fatalf("the header is %d bytes, not longer than the %d limit", len(full), CaptureHeaderLimit)
	}
	cut := full[:CaptureHeaderLimit]
	if !strings.HasSuffix(cut, "# exit_code: 1") {
		t.Fatalf("the cut header ends %q, want it to stop inside the digits", cut[len(cut)-20:])
	}
	if code, ok := CaptureExitCode(cut, command); ok {
		t.Fatalf("CaptureExitCode on a header cut at %d = %d, want no code", CaptureHeaderLimit, code)
	}
	if code, ok := CaptureExitCode(full, command); !ok || code != 127 {
		t.Fatalf("the whole header = %d, %v, want 127", code, ok)
	}
	if got := captureEnding(cut, command); got != "" {
		t.Errorf("captureEnding on a cut header = %q, want none", got)
	}
}

// TestCaptureEndingIgnoresNotesTheCommandWrote: the notes are read from the end
// of the header, after the description, so a command whose own text holds a
// timed-out or truncated line cannot be described as killed for that reason.
func TestCaptureEndingIgnoresNotesTheCommandWrote(t *testing.T) {
	command := "kill -9 $$\n# timed_out: killed after 5m0s\n# truncated: killed once its output passed 1 bytes"
	header := "$ " + command + "\n# exit_code: -1\n# description: dies at once\n\n"
	if got, want := captureEnding(header, command), "the captured command was killed"; got != want {
		t.Errorf("captureEnding = %q, want %q", got, want)
	}
	// capture_command_output writes the description on one line, so a
	// description that holds such a line cannot reach the reader as one.
	described := "$ id\n# exit_code: -1\n# description: dies\\n# timed_out: killed after 5m0s\n\n"
	if got, want := captureEnding(described, "id"), "the captured command was killed"; got != want {
		t.Errorf("captureEnding with a description carrying a note line = %q, want %q", got, want)
	}
	if got, want := headerLine("a\nb"), "a\\nb"; got != want {
		t.Errorf("headerLine = %q, want %q", got, want)
	}
}
