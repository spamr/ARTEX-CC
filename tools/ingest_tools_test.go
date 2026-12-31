package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type ingestMockStore struct {
	mockStore
	insertedID  int64
	insertErr   error
	addFindID   int64
	addFindErr  error
	insertCount int
	inserted    []AssetInput
	facts       []map[string]any
	findings    []FindingInput
}

func (m *ingestMockStore) InsertAsset(_ context.Context, _ int64, in AssetInput) (int64, error) {
	if m.insertErr != nil {
		return 0, m.insertErr
	}
	m.insertCount++
	m.inserted = append(m.inserted, in)
	return m.insertedID, nil
}

func (m *ingestMockStore) AddFact(_ context.Context, _, _ int64, payload map[string]any, _ []int64) (int64, error) {
	m.facts = append(m.facts, payload)
	return int64(len(m.facts)), nil
}

func (m *ingestMockStore) AddFinding(_ context.Context, f FindingInput) (int64, int64, error) {
	m.findings = append(m.findings, f)
	return m.addFindID, 0, m.addFindErr
}

func TestIngestScannerOutputMissingScanner(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("ingest_scanner_output")
	if !ok {
		t.Fatal("ingest_scanner_output not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"scanner": "",
		"output": "some data"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing scanner")
	}
	if !strings.Contains(r.Content, "scanner is required") {
		t.Errorf("expected scanner required, got: %s", r.Content)
	}
}

func TestIngestScannerOutputMissingOutput(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"scanner": "nmap",
		"output": ""
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing output")
	}
	if !strings.Contains(r.Content, "output is required") {
		t.Errorf("expected output required, got: %s", r.Content)
	}
}

func TestIngestScannerOutputUnsupportedScanner(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"scanner": "zmap",
		"output": "some data"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for unsupported scanner")
	}
	if !strings.Contains(r.Content, "unsupported scanner") {
		t.Errorf("expected unsupported scanner, got: %s", r.Content)
	}
}

func TestIngestScannerOutputInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`not json`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestIngestScannerOutputHttpxHappy(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	httpxLine := `{"url":"https://example.com","status_code":200,"title":"Example","host":"93.184.216.34","port":"443","scheme":"https","content_length":1256}`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"scanner": "httpx",
		"output": %q
	}`, httpxLine)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"assets_created"`) {
		t.Errorf("expected assets_created in result, got: %s", r.Content)
	}
}

func TestIngestScannerOutputNucleiHappy(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1, addFindID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	nucleiLine := `{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"Remote code execution via Log4j"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api","ip":"93.184.216.34"}`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"scanner": "nuclei",
		"output": %q
	}`, nucleiLine)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"findings_created"`) {
		t.Errorf("expected findings_created in result, got: %s", r.Content)
	}
}

func TestIngestScannerOutputStoreError(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertErr: fmt.Errorf("insert failed")}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	httpxLine := `{"url":"https://example.com","status_code":200,"host":"93.184.216.34","port":"443","scheme":"https"}`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"scanner": "httpx",
		"output": %q
	}`, httpxLine)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected partial success, got full error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "insert failed") {
		t.Errorf("expected store error in errors, got: %s", r.Content)
	}
}

func TestIngestScannerOutputCaseInsensitive(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"scanner": "NMAP",
		"output": "not valid nmap output but tests normalization"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatalf("expected parse error for invalid nmap data, got: %s", r.Content)
	}
	if strings.Contains(r.Content, "unsupported scanner") {
		t.Errorf("NMAP should be recognized as nmap, got: %s", r.Content)
	}
}

func TestIngestMasscanMissingFormat(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, ok := reg.Lookup("ingest_masscan")
	if !ok {
		t.Fatal("ingest_masscan not found")
	}

	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"format": "",
		"data": "some data"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing format")
	}
	if !strings.Contains(r.Content, "format is required") {
		t.Errorf("expected format required, got: %s", r.Content)
	}
}

func TestIngestMasscanMissingData(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"format": "xml",
		"data": ""
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for missing data")
	}
	if !strings.Contains(r.Content, "data is required") {
		t.Errorf("expected data required, got: %s", r.Content)
	}
}

func TestIngestMasscanUnsupportedFormat(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	r, err := tool.Run(context.Background(), json.RawMessage(`{
		"format": "csv",
		"data": "some data"
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for unsupported format")
	}
	if !strings.Contains(r.Content, "unsupported format") {
		t.Errorf("expected unsupported format, got: %s", r.Content)
	}
}

func TestIngestMasscanInvalidJSON(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	r, err := tool.Run(context.Background(), json.RawMessage(`{bad`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !r.IsError {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestIngestMasscanJSONHappy(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	masscanJSON := "[\n{\"ip\":\"10.0.0.1\",\"ports\":[{\"port\":80,\"proto\":\"tcp\",\"status\":\"open\"}]}\n]"
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"format": "json",
		"data": %q
	}`, masscanJSON)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"assets_created"`) {
		t.Errorf("expected assets_created, got: %s", r.Content)
	}
}

func TestIngestMasscanXMLHappy(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	masscanXML := `<?xml version="1.0"?>
<nmaprun scanner="masscan">
<host><address addr="10.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>
</nmaprun>`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"format": "xml",
		"data": %q
	}`, masscanXML)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if !strings.Contains(r.Content, `"assets_created"`) {
		t.Errorf("expected assets_created, got: %s", r.Content)
	}
}

func TestIngestMasscanStoreError(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertErr: fmt.Errorf("disk full")}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_masscan")
	masscanJSON := "[\n{\"ip\":\"10.0.0.1\",\"ports\":[{\"port\":80,\"proto\":\"tcp\",\"status\":\"open\"}]}\n]"
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"format": "json",
		"data": %q
	}`, masscanJSON)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected partial success, got full error: %s", r.Content)
	}
	if !strings.Contains(r.Content, "disk full") {
		t.Errorf("expected store error in errors, got: %s", r.Content)
	}
}

func TestIngestScannerOutputStoreErrorRedactsUserinfo(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertErr: fmt.Errorf("insert failed")}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	httpxLine := `{"url":"https://admin:s3cret@example.com/","status_code":200,"host":"93.184.216.34","port":"443","scheme":"https"}`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"scanner": "httpx",
		"output": %q
	}`, httpxLine)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(r.Content, "asset https://example.com/") || strings.Contains(r.Content, "s3cret") {
		t.Errorf("expected redacted asset ref in errors, got: %s", r.Content)
	}
}

// A host whose address is not an IP is skipped and counted, and both tools say
// so: the count is the only sign that the file had hosts the import dropped.
func TestIngestToolsReportInvalidHosts(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	var invalidHosts struct {
		InvalidHosts int `json:"invalid_hosts"`
	}

	scanner, _ := reg.Lookup("ingest_scanner_output")
	nmap := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up" reason="syn-ack"/><address addr="1" addrtype="ipv4"/></host>
<host><status state="up" reason="syn-ack"/><address addr="10.0.0.1" addrtype="ipv4"/></host>
</nmaprun>`
	r, err := scanner.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"scanner": "nmap", "output": %q}`, nmap)))
	if err != nil || r.IsError {
		t.Fatalf("unexpected failure: %v %s", err, r.Content)
	}
	if err := json.Unmarshal([]byte(r.Content), &invalidHosts); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if invalidHosts.InvalidHosts != 1 {
		t.Errorf("ingest_scanner_output invalid_hosts = %d, want 1: %s", invalidHosts.InvalidHosts, r.Content)
	}

	masscan, _ := reg.Lookup("ingest_masscan")
	masscanXML := `<?xml version="1.0"?>
<nmaprun scanner="masscan">
  <host><address addr="1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>
  <host><address addr="10.0.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>
</nmaprun>`
	r, err = masscan.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"format": "xml", "data": %q}`, masscanXML)))
	if err != nil || r.IsError {
		t.Fatalf("unexpected failure: %v %s", err, r.Content)
	}
	invalidHosts.InvalidHosts = 0
	if err := json.Unmarshal([]byte(r.Content), &invalidHosts); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if invalidHosts.InvalidHosts != 1 {
		t.Errorf("ingest_masscan invalid_hosts = %d, want 1: %s", invalidHosts.InvalidHosts, r.Content)
	}
}

func TestIngestScannerOutputNmapHostStatus(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	nmap := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up" reason="syn-ack"/><address addr="10.0.0.1" addrtype="ipv4"/>
<ports><extraports state="filtered" count="998"><extrareasons reason="no-responses" count="998"/></extraports>
<port protocol="tcp" portid="9443"><state state="open" reason="syn-ack"/><service name="http" tunnel="ssl"/></port>
</ports></host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
<host><status state="up" reason="user-set"/><address addr="10.0.0.3" addrtype="ipv4"/>
<ports><extraports state="filtered" count="1000"><extrareasons reason="host-unreaches" count="1000"/></extraports></ports>
</host>
</nmaprun>`
	in, _ := json.Marshal(map[string]string{"scanner": "nmap", "output": nmap})
	r, err := tool.Run(context.Background(), in)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	var out struct {
		AssetsCreated     int      `json:"assets_created"`
		HostsDown         int      `json:"hosts_down"`
		FilteredPorts     int      `json:"filtered_ports"`
		FilteredReasons   []string `json:"filtered_reasons"`
		InconclusiveCount int      `json:"inconclusive_count"`
		FactsCreated      int      `json:"facts_created"`
		InconclusiveHosts []struct {
			IP              string   `json:"ip"`
			FilteredPorts   int      `json:"filtered_ports"`
			FilteredReasons []string `json:"filtered_reasons"`
		} `json:"inconclusive_hosts"`
	}
	if err := json.Unmarshal([]byte(r.Content), &out); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if out.AssetsCreated != 2 || ms.insertCount != 2 {
		t.Errorf("assets_created = %d (inserted %d), want 2", out.AssetsCreated, ms.insertCount)
	}
	if out.HostsDown != 1 || out.FilteredPorts != 1998 || out.InconclusiveCount != 1 {
		t.Errorf("unexpected counts: %s", r.Content)
	}
	if strings.Join(out.FilteredReasons, ",") != "host-unreach,no-response" {
		t.Errorf("filtered_reasons = %v", out.FilteredReasons)
	}
	if len(out.InconclusiveHosts) != 1 || out.InconclusiveHosts[0].IP != "10.0.0.3" ||
		out.InconclusiveHosts[0].FilteredPorts != 1000 ||
		strings.Join(out.InconclusiveHosts[0].FilteredReasons, ",") != "host-unreach" {
		t.Errorf("inconclusive_hosts = %+v", out.InconclusiveHosts)
	}
	if out.FactsCreated != 1 || len(ms.facts) != 1 {
		t.Fatalf("facts_created = %d (recorded %d), want 1", out.FactsCreated, len(ms.facts))
	}
	f := ms.facts[0]
	if f["ip"] != "10.0.0.3" || f["filtered_ports"] != 1000 || f["source"] != "tool_output" ||
		f["summary"] != "nmap: host 10.0.0.3 scan inconclusive (0 open ports; 1000 filtered: host-unreach)" {
		t.Errorf("fact payload = %v", f)
	}
}

func TestIngestScannerOutputNmapSoftware(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)
	tool, _ := reg.Lookup("ingest_scanner_output")
	in, _ := json.Marshal(map[string]string{"scanner": "nmap", "output": `<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49" extrainfo="(Unix) PHP/7.4.33" method="probed"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/></port>
</ports></host></nmaprun>`})
	if r, err := tool.Run(context.Background(), in); err != nil || r.IsError {
		t.Fatalf("run: %v, %s", err, r.Content)
	}
	if len(ms.inserted) != 3 {
		t.Fatalf("inserted %d assets, want 3", len(ms.inserted))
	}
	want := &Software{Product: "Apache httpd", Version: "2.4.49", ExtraInfo: "(Unix) PHP/7.4.33", CPE: []string{"cpe:/a:apache:http_server:2.4.49"}}
	if got := ms.inserted[1].Software; !reflect.DeepEqual(got, want) {
		t.Errorf("software = %+v, want %+v", got, want)
	}
	if got := ms.inserted[2].Software; got != nil {
		t.Errorf("software without version detection = %+v, want nil", got)
	}
}

// TestIngestScannerOutputNucleiStoresLeads: a nuclei match is imported in the
// lead status, because nobody has reproduced it. prove_goal refuses a lead
// until recorded traffic backs it.
func TestIngestScannerOutputNucleiStoresLeads(t *testing.T) {
	t.Parallel()
	ms := &ingestMockStore{insertedID: 1, addFindID: 1}
	reg := NewRegistry()
	RegisterIngestTools(reg, ms, 1, 1)

	tool, _ := reg.Lookup("ingest_scanner_output")
	nucleiLine := `{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"Remote code execution via Log4j"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api","ip":"93.184.216.34"}`
	r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"scanner": "nuclei",
		"output": %q
	}`, nucleiLine)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.IsError {
		t.Fatalf("expected success, got error: %s", r.Content)
	}
	if len(ms.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(ms.findings))
	}
	if got := ms.findings[0].Status; got != FindingStatusLead {
		t.Errorf("finding status = %q, want %q", got, FindingStatusLead)
	}
}
