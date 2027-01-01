package tools

import (
	"encoding/csv"
	"strings"
	"testing"
	"unicode/utf8"
)

// csvFormulaRunes are the leading characters a spreadsheet can read as a
// formula (OWASP's CSV injection list, including the full-width forms).
const csvFormulaRunes = "=+-@\t\r\n＝＋－＠"

func isCSVFormula(r rune) bool { return strings.ContainsRune(csvFormulaRunes, r) }

func parseCSVWith(t *testing.T, label, text string, sep rune) [][]string {
	t.Helper()
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = sep
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("%s: parse with %q: %v\n%s", label, string(sep), err, text)
	}
	return rows
}

// assertNoFormulaCells reads text as a CSV file with comma, semicolon and tab
// as the separator, both as a quoting CSV reader would and as a reader that
// only splits on the separator and line breaks, and fails if any cell starts
// a formula.
func assertNoFormulaCells(t *testing.T, label, text string) {
	t.Helper()
	for _, sep := range []rune{',', ';', '\t'} {
		for _, row := range parseCSVWith(t, label, text, sep) {
			for _, cell := range row {
				trimmed := strings.TrimLeft(cell, " ")
				if trimmed == "" {
					continue
				}
				if r, _ := utf8.DecodeRuneInString(trimmed); isCSVFormula(r) {
					t.Errorf("%s: cell %q read with %q starts a formula", label, cell, string(sep))
				}
			}
		}
		for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
			for _, piece := range strings.Split(line, string(sep)) {
				p := strings.TrimLeft(piece, " \"")
				if p == "" {
					continue
				}
				if r, _ := utf8.DecodeRuneInString(p); isCSVFormula(r) {
					t.Errorf("%s: splitting on %q without honoring quotes leaves %q starting a formula", label, string(sep), piece)
				}
			}
		}
	}
}

var messyCSVCells = []string{
	"x;=1+1", "x,=1+1", "x\t=1+1", "x;+1", "x;-1", "x;@SUM(1)", "x;＝1+1",
	"x; =1+1", `x;"=1+1"`, `x; "=1+1"`, "x\n=1+1", "x\r\n=1+1", "x\r=1+1",
	"=1+1", "+1", "-1", "@SUM(1)", "\t=1", "\n=1", "＝1+1", " =1+1", ` "=1+1"`,
	"a;=1;b;+2", "x;;=1+1", "x;\t=1+1", "x;'-1", "x;＝1;＋2",
}

func TestFindingExportCSVSafeWithAnySeparator(t *testing.T) {
	t.Parallel()
	var findings []map[string]any
	for i, m := range messyCSVCells {
		findings = append(findings, map[string]any{
			"id": float64(i + 1), "name": m, "severity": "high", "status": m,
			"summary": m, "asset_ids": []any{float64(1), float64(2)},
			"method": m, "path": m, "parameter": m, "operation": m,
		})
	}
	out, err := exportFindingsCSV(findings)
	if err != nil {
		t.Fatal(err)
	}
	assertNoFormulaCells(t, "findings", out)
}

func TestAssetAndNodeExportCSVSafeWithAnySeparator(t *testing.T) {
	t.Parallel()
	var assets []map[string]any
	var nodes []map[string]any
	for i, m := range messyCSVCells {
		assets = append(assets, map[string]any{
			"id": float64(i + 1), "type": m, "domain": m, "ip": m, "url": m,
			"service_name": m, "port": m, "status_code": m, "page_title": m,
		})
		nodes = append(nodes, map[string]any{
			"id": float64(i + 1), "kind": m, "state": m, "created_at": m,
			"payload": map[string]any{"text": m},
		})
	}
	assetsOut, err := exportAssetsCSV(assets)
	if err != nil {
		t.Fatal(err)
	}
	assertNoFormulaCells(t, "assets", assetsOut)
	nodesOut, err := exportNodesCSV(nodes)
	if err != nil {
		t.Fatal(err)
	}
	assertNoFormulaCells(t, "nodes", nodesOut)
}

func TestActivityCSVSafeWithAnySeparator(t *testing.T) {
	t.Parallel()
	var entries []Activity
	for i, m := range messyCSVCells {
		entries = append(entries, Activity{
			ID: int64(i + 1), ExplorationID: 10, Worker: m, Kind: m, Tool: m,
			Summary: m, Detail: m, CreatedAt: "2024-01-01 00:00:00",
		})
	}
	assertNoFormulaCells(t, "activity", activityToCSV(entries))
}

var ordinaryCSVCells = []string{
	"plain text", "a,b", `say "hi"`, "line1\nline2", " lead", "trail ", "a;b",
	"a\tb", `semi; "quoted"`, "x; y", "é=1", "x=1", "full＝width", "a;b;c", "end;",
}

func TestCSVExportsKeepOrdinaryTextWithComma(t *testing.T) {
	t.Parallel()
	t.Run("findings", func(t *testing.T) {
		var findings []map[string]any
		for i, o := range ordinaryCSVCells {
			findings = append(findings, map[string]any{"id": float64(i + 1), "name": o, "summary": o})
		}
		out, err := exportFindingsCSV(findings)
		if err != nil {
			t.Fatal(err)
		}
		rows := parseCSVWith(t, "findings", out, ',')
		for i, o := range ordinaryCSVCells {
			if got := rows[i+1][1]; got != o {
				t.Errorf("name %q read back as %q", o, got)
			}
			if got := rows[i+1][4]; got != o {
				t.Errorf("summary %q read back as %q", o, got)
			}
		}
	})
	t.Run("assets", func(t *testing.T) {
		var assets []map[string]any
		for i, o := range ordinaryCSVCells {
			assets = append(assets, map[string]any{"id": float64(i + 1), "page_title": o})
		}
		out, err := exportAssetsCSV(assets)
		if err != nil {
			t.Fatal(err)
		}
		rows := parseCSVWith(t, "assets", out, ',')
		for i, o := range ordinaryCSVCells {
			if got := rows[i+1][8]; got != o {
				t.Errorf("page_title %q read back as %q", o, got)
			}
		}
	})
	t.Run("nodes", func(t *testing.T) {
		var nodes []map[string]any
		for i, o := range ordinaryCSVCells {
			nodes = append(nodes, map[string]any{"id": float64(i + 1), "payload": map[string]any{"text": o}})
		}
		out, err := exportNodesCSV(nodes)
		if err != nil {
			t.Fatal(err)
		}
		rows := parseCSVWith(t, "nodes", out, ',')
		for i, o := range ordinaryCSVCells {
			if got := rows[i+1][3]; got != o {
				t.Errorf("text %q read back as %q", o, got)
			}
		}
	})
	t.Run("activity", func(t *testing.T) {
		var entries []Activity
		for i, o := range ordinaryCSVCells {
			entries = append(entries, Activity{ID: int64(i + 1), ExplorationID: 10, Summary: o, CreatedAt: "2024-01-01 00:00:00"})
		}
		rows := parseCSVWith(t, "activity", activityToCSV(entries), ',')
		for i, o := range ordinaryCSVCells {
			if got := rows[i+1][7]; got != o {
				t.Errorf("summary %q read back as %q", o, got)
			}
		}
	})
}

// A cell holding a semicolon or tab is written in double quotes, so a reader
// that takes either as its list separator sees a quoted cell.
func TestCSVExportsQuoteSemicolonAndTab(t *testing.T) {
	t.Parallel()
	findings, err := exportFindingsCSV([]map[string]any{{"id": float64(1), "name": "a;b", "summary": "c\td"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "1,\"a;b\",,,\"c\td\",,\n"; !strings.HasSuffix(findings, want) {
		t.Errorf("findings row = %q, want it to end with %q", findings, want)
	}
	activity := activityToCSV([]Activity{{ID: 1, ExplorationID: 10, Summary: "a;b", Detail: "a\tb", CreatedAt: "2024-01-01 00:00:00"}})
	if want := "1,10,0,,,,false,\"a;b\",\"a\tb\",2024-01-01 00:00:00\n"; !strings.HasSuffix(activity, want) {
		t.Errorf("activity row = %q, want it to end with %q", activity, want)
	}
}
