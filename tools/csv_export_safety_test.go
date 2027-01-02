package tools

import (
	"encoding/csv"
	"strings"
	"testing"
	"unicode"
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

// assertNoFormulaCells reads text with comma, semicolon and tab as the
// separator, as a quoting CSV reader would and, for semicolon and tab (where
// cells holding a comma stay quoted), as a reader that only splits on the
// separator and line breaks too, and fails if any cell starts a formula.
func assertNoFormulaCells(t *testing.T, label, text string) {
	t.Helper()
	for _, sep := range []rune{',', ';', '\t'} {
		for _, row := range parseCSVWith(t, label, text, sep) {
			for _, cell := range row {
				trimmed := strings.TrimLeftFunc(cell, unicode.IsSpace)
				if trimmed == "" {
					continue
				}
				if r, _ := utf8.DecodeRuneInString(trimmed); isCSVFormula(r) {
					t.Errorf("%s: cell %q read with %q starts a formula", label, cell, string(sep))
				}
			}
		}
		if sep == ',' {
			continue
		}
		for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
			for _, piece := range strings.Split(line, string(sep)) {
				p := strings.TrimLeftFunc(piece, func(r rune) bool { return unicode.IsSpace(r) || r == '"' })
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

// csvCellCases is the same input and expected cell table as csvCellCases in
// web/src/lib/__tests__/export.test.ts, so the Go and web encoders stay equal.
var csvCellCases = [][2]string{
	{"plain text", "plain text"},
	{"a,b", `"a,b"`},
	{`say "hi"`, `"say ""hi"""`},
	{"line1\nline2", "\"line1\nline2\""},
	{" lead", "\" lead\""},
	{"trail ", "trail "},
	{"a;b", "\"a;b\""},
	{"a\tb", "\"a\tb\""},
	{`semi; "quoted"`, `"semi; ""quoted"""`},
	{"x; y", "\"x; y\""},
	{"é=1", "é=1"},
	{"x=1", "x=1"},
	{"full＝width", "full＝width"},
	{"para one\n\npara two", "\"para one\n\npara two\""},
	{"line one\r\nline two", "\"line one\r\nline two\""},
	{"cc, @joe", `"cc, @joe"`},
	{"a, -5 and b", `"a, -5 and b"`},
	{"Steps:\n- open", "\"Steps:\n'- open\""},
	{"x,=1+1", `"x,=1+1"`},
	{"x\r=1+1", "\"x\r'=1+1\""},
	{`x; "=1+1"`, `"x;' ""=1+1"""`},
	{"\ufefflead", "\ufefflead"},
	{"\u0085lead", "\u0085lead"},
	{"x;=1+1", `"x;'=1+1"`},
	{"x; =1+1", `"x;' =1+1"`},
	{`x;"=1+1"`, `"x;'""=1+1"""`},
	{"x\t=1+1", "\"x\t'=1+1\""},
	{"x\n=1+1", "\"x\n'=1+1\""},
	{"=1+1", "'=1+1"},
	{" =1+1", "' =1+1"},
	{`"=1+1"`, `"'""=1+1"""`},
	{"", ""},
}

func TestCSVQuoteCells(t *testing.T) {
	t.Parallel()
	for _, tc := range csvCellCases {
		if got := csvQuote(tc[0]); got != tc[1] {
			t.Errorf("csvQuote(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
}

var messyCSVCells = []string{
	"x;=1+1", "x,=1+1", "x\t=1+1", "x;+1", "x;-1", "x;@SUM(1)", "x;＝1+1",
	"x; =1+1", `x;"=1+1"`, `x; "=1+1"`, "x\n=1+1", "x\r\n=1+1", "x\r=1+1",
	"=1+1", "+1", "-1", "@SUM(1)", "\t=1", "\n=1", "＝1+1", " =1+1", ` "=1+1"`,
	"a;=1;b;+2", "x;;=1+1", "x;\t=1+1", "x;\n=1+1", "x;'-1", "x;＝1;＋2",
	"Steps:\n- open", "Steps:\n -1 done",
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
	"para one\n\npara two", "line one\r\nline two", "cc, @joe", "a, -5 and b",
}

// checkReadBack compares a cell read back with comma: Go's csv.Reader turns a
// CRLF inside a quoted field into LF, so that case checks the bytes written.
func checkReadBack(t *testing.T, out, label, input, got string) {
	t.Helper()
	if strings.Contains(input, "\r\n") {
		if !strings.Contains(out, `"`+strings.ReplaceAll(input, `"`, `""`)+`"`) {
			t.Errorf("%s: %q not written with its CRLF intact", label, input)
		}
		return
	}
	if got != input {
		t.Errorf("%s: %q read back as %q", label, input, got)
	}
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
			checkReadBack(t, out, "findings name", o, rows[i+1][1])
			checkReadBack(t, out, "findings summary", o, rows[i+1][4])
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
			checkReadBack(t, out, "assets page_title", o, rows[i+1][8])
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
			checkReadBack(t, out, "nodes text", o, rows[i+1][3])
		}
	})
	t.Run("activity", func(t *testing.T) {
		var entries []Activity
		for i, o := range ordinaryCSVCells {
			entries = append(entries, Activity{ID: int64(i + 1), ExplorationID: 10, Summary: o, CreatedAt: "2024-01-01 00:00:00"})
		}
		out := activityToCSV(entries)
		rows := parseCSVWith(t, "activity", out, ',')
		for i, o := range ordinaryCSVCells {
			checkReadBack(t, out, "activity summary", o, rows[i+1][7])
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
