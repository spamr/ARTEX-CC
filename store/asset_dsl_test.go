package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestTokenize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  []token
	}{
		{
			"empty",
			"",
			[]token{{tokenEOF, ""}},
		},
		{
			"single word",
			"example",
			[]token{{tokenWord, "example"}, {tokenEOF, ""}},
		},
		{
			"field=value",
			"domain=example.com",
			[]token{{tokenWord, "domain"}, {tokenOp, "="}, {tokenWord, "example.com"}, {tokenEOF, ""}},
		},
		{
			"field==value",
			"type==service",
			[]token{{tokenWord, "type"}, {tokenOp, "=="}, {tokenWord, "service"}, {tokenEOF, ""}},
		},
		{
			"field!=value",
			"type!=ip",
			[]token{{tokenWord, "type"}, {tokenOp, "!="}, {tokenWord, "ip"}, {tokenEOF, ""}},
		},
		{
			"greater/less operators",
			"port>80 port<443 port>=8080 port<=9090",
			[]token{
				{tokenWord, "port"}, {tokenOp, ">"}, {tokenWord, "80"},
				{tokenWord, "port"}, {tokenOp, "<"}, {tokenWord, "443"},
				{tokenWord, "port"}, {tokenOp, ">="}, {tokenWord, "8080"},
				{tokenWord, "port"}, {tokenOp, "<="}, {tokenWord, "9090"},
				{tokenEOF, ""},
			},
		},
		{
			"quoted value",
			`domain="example.com"`,
			[]token{{tokenWord, "domain"}, {tokenOp, "="}, {tokenQuoted, "example.com"}, {tokenEOF, ""}},
		},
		{
			"single-quoted value",
			`domain='example.com'`,
			[]token{{tokenWord, "domain"}, {tokenOp, "="}, {tokenQuoted, "example.com"}, {tokenEOF, ""}},
		},
		{
			"AND keyword",
			"a AND b",
			[]token{{tokenWord, "a"}, {tokenAnd, "AND"}, {tokenWord, "b"}, {tokenEOF, ""}},
		},
		{
			"OR keyword",
			"a OR b",
			[]token{{tokenWord, "a"}, {tokenOr, "OR"}, {tokenWord, "b"}, {tokenEOF, ""}},
		},
		{
			"|| operator",
			"a || b",
			[]token{{tokenWord, "a"}, {tokenOr, "||"}, {tokenWord, "b"}, {tokenEOF, ""}},
		},
		{
			"parentheses",
			"(a OR b)",
			[]token{{tokenLParen, "("}, {tokenWord, "a"}, {tokenOr, "OR"}, {tokenWord, "b"}, {tokenRParen, ")"}, {tokenEOF, ""}},
		},
		{
			"escaped quote",
			`"hello\"world"`,
			[]token{{tokenQuoted, `hello"world`}, {tokenEOF, ""}},
		},
		{
			"case insensitive keywords",
			"and or",
			[]token{{tokenAnd, "AND"}, {tokenOr, "OR"}, {tokenEOF, ""}},
		},
		{
			"! without =",
			"! status! /#!/login a!=b !=",
			[]token{
				{tokenWord, "!"}, {tokenWord, "status!"}, {tokenWord, "/#!/login"},
				{tokenWord, "a"}, {tokenOp, "!="}, {tokenWord, "b"}, {tokenOp, "!="}, {tokenEOF, ""},
			},
		},
		{
			"| alone",
			"| a|b",
			[]token{{tokenWord, "|"}, {tokenWord, "a|b"}, {tokenEOF, ""}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tokenize(tt.input)
			if len(got) != len(tt.want) {
				t.Fatalf("tokenize(%q) returned %d tokens, want %d\ngot:  %v\nwant: %v", tt.input, len(got), len(tt.want), got, tt.want)
			}
			for i := range tt.want {
				if got[i].kind != tt.want[i].kind || got[i].value != tt.want[i].value {
					t.Errorf("token[%d]: got {kind:%d, value:%q}, want {kind:%d, value:%q}",
						i, got[i].kind, got[i].value, tt.want[i].kind, tt.want[i].value)
				}
			}
		})
	}
}

func TestBuildDSLWhere(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		filter    string
		wantSQL   string
		wantArgs  int
		wantError bool
	}{
		{"empty", "", "TRUE", 0, false},
		{"whitespace only", "   ", "TRUE", 0, false},
		{
			"bare word search",
			"example",
			"(domain ILIKE $1 OR ip ILIKE $1 OR url ILIKE $1 OR " + pageTitleExpr + " ILIKE $1)",
			1,
			false,
		},
		{
			"domain ilike",
			"domain=example",
			"domain ILIKE $1",
			1,
			false,
		},
		{
			"domain exact",
			"domain==example.com",
			"domain = $1",
			1,
			false,
		},
		{
			"domain not equal",
			"domain!=example.com",
			"(domain IS NULL OR domain != $1)",
			1,
			false,
		},
		{
			"type exact",
			"type=service",
			"type ILIKE $1",
			1,
			false,
		},
		{
			"port numeric",
			"port=80",
			"port = $1",
			1,
			false,
		},
		{
			"port greater than",
			"port>80",
			"port > $1",
			1,
			false,
		},
		{
			"port not numeric",
			"port=abc",
			"",
			0,
			true,
		},
		{
			"status_code numeric",
			"status_code=200",
			statusCodeExpr + " = $1",
			1,
			false,
		},
		{
			"technology ilike",
			"technology=nginx",
			"EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t ILIKE $1)",
			1,
			false,
		},
		{
			"technology exact",
			"technology==Nginx",
			"EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t = $1)",
			1,
			false,
		},
		{
			"technology not equal",
			"technology!=Nginx",
			"NOT EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t ILIKE $1)",
			1,
			false,
		},
		{
			"task_id",
			"task_id=42",
			"task_id = $1",
			1,
			false,
		},
		{
			"task_id not equal",
			"task_id!=42",
			"task_id != $1",
			1,
			false,
		},
		{
			"task_id non-numeric",
			"task_id=abc",
			"",
			0,
			true,
		},
		{
			"company_id",
			"company_id=1",
			"company_id = $1",
			1,
			false,
		},
		{
			"company_id not equal",
			"company_id!=1",
			"(company_id IS NULL OR company_id != $1)",
			1,
			false,
		},
		{
			"implicit AND",
			"domain=example type=service",
			"(domain ILIKE $1 AND type ILIKE $2)",
			2,
			false,
		},
		{
			"explicit AND",
			"domain=example AND type=service",
			"(domain ILIKE $1 AND type ILIKE $2)",
			2,
			false,
		},
		{
			"OR expression",
			"domain=foo OR domain=bar",
			"(domain ILIKE $1 OR domain ILIKE $2)",
			2,
			false,
		},
		{
			"|| expression",
			"domain=foo || domain=bar",
			"(domain ILIKE $1 OR domain ILIKE $2)",
			2,
			false,
		},
		{
			"parenthesized expression",
			"(domain=foo OR domain=bar) type=service",
			"((domain ILIKE $1 OR domain ILIKE $2) AND type ILIKE $3)",
			3,
			false,
		},
		{
			"unknown field becomes bare search",
			"custom=val",
			"(domain ILIKE $1 OR ip ILIKE $1 OR url ILIKE $1 OR " + pageTitleExpr + " ILIKE $1)",
			1,
			false,
		},
		{
			"unclosed paren",
			"(domain=foo",
			"",
			0,
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sql, args, err := buildDSLWhere(tt.filter)
			if tt.wantError {
				if err == nil {
					t.Fatalf("expected error, got sql=%q args=%v", sql, args)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if sql != tt.wantSQL {
				t.Errorf("sql:\n  got:  %s\n  want: %s", sql, tt.wantSQL)
			}
			if len(args) != tt.wantArgs {
				t.Errorf("args count: got %d, want %d (args=%v)", len(args), tt.wantArgs, args)
			}
		})
	}
}

func TestBuildDSLWhereTrailingInput(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("domain=foo )")
	if err == nil {
		t.Error("expected error for trailing input")
	}
}

func TestBuildDSLWhereExpectedValue(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("domain=")
	if err == nil {
		t.Error("expected error for missing value after operator")
	}
}

func TestBuildDSLWhereTechnologyUnsupportedOp(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("technology>foo")
	if err == nil {
		t.Error("expected error for unsupported operator on technology field")
	}
}

func TestBuildDSLWhereTextFieldUnsupportedOp(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("domain>foo")
	if err == nil {
		t.Error("expected error for > operator on text field")
	}
}

func TestBuildDSLWhereStatusCodeRange(t *testing.T) {
	t.Parallel()
	sql, args, err := buildDSLWhere("status_code>399")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sql != statusCodeExpr+" > $1" {
		t.Errorf("sql = %q, want %q", sql, statusCodeExpr+" > $1")
	}
	if len(args) != 1 {
		t.Errorf("args count = %d, want 1", len(args))
	}
}

func TestBuildDSLWherePortRange(t *testing.T) {
	t.Parallel()
	for _, filter := range []string{"port=99999999999", "port!=65536", "port>-1"} {
		if _, _, err := buildDSLWhere(filter); err == nil || !strings.Contains(err.Error(), "port must be from 0 to 65535") {
			t.Errorf("%s: error %v, want the port range", filter, err)
		}
	}
	if _, _, err := buildDSLWhere("port<=65535"); err != nil {
		t.Error(err)
	}
}

func TestBuildDSLWhereStatusCodeNonNumeric(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("status_code=abc")
	if err == nil {
		t.Error("expected error for non-numeric status_code")
	}
}

func TestBuildDSLWhereTaskIDUnsupportedOp(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("task_id>5")
	if err == nil {
		t.Error("expected error for > operator on task_id")
	}
}

func TestBuildDSLWhereCompanyIDUnsupportedOp(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("company_id>5")
	if err == nil {
		t.Error("expected error for > operator on company_id")
	}
}

func TestBuildDSLWhereCompanyIDNonNumeric(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("company_id=abc")
	if err == nil {
		t.Error("expected error for non-numeric company_id")
	}
}

func TestBuildDSLWhereTaskIDNonNumeric(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("task_id=abc")
	if err == nil {
		t.Error("expected error for non-numeric task_id")
	}
}

func TestBuildDSLWhereUnexpectedRParen(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere(")")
	if err == nil {
		t.Error("expected error for unexpected RParen token")
	}
}

func TestBuildDSLWhereANDAtStart(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("AND domain=foo")
	if err == nil {
		t.Error("expected error for AND at start")
	}
}

func TestBuildDSLWhereORAtStart(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("OR domain=foo")
	if err == nil {
		t.Error("expected error for OR at start")
	}
}

func TestBuildDSLWherePortNumericOps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input   string
		wantSQL string
	}{
		{"port==443", "port = $1"},
		{"port!=80", "port IS DISTINCT FROM $1"},
		{"status_code!=404", statusCodeExpr + " IS DISTINCT FROM $1"},
		{"port<1024", "port < $1"},
		{"port>=8080", "port >= $1"},
		{"port<=9090", "port <= $1"},
	} {
		sql, _, err := buildDSLWhere(tc.input)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.input, err)
			continue
		}
		if sql != tc.wantSQL {
			t.Errorf("%s: sql = %q, want %q", tc.input, sql, tc.wantSQL)
		}
	}
}

func TestBuildDSLWhereQuotedBareSearch(t *testing.T) {
	t.Parallel()
	sql, _, err := buildDSLWhere(`"hello world"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "(domain ILIKE $1 OR ip ILIKE $1 OR url ILIKE $1 OR " + pageTitleExpr + " ILIKE $1)"
	if sql != want {
		t.Errorf("sql = %q, want %q", sql, want)
	}
}

func TestBuildDSLWhereOrErrorPropagation(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("domain=foo OR )")
	if err == nil {
		t.Error("expected error for OR followed by RParen")
	}
}

func TestBuildDSLWhereNestedError(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("(domain=foo AND )")
	if err == nil {
		t.Error("expected error for AND followed by RParen inside parens")
	}
}

func TestBuildDSLWhereImplicitANDError(t *testing.T) {
	t.Parallel()
	_, _, err := buildDSLWhere("domain=foo (")
	if err == nil {
		t.Error("expected error for unclosed paren in implicit AND")
	}
}

func TestBuildDSLWhereCompanyIDExact(t *testing.T) {
	t.Parallel()
	sql, _, err := buildDSLWhere("company_id==5")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sql != "company_id = $1" {
		t.Errorf("sql = %q, want %q", sql, "company_id = $1")
	}
}

func TestBuildDSLWhereTaskIDExact(t *testing.T) {
	t.Parallel()
	sql, _, err := buildDSLWhere("task_id==10")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sql != "task_id = $1" {
		t.Errorf("sql = %q, want %q", sql, "task_id = $1")
	}
}

func TestBuildDSLWhereURLExactNormalized(t *testing.T) {
	t.Parallel()
	sql, args, err := buildDSLWhere(`url=="HTTPS://u:p@Example.com:443/Admin"`)
	if err != nil {
		t.Fatalf("buildDSLWhere: %v", err)
	}
	if sql != "url = $1" {
		t.Errorf("sql = %q, want %q", sql, "url = $1")
	}
	if len(args) != 1 || args[0] != "https://example.com/Admin" {
		t.Errorf("args = %v, want [https://example.com/Admin]", args)
	}
}

func TestBuildDSLWhereListedFields(t *testing.T) {
	t.Parallel()
	for dsl, want := range map[string]string{
		"app_name=shop":      "app_name ILIKE $1",
		"method==GET":        "method = $1",
		"service_type!=http": "(service_type IS NULL OR service_type != $1)",
		"software=nginx":     softwareExpr + " ILIKE $1",
		"software!=nginx":    "(" + softwareExpr + " IS NULL OR " + softwareExpr + " != $1)",
		"icp=12345":          "COALESCE(extra->>'icp', icp) ILIKE $1",
		"record_type==CNAME": recordTypeExpr + " = $1",
	} {
		sql, args, err := buildDSLWhere(dsl)
		if err != nil {
			t.Errorf("%s: %v", dsl, err)
			continue
		}
		if sql != want || len(args) != 1 {
			t.Errorf("%s: sql = %q (args %d), want %q", dsl, sql, len(args), want)
		}
	}
}

// Endpoint methods and record types are compared in upper case, so an exact
// match has to follow.
func TestBuildDSLWhereExactMatchIgnoresCase(t *testing.T) {
	t.Parallel()
	for dsl, want := range map[string]string{
		"method==get": "GET", "method!=get": "GET",
		"record_type==cname": "CNAME", "record_type!=cname": "CNAME",
	} {
		_, args, err := buildDSLWhere(dsl)
		if err != nil {
			t.Fatalf("%s: %v", dsl, err)
		}
		if len(args) != 1 || args[0] != want {
			t.Errorf("%s: args = %v, want [%s]", dsl, args, want)
		}
	}
}

func TestListAssetsFiltersOnListedFields(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, _ := testEngagement(t, s, "dsl-fields")

	ids := map[string]int64{}
	for name, in := range map[string]tools.AssetInput{
		"endpoint":  {Type: AssetEndpoint, URL: fmt.Sprintf("http://dsl-fields-%d.invalid/a", taskID), Method: "get"},
		"app":       {Type: AssetApp, AppName: fmt.Sprintf("dsl-fields-app-%d", taskID), ICP: "ICP-dsl-12345"},
		"subdomain": {Type: AssetSubdomain, Domain: fmt.Sprintf("www.dsl-fields-%d.invalid", taskID), RecordType: "CNAME"},
		"service": {Type: AssetService, URL: fmt.Sprintf("http://dsl-fields-%d.invalid/", taskID), Software: &tools.Software{
			Product: "Apache httpd", Version: "2.4.41", ExtraInfo: "(Ubuntu) PHP/7.4.3", CPE: []string{"cpe:/a:apache:http_server:2.4.41"}}},
	} {
		id, err := s.InsertAsset(ctx, taskID, in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ids[name] = id
	}

	for dsl, want := range map[string]string{
		`method=GET`:                "endpoint",
		`method==get`:               "endpoint",
		`app_name="dsl-fields-app"`: "app",
		`icp=dsl-12345`:             "app",
		`record_type==CNAME`:        "subdomain",
		`software="httpd 2.4.41"`:   "service",
		`software=php/7.4`:          "service",
		// The product is "Apache httpd", so the parts match only separately.
		`software=Apache AND software=2.4.41`:                "service",
		`software=php AND software=7.4.3`:                    "service",
		`software=="Apache httpd 2.4.41 (Ubuntu) PHP/7.4.3"`: "service",
	} {
		got, total, err := s.ListAssets(ctx, tools.AssetFilter{DSL: dsl, TaskID: taskID})
		if err != nil {
			t.Errorf("%s: %v", dsl, err)
			continue
		}
		if total != 1 || len(got) != 1 || got[0].ID != ids[want] {
			t.Errorf("%s: got %d assets (total %d), want the %s", dsl, len(got), total, want)
		}
	}

	// Assets with no software are not equal to any, and hold nothing to match.
	for dsl, want := range map[string]int{
		`software!="Apache httpd 2.4.41 (Ubuntu) PHP/7.4.3"`: 3,
		`software!=nginx`:                     4,
		`software=product`:                    0,
		`software="Apache 2.4.41"`:            0,
		`software=Apache AND software=2.4.49`: 0,
		`software=http_server`:                0,
	} {
		if _, total, err := s.ListAssets(ctx, tools.AssetFilter{DSL: dsl, TaskID: taskID}); err != nil || total != want {
			t.Errorf("%s: total = %d, %v, want %d", dsl, total, err, want)
		}
	}
}

// An imported bundle can hold any JSON where software belongs. It must not
// break a query, and a real value must come through an export and import.
func TestSoftwareImportedShapes(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	host := fmt.Sprintf("software-shapes-%d.invalid", time.Now().UnixNano())
	data := &tools.EngagementExport{Version: 1, Goal: "software shapes"}
	for i, sw := range []any{
		map[string]any{"product": "nginx", "version": "1.18.0", "cpe": []any{"cpe:/a:igor_sysoev:nginx:1.18.0"}},
		map[string]any{"product": "nginx"}, "nginx", 7.0, true, nil, []any{"nginx"}, map[string]any{"product": map[string]any{"a": 1.0}},
	} {
		data.Assets = append(data.Assets, map[string]any{"id": float64(i + 1), "type": AssetService, "service_type": "http",
			"url": fmt.Sprintf("http://%s/%d", host, i), "extra": map[string]any{"software": sw}})
	}
	for range 2 {
		taskID, _, err := s.ImportEngagementData(ctx, data)
		if err != nil {
			t.Fatal(err)
		}
		for dsl, want := range map[string]int{
			`software=nginx`:           2,
			`software==nginx`:          1,
			`software=="nginx 1.18.0"`: 1,
			`software!=nginx`:          7,
			`type==service`:            8,
		} {
			got, total, err := s.ListAssets(ctx, tools.AssetFilter{DSL: dsl, TaskID: taskID})
			if err != nil || total != want {
				t.Fatalf("%s: total = %d, %v, want %d", dsl, total, err, want)
			}
			if dsl == `software=="nginx 1.18.0"` {
				if sw := fmt.Sprint(got[0].Data["software"]); sw != "map[cpe:[cpe:/a:igor_sysoev:nginx:1.18.0] product:nginx version:1.18.0]" {
					t.Errorf("software = %s", sw)
				}
			}
		}
		// The second round imports what the first one exports.
		if data, err = s.ExportEngagementData(ctx, taskID); err != nil {
			t.Fatal(err)
		}
	}
}
