package store

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// PostgreSQL checks every condition of a filter against each partial index of
// assets, so planning takes time and memory that grow with the square of the
// number of terms.
const (
	maxDSLBytes = 8 << 10
	maxDSLTerms = 200
)

const (
	tokenWord = iota
	tokenQuoted
	tokenOp
	tokenAnd
	tokenOr
	tokenLParen
	tokenRParen
	tokenEOF
)

type token struct {
	kind  int
	value string
}

func tokenize(input string) []token {
	var tokens []token
	runes := []rune(input)
	i := 0
	for i < len(runes) {
		ch := runes[i]
		if unicode.IsSpace(ch) {
			i++
			continue
		}
		if ch == '(' {
			tokens = append(tokens, token{tokenLParen, "("})
			i++
			continue
		}
		if ch == ')' {
			tokens = append(tokens, token{tokenRParen, ")"})
			i++
			continue
		}
		if ch == '|' && i+1 < len(runes) && runes[i+1] == '|' {
			tokens = append(tokens, token{tokenOr, "||"})
			i += 2
			continue
		}
		if ch == '!' && i+1 < len(runes) && runes[i+1] == '=' {
			tokens = append(tokens, token{tokenOp, "!="})
			i += 2
			continue
		}
		if ch == '=' && i+1 < len(runes) && runes[i+1] == '=' {
			tokens = append(tokens, token{tokenOp, "=="})
			i += 2
			continue
		}
		if ch == '=' {
			tokens = append(tokens, token{tokenOp, "="})
			i++
			continue
		}
		if ch == '>' && i+1 < len(runes) && runes[i+1] == '=' {
			tokens = append(tokens, token{tokenOp, ">="})
			i += 2
			continue
		}
		if ch == '>' {
			tokens = append(tokens, token{tokenOp, ">"})
			i++
			continue
		}
		if ch == '<' && i+1 < len(runes) && runes[i+1] == '=' {
			tokens = append(tokens, token{tokenOp, "<="})
			i += 2
			continue
		}
		if ch == '<' {
			tokens = append(tokens, token{tokenOp, "<"})
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote := ch
			i++
			var sb strings.Builder
			for i < len(runes) && runes[i] != quote {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
				}
				sb.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				i++ // closing quote
			}
			tokens = append(tokens, token{tokenQuoted, sb.String()})
			continue
		}
		var sb strings.Builder
		for i < len(runes) && !unicode.IsSpace(runes[i]) &&
			runes[i] != '(' && runes[i] != ')' &&
			runes[i] != '=' && runes[i] != '>' && runes[i] != '<' &&
			runes[i] != '\'' && runes[i] != '"' &&
			(runes[i] != '!' || i+1 >= len(runes) || runes[i+1] != '=') &&
			(runes[i] != '|' || i+1 >= len(runes) || runes[i+1] != '|') {
			sb.WriteRune(runes[i])
			i++
		}
		word := sb.String()
		switch strings.ToUpper(word) {
		case "AND":
			tokens = append(tokens, token{tokenAnd, "AND"})
		case "OR":
			tokens = append(tokens, token{tokenOr, "OR"})
		default:
			tokens = append(tokens, token{tokenWord, word})
		}
	}
	tokens = append(tokens, token{tokenEOF, ""})
	return tokens
}

// Assets keep these two in extra, which is also what list_assets shows. An
// imported bundle's extra can hold any JSON, so a status_code that is not a
// number must not reach the cast.
const (
	pageTitleExpr  = "COALESCE(extra->>'page_title', page_title)"
	statusCodeExpr = "(CASE WHEN jsonb_typeof(extra->'status_code') = 'number' THEN (extra->>'status_code')::numeric ELSE status_code END)"
)

// softwareExpr joins product, version and extra info with spaces, and is empty
// for an asset without software.
const softwareExpr = "concat_ws(' ', extra->'software'->>'product', extra->'software'->>'version', extra->'software'->>'extra_info')"

// Subdomains keep the record type in its column, but older ones and other asset
// types have it only in extra, as it was given.
const recordTypeExpr = `UPPER(BTRIM(COALESCE(record_type, extra->>'record_type'), E' \t\n\r\f\x0B'))`

var fieldToColumn = map[string]string{
	"domain":       "domain",
	"root_domain":  "root_domain",
	"ip":           "ip",
	"url":          "url",
	"page_title":   pageTitleExpr,
	"service_name": "service_name",
	"port":         "port",
	"proto":        `CASE WHEN type = 'service' THEN ` + serviceProto + ` ELSE '' END`,
	"status_code":  statusCodeExpr,
	"technology":   "technology",
	"software":     softwareExpr,
	"task_id":      "task_id",
	"company_id":   "company_id",
	"type":         "type",
	"app_name":     "app_name",
	"method":       "method",
	"service_type": "service_type",
	"icp":          "COALESCE(extra->>'icp', icp)",
	"record_type":  recordTypeExpr,
}

var numericFields = map[string]bool{
	"port":        true,
	"status_code": true,
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)

// contains is an ILIKE pattern for text that holds value.
func contains(value string) string {
	return "%" + likeEscaper.Replace(value) + "%"
}

type dslParser struct {
	tokens    []token
	pos       int
	args      []any
	nextParam int
}

func (p *dslParser) peek() token {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return token{tokenEOF, ""}
}

func (p *dslParser) advance() token {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *dslParser) addParam(v any) string {
	p.nextParam++
	p.args = append(p.args, v)
	return fmt.Sprintf("$%d", p.nextParam)
}

func (p *dslParser) parseExpr() (string, error) {
	left, err := p.parseAnd()
	if err != nil {
		return "", err
	}
	for p.peek().kind == tokenOr {
		p.advance()
		right, err := p.parseAnd()
		if err != nil {
			return "", err
		}
		left = "(" + left + " OR " + right + ")"
	}
	return left, nil
}

func (p *dslParser) parseAnd() (string, error) {
	left, err := p.parseAtom()
	if err != nil {
		return "", err
	}
	for {
		t := p.peek()
		if t.kind == tokenAnd {
			p.advance()
			right, err := p.parseAtom()
			if err != nil {
				return "", err
			}
			left = "(" + left + " AND " + right + ")"
			continue
		}
		if t.kind == tokenWord || t.kind == tokenQuoted || t.kind == tokenLParen {
			right, err := p.parseAtom()
			if err != nil {
				return "", err
			}
			left = "(" + left + " AND " + right + ")"
			continue
		}
		break
	}
	return left, nil
}

func (p *dslParser) parseAtom() (string, error) {
	t := p.peek()
	if t.kind == tokenLParen {
		p.advance()
		expr, err := p.parseExpr()
		if err != nil {
			return "", err
		}
		if p.peek().kind != tokenRParen {
			return "", fmt.Errorf("expected closing parenthesis")
		}
		p.advance()
		return expr, nil
	}
	if t.kind == tokenWord || t.kind == tokenQuoted {
		p.advance()
		op := p.peek()
		if op.kind == tokenOp {
			return p.parseComparison(t.value, op.value)
		}
		return p.bareTextSearch(t.value), nil
	}
	return "", fmt.Errorf("unexpected token: %q", t.value)
}

func (p *dslParser) parseComparison(field, op string) (string, error) {
	p.advance() // consume operator
	val := p.peek()
	if val.kind != tokenWord && val.kind != tokenQuoted {
		return "", fmt.Errorf("expected value after %s%s", field, op)
	}
	p.advance()
	value := val.value

	col, known := fieldToColumn[strings.ToLower(field)]
	if !known {
		return p.bareFieldSearch(field, op, value), nil
	}
	fieldLower := strings.ToLower(field)

	if fieldLower == "url" && (op == "==" || op == "!=") {
		value = NormalizeAssetURL(value)
	}
	if (fieldLower == "method" || fieldLower == "record_type") && (op == "==" || op == "!=") {
		value = strings.ToUpper(value) // compared in upper case
	}
	if fieldLower == "proto" {
		value = strings.ToLower(value) // and this one in lower case
	}

	if fieldLower == "technology" {
		switch op {
		case "=":
			param := p.addParam(contains(value))
			return "EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t ILIKE " + param + ")", nil
		case "==":
			param := p.addParam(value)
			return "EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t = " + param + ")", nil
		case "!=":
			param := p.addParam(contains(value))
			return "NOT EXISTS (SELECT 1 FROM unnest(technologies) t WHERE t ILIKE " + param + ")", nil
		default:
			return "", fmt.Errorf("operator %s not supported for technology", op)
		}
	}

	if fieldLower == "task_id" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return "", fmt.Errorf("task_id requires an integer value")
		}
		param := p.addParam(n)
		switch op {
		case "=", "==":
			return "task_id = " + param, nil
		case "!=":
			return "task_id != " + param, nil
		default:
			return "", fmt.Errorf("operator %s not supported for task_id", op)
		}
	}

	if numericFields[fieldLower] {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return "", fmt.Errorf("%s requires a numeric value", field)
		}
		if fieldLower == "port" && (n < 0 || n > 65535) {
			return "", fmt.Errorf("port must be from 0 to 65535")
		}
		param := p.addParam(n)
		switch op {
		case "=", "==":
			return col + " = " + param, nil
		case "!=":
			return col + " IS DISTINCT FROM " + param, nil
		}
		return col + " " + op + " " + param, nil
	}

	if fieldLower == "company_id" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return "", fmt.Errorf("company_id requires an integer value")
		}
		param := p.addParam(n)
		switch op {
		case "=", "==":
			return col + " = " + param, nil
		case "!=":
			return "(" + col + " IS NULL OR " + col + " != " + param + ")", nil
		default:
			return "", fmt.Errorf("operator %s not supported for company_id", op)
		}
	}

	switch op {
	case "=":
		param := p.addParam(contains(value))
		return col + " ILIKE " + param, nil
	case "==":
		param := p.addParam(value)
		return col + " = " + param, nil
	case "!=":
		param := p.addParam(value)
		return "(" + col + " IS NULL OR " + col + " != " + param + ")", nil
	default:
		return "", fmt.Errorf("operator %s not supported for text field %s", op, field)
	}
}

func (p *dslParser) bareTextSearch(text string) string {
	param := p.addParam(contains(text))
	return "(domain ILIKE " + param +
		" OR ip ILIKE " + param +
		" OR url ILIKE " + param +
		" OR " + pageTitleExpr + " ILIKE " + param + ")"
}

func (p *dslParser) bareFieldSearch(field, op, value string) string {
	combined := field + op + value
	return p.bareTextSearch(combined)
}

// countTerms counts comparisons and bare words.
func countTerms(tokens []token) int {
	n := 0
	for i, t := range tokens {
		if (t.kind == tokenWord || t.kind == tokenQuoted) && (i == 0 || tokens[i-1].kind != tokenOp) {
			n++
		}
	}
	return n
}

func buildDSLWhere(filter string) (string, []any, error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return "TRUE", nil, nil
	}
	if len(filter) > maxDSLBytes {
		return "", nil, fmt.Errorf("%w: it has %d bytes, and at most %d are allowed", tools.ErrFilterTooLarge, len(filter), maxDSLBytes)
	}
	tokens := tokenize(filter)
	if n := countTerms(tokens); n > maxDSLTerms {
		return "", nil, fmt.Errorf("%w: it has %d terms, and at most %d are allowed", tools.ErrFilterTooLarge, n, maxDSLTerms)
	}
	parser := &dslParser{tokens: tokens, nextParam: 0}
	clause, err := parser.parseExpr()
	if err != nil {
		return "", nil, fmt.Errorf("parse filter: %w", err)
	}
	if parser.peek().kind != tokenEOF {
		return "", nil, fmt.Errorf("unexpected trailing input: %q", parser.peek().value)
	}
	return clause, parser.args, nil
}
