// Package redact masks secrets in captured messages and tool output with
// ordered rules: builtin rules first, then the operator's. It depends on
// neither the proxy, the store nor the API.
package redact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Limits, mirroring the rewrite engine's (traffic/rewrite).
const (
	MaxBodySize    = 1 << 20 // run time: a larger value a rule selects is replaced by SkippedMarker
	MaxPatternSize = 1 << 10 // compile time: a regex or a mask marker
)

// SkippedMarker replaces a value the engine could not process: larger than
// the size limit, or not decodable. Redaction fails closed, per field.
const SkippedMarker = "[redaction-skipped]"

// KnownMinLength is the shortest known value matched in free text, so a
// short password such as "admin" does not mask every /admin path.
const KnownMinLength = 8

// Location is where in a message a rule applies.
type Location string

const (
	LocHeader   Location = "header"
	LocQuery    Location = "query"
	LocURL      Location = "url"
	LocUserinfo Location = "url.userinfo"
	LocPath     Location = "url.path"
	LocCookie   Location = "cookie"
	LocBody     Location = "body"
	LocJSON     Location = "body:json"
	LocForm     Location = "body:form"
)

var supportedLocations = map[Location]bool{
	LocHeader: true, LocQuery: true, LocURL: true, LocUserinfo: true, LocPath: true,
	LocCookie: true, LocBody: true, LocJSON: true, LocForm: true,
}

// plannedLocations are part of the rule schema but not implemented yet. A rule
// naming one is refused rather than ignored, so it cannot look active.
var plannedLocations = map[Location]bool{
	"body:multipart": true, "body:xml": true, "ws": true, "tcp": true,
	"tool.args": true, "hook.input": true, "meta": true,
}

// keyedLocations name each value, so keys and except_keys apply there.
var keyedLocations = map[Location]bool{
	LocHeader: true, LocQuery: true, LocUserinfo: true, LocCookie: true, LocJSON: true, LocForm: true,
}

// Actions.
const (
	ActionMask    = "mask"
	ActionHash    = "hash"
	ActionPartial = "partial"
	ActionLength  = "length"
	ActionDrop    = "drop"
)

const (
	defaultMarker = "[REDACTED:{type}]"
	defaultType   = "secret"
	defaultKeep   = 4
)

// Rule is one redaction rule. Its matchers combine with AND: the value must be
// in one of the locations In, its key must match Keys (when set) and none of
// ExceptKeys, and its JSON path one of JSONPaths (when set). Regex and Values
// then pick the parts of the value to act on; without them the whole value is
// acted on. A literal value matches only where it is not part of a longer
// word, and values shorter than MinLength are ignored. An Allow rule takes no
// action and exempts the parts it matches from every masking rule; the rest
// of a masked span is still masked, piece by piece.
type Rule struct {
	ID      string   `toml:"id" json:"id"`
	Set     string   `toml:"set" json:"set,omitempty"`
	Enabled *bool    `toml:"enabled" json:"enabled,omitempty"`
	Allow   bool     `toml:"allow" json:"allow,omitempty"`
	In      []string `toml:"in" json:"in"`

	Keys       []string `toml:"keys" json:"keys,omitempty"`
	ExceptKeys []string `toml:"except_keys" json:"except_keys,omitempty"`
	JSONPaths  []string `toml:"json_paths" json:"json_paths,omitempty"`
	Regex      string   `toml:"regex" json:"regex,omitempty"`
	Group      int      `toml:"group" json:"group,omitempty"`
	Values     []string `toml:"values" json:"values,omitempty"`
	MinLength  int      `toml:"min_length" json:"min_length,omitempty"`

	Action    string `toml:"action" json:"action,omitempty"`
	Type      string `toml:"type" json:"type,omitempty"`
	Marker    string `toml:"marker" json:"marker,omitempty"`
	KeepStart int    `toml:"keep_start" json:"keep_start,omitempty"`
	KeepEnd   int    `toml:"keep_end" json:"keep_end,omitempty"`
}

func (r Rule) enabled() bool { return r.Enabled == nil || *r.Enabled }

type ruleFile struct {
	Rules []Rule `toml:"rules" json:"rules"`
}

// ParseTOML reads rules from a TOML document of [[rules]] tables. Unknown keys
// are an error, so a typo cannot silently leave a rule inert.
func ParseTOML(data []byte) ([]Rule, error) {
	var f ruleFile
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return nil, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
	}
	return f.Rules, nil
}

// ParseJSON reads rules from a JSON document {"rules": [...]}. Unknown fields
// are an error.
func ParseJSON(data []byte) ([]Rule, error) {
	var f ruleFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the rules object")
	}
	return f.Rules, nil
}

// Options configure Compile.
type Options struct {
	// HashKey keys the hash action (see LoadKey). Required when a rule hashes.
	HashKey []byte
	// MaxBodySize overrides the run-time size limit when positive.
	MaxBodySize int
	// Cuts returns the places in a value where a tool cut it short, before
	// the mark it left there. The start of a literal value right before such
	// a place is masked too.
	Cuts func(value string) []int
}

type pathSeg struct {
	key   string
	idx   int
	isIdx bool
	any   bool
}

type compiled struct {
	id, set, typ string
	allow        bool
	in           map[Location]bool
	keys, except []string
	paths        [][]pathSeg
	re           *regexp.Regexp
	group        int
	values       []string
	prefixLen    int
	byPrefix     map[string][]int // indexes into values by their first prefixLen bytes
	firstByte    [256]bool
	minLen       int
	action       string
	marker       string
	keepStart    int
	keepEnd      int
}

// valueMatched reports whether the rule picks parts of a value rather than
// acting on the whole of it.
func (c *compiled) valueMatched() bool { return c.re != nil || len(c.values) > 0 }

// Engine applies a compiled rule list. It is immutable and safe for
// concurrent use.
type Engine struct {
	allow    []*compiled
	mask     []*compiled
	keyAllow []*compiled
	keyMask  []*compiled
	key      []byte
	maxBody  int
	done     <-chan struct{}
	cuts     func(string) []int
}

// WithContext returns an engine with the rules of e that stops when ctx ends.
// What it had not finished by then is replaced by SkippedMarker.
func (e *Engine) WithContext(ctx context.Context) *Engine {
	c := *e
	c.done = ctx.Done()
	return &c
}

func ended(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// Compile builds an engine from the builtin rules followed by user. A user
// rule whose id is a builtin's replaces it in place; builtin.artex rules
// cannot be replaced or disabled. Disabled rules are skipped.
func Compile(user []Rule, opts Options) (*Engine, error) {
	return compile(Builtins(), user, opts)
}

func compile(rules, user []Rule, opts Options) (*Engine, error) {
	rules = slices.Clone(rules)
	pos := make(map[string]int, len(rules))
	for i, r := range rules {
		pos[r.ID] = i
	}
	seen := map[string]bool{}
	for i, r := range user {
		label := fmt.Sprintf("rule %d (%q)", i+1, r.ID)
		if r.ID == "" {
			return nil, fmt.Errorf("rule %d: id is required", i+1)
		}
		if !validID(r.ID) {
			return nil, fmt.Errorf("%s: id may hold only letters, digits, '.', '_' and '-'", label)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("%s: duplicate id", label)
		}
		seen[r.ID] = true
		if strings.HasPrefix(r.ID, "builtin.") {
			j, ok := pos[r.ID]
			if !ok {
				return nil, fmt.Errorf("%s: no builtin rule has this id", label)
			}
			if rules[j].Set == setArtex {
				return nil, fmt.Errorf("%s: %s rules cannot be replaced or disabled", label, setArtex)
			}
			rules[j] = r
			continue
		}
		rules = append(rules, r)
	}

	e := &Engine{key: opts.HashKey, maxBody: MaxBodySize, cuts: opts.Cuts}
	if opts.MaxBodySize > 0 {
		e.maxBody = opts.MaxBodySize
	}
	for _, r := range rules {
		if !r.enabled() {
			continue
		}
		c, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		if c.action == ActionHash && len(e.key) == 0 {
			return nil, fmt.Errorf("rule %q: the hash action needs a redaction key", r.ID)
		}
		if c.allow {
			e.allow = append(e.allow, c)
		} else {
			e.mask = append(e.mask, c)
		}
	}
	e.keyAllow, e.keyMask = keyRules(e.allow), keyRules(e.mask)
	return e, nil
}

func validID(id string) bool {
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func compileRule(r Rule) (*compiled, error) {
	c := &compiled{id: r.ID, set: r.Set, typ: r.Type, allow: r.Allow, in: map[Location]bool{}, group: r.Group, minLen: r.MinLength}
	if len(r.In) == 0 {
		return nil, errors.New("in: at least one location is required")
	}
	for _, s := range r.In {
		l := Location(strings.TrimSpace(s))
		switch {
		case supportedLocations[l]:
			c.in[l] = true
		case plannedLocations[l]:
			return nil, fmt.Errorf("in: location %q is not supported yet", s)
		default:
			return nil, fmt.Errorf("in: unknown location %q", s)
		}
	}

	if len(r.Keys) > 0 || len(r.ExceptKeys) > 0 {
		for l := range c.in {
			if !keyedLocations[l] {
				return nil, fmt.Errorf("keys and except_keys do not apply to location %q", l)
			}
		}
	}
	var err error
	if c.keys, err = compileGlobs("keys", r.Keys); err != nil {
		return nil, err
	}
	if c.except, err = compileGlobs("except_keys", r.ExceptKeys); err != nil {
		return nil, err
	}
	if len(r.JSONPaths) > 0 {
		if len(c.in) != 1 || !c.in[LocJSON] {
			return nil, fmt.Errorf("json_paths apply only to location %q", LocJSON)
		}
		for _, p := range r.JSONPaths {
			segs, err := parseJSONPath(p)
			if err != nil {
				return nil, fmt.Errorf("json_paths: %q: %w", p, err)
			}
			c.paths = append(c.paths, segs)
		}
	}

	if r.Regex != "" {
		if len(r.Regex) > MaxPatternSize {
			return nil, fmt.Errorf("regex: pattern longer than %d bytes", MaxPatternSize)
		}
		if c.re, err = regexp.Compile(r.Regex); err != nil {
			return nil, fmt.Errorf("regex: %w", err)
		}
		if r.Group < 0 || r.Group > c.re.NumSubexp() {
			return nil, fmt.Errorf("group: %d is not a group of the regex (it has %d)", r.Group, c.re.NumSubexp())
		}
	} else if r.Group != 0 {
		return nil, errors.New("group needs a regex")
	}
	if r.MinLength < 0 {
		return nil, errors.New("min_length must not be negative")
	}
	if r.MinLength > 0 && len(r.Values) == 0 {
		return nil, errors.New("min_length needs values")
	}
	for _, v := range r.Values {
		if v == "" {
			return nil, errors.New("values: an empty value would match everywhere")
		}
		if len(v) >= r.MinLength {
			c.values = append(c.values, v)
		}
	}
	// Longer values first, so one containing another wins the overlap.
	sort.SliceStable(c.values, func(i, j int) bool { return len(c.values[i]) > len(c.values[j]) })
	c.indexValues()

	if r.Allow {
		if r.Action != "" || r.Marker != "" || r.Type != "" || r.KeepStart != 0 || r.KeepEnd != 0 {
			return nil, errors.New("allow rules take no action, type or marker")
		}
		return c, nil
	}

	c.action = r.Action
	if c.action == "" {
		c.action = ActionMask
	}
	switch c.action {
	case ActionMask, ActionHash, ActionLength:
	case ActionPartial:
		if r.KeepStart < 0 || r.KeepEnd < 0 {
			return nil, errors.New("keep_start and keep_end must not be negative")
		}
		c.keepStart, c.keepEnd = r.KeepStart, r.KeepEnd
		if c.keepStart == 0 && c.keepEnd == 0 {
			c.keepStart, c.keepEnd = defaultKeep, defaultKeep
		}
	case ActionDrop:
		if c.in[LocURL] || c.in[LocPath] {
			return nil, errors.New("drop cannot remove a whole url or url.path; use mask")
		}
	default:
		return nil, fmt.Errorf("action: unknown action %q (use mask, hash, partial, length or drop)", r.Action)
	}
	if c.action != ActionPartial && (r.KeepStart != 0 || r.KeepEnd != 0) {
		return nil, errors.New("keep_start and keep_end apply only to the partial action")
	}
	if r.Marker != "" && c.action != ActionMask && c.action != ActionPartial {
		return nil, errors.New("marker applies only to the mask and partial actions")
	}
	if len(r.Marker) > MaxPatternSize {
		return nil, fmt.Errorf("marker: longer than %d bytes", MaxPatternSize)
	}
	c.marker = r.Marker
	if c.marker == "" {
		c.marker = defaultMarker
	}
	if c.typ == "" {
		c.typ = defaultType
	}
	return c, nil
}

func compileGlobs(field string, in []string) ([]string, error) {
	var out []string
	for _, g := range in {
		g = strings.TrimSpace(g)
		if g == "" {
			return nil, fmt.Errorf("%s: empty pattern", field)
		}
		if len(g) > MaxPatternSize {
			return nil, fmt.Errorf("%s: pattern longer than %d bytes", field, MaxPatternSize)
		}
		out = append(out, strings.ToLower(g))
	}
	return out, nil
}

// globMatch matches s against a lowercased pattern where * is any run of
// characters and ? any one character, case-insensitively.
func globMatch(pattern, s string) bool {
	p, t := []rune(pattern), []rune(strings.ToLower(s))
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// parseJSONPath reads the subset: dotted keys, [*] and .* for any child, [n]
// for an index, and bracket quoting ['a.b'] or ["a.b"] for keys holding dots
// or brackets. A leading $ is optional. Recursive descent (..) is refused:
// keys already match a key at any depth.
func parseJSONPath(p string) ([]pathSeg, error) {
	s := strings.TrimSpace(p)
	s = strings.TrimPrefix(s, "$")
	var segs []pathSeg
	first := true
	for len(s) > 0 {
		switch {
		case s[0] == '[':
			end := strings.IndexByte(s, ']')
			if len(s) > 1 && (s[1] == '\'' || s[1] == '"') {
				key, rest, err := quotedKey(s[1:])
				if err != nil {
					return nil, err
				}
				if !strings.HasPrefix(rest, "]") {
					return nil, errors.New("expected ] after a quoted key")
				}
				segs = append(segs, pathSeg{key: key})
				s = rest[1:]
				break
			}
			if end < 0 {
				return nil, errors.New("unclosed [")
			}
			inner := s[1:end]
			if inner == "*" {
				segs = append(segs, pathSeg{any: true})
			} else {
				n, ok := atoi(inner)
				if !ok {
					return nil, fmt.Errorf("[%s]: use [*], [n] or a quoted key", inner)
				}
				segs = append(segs, pathSeg{idx: n, isIdx: true})
			}
			s = s[end+1:]
		case s[0] == '.' || first:
			if s[0] == '.' {
				s = s[1:]
			}
			n := strings.IndexAny(s, ".[")
			if n < 0 {
				n = len(s)
			}
			name := s[:n]
			if strings.HasPrefix(s, ".") {
				return nil, errors.New("recursive descent (..) is not supported; use keys to match a key at any depth")
			}
			if name == "" {
				return nil, errors.New("empty key")
			}
			if name == "*" {
				segs = append(segs, pathSeg{any: true})
			} else {
				segs = append(segs, pathSeg{key: name})
			}
			s = s[n:]
		default:
			return nil, fmt.Errorf("unexpected %q", s[:1])
		}
		first = false
	}
	if len(segs) == 0 {
		return nil, errors.New("empty path")
	}
	return segs, nil
}

// quotedKey reads a quoted key starting at its opening quote; a backslash
// escapes the next character.
func quotedKey(s string) (key, rest string, err error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return "", "", errors.New("unterminated quoted key")
			}
			i++
			b.WriteByte(s[i])
		case q:
			return b.String(), s[i+1:], nil
		default:
			b.WriteByte(s[i])
		}
	}
	return "", "", errors.New("unterminated quoted key")
}

func atoi(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}
