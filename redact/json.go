package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// jnode is a JSON value that keeps object member order, duplicate keys and
// the original text of every literal, so a redacted document differs from
// the original only where it was redacted.
type jnode struct {
	kind byte   // '{', '[', 's' (string) or 'v' (number, bool or null)
	text string // decoded string, or the literal of a 'v'
	raw  string // original literal of a scalar; empty for a new value
	keys []string
	raws []string // original literals of keys
	kids []*jnode
}

type jsonParser struct {
	dec  *json.Decoder
	b    []byte
	off  int64
	done <-chan struct{}
}

// token returns the next token and its original text.
func (p *jsonParser) token() (json.Token, string, error) {
	if ended(p.done) {
		return nil, "", errors.New("stopped")
	}
	tok, err := p.dec.Token()
	if err != nil {
		return nil, "", err
	}
	end := p.dec.InputOffset()
	raw := bytes.TrimLeft(p.b[p.off:end], " \t\r\n,:")
	p.off = end
	return tok, string(raw), nil
}

func parseJSON(b []byte, done <-chan struct{}) (*jnode, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	p := &jsonParser{dec: dec, b: b, done: done}
	n, err := p.value()
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	return n, nil
}

func (p *jsonParser) value() (*jnode, error) {
	tok, raw, err := p.token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		n := &jnode{kind: byte(t)}
		for p.dec.More() {
			if t == '{' {
				k, kraw, err := p.token()
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, k.(string))
				n.raws = append(n.raws, kraw)
			}
			kid, err := p.value()
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, kid)
		}
		if _, _, err := p.token(); err != nil {
			return nil, err
		}
		return n, nil
	case string:
		return &jnode{kind: 's', text: t, raw: raw}, nil
	default:
		return &jnode{kind: 'v', text: raw, raw: raw}, nil
	}
}

func (n *jnode) encode(b *bytes.Buffer) {
	switch n.kind {
	case 's', 'v':
		if n.raw != "" {
			b.WriteString(n.raw)
			break
		}
		s, _ := json.Marshal(n.text)
		b.Write(s)
	default:
		b.WriteByte(n.kind)
		for i, kid := range n.kids {
			if i > 0 {
				b.WriteByte(',')
			}
			if n.kind == '{' {
				b.WriteString(n.raws[i])
				b.WriteByte(':')
			}
			kid.encode(b)
		}
		if n.kind == '{' {
			b.WriteByte('}')
		} else {
			b.WriteByte(']')
		}
	}
}

// JSON applies the body:json rules. Rules match scalar values by the key of
// their member (array elements take the key of the array) and their path. A
// rule with a regex or values and none of keys, except_keys or json_paths
// also matches object keys; one that drops a key drops its member, and keys
// that come out equal are numbered. A rule
// that matches an object or array by key or path alone, with no regex or
// values, acts on the whole of it as compact JSON text. A body that is too
// large or not JSON is replaced by SkippedMarker when any body:json rule
// exists. An unchanged body is returned as given; a changed one is compact.
func (e *Engine) JSON(body []byte) ([]byte, Report) {
	if !e.uses(LocJSON) {
		return body, Report{}
	}
	if len(body) > e.maxBody {
		return []byte(SkippedMarker), Report{Skipped: 1}
	}
	root, err := parseJSON(body, e.done)
	if err != nil {
		return []byte(SkippedMarker), Report{Skipped: 1}
	}
	var rep Report
	if out, drop := e.walk(root, "", nil, &rep); drop {
		root = &jnode{kind: 'v', text: "null", raw: "null"}
	} else {
		root = out
	}
	if ended(e.done) {
		return []byte(SkippedMarker), Report{Skipped: 1}
	}
	if rep.Redacted+rep.Skipped == 0 {
		return body, rep
	}
	var b bytes.Buffer
	root.encode(&b)
	return b.Bytes(), rep
}

// walk returns the redacted node, or drop when it is to be removed.
func (e *Engine) walk(n *jnode, key string, path []pathSeg, rep *Report) (*jnode, bool) {
	if ended(e.done) {
		return nil, true
	}
	if n.kind == 's' || n.kind == 'v' {
		out, drop, r := e.field(LocJSON, key, path, n.text)
		rep.add(r)
		if drop {
			return nil, true
		}
		if r.Redacted+r.Skipped == 0 {
			return n, false
		}
		return &jnode{kind: 's', text: out}, false
	}

	if path != nil {
		if e.wholeAllowed(key, path) {
			return n, false
		}
		if whole := e.wholeMask(key, path); len(whole) > 0 {
			var b bytes.Buffer
			n.encode(&b)
			out, drop, r := e.apply(whole, nil, b.String())
			rep.add(r)
			if drop {
				return nil, true
			}
			return &jnode{kind: 's', text: out}, false
		}
	}

	var keys, raws []string
	var kids []*jnode
	var masked []bool
	for i, kid := range n.kids {
		k := key
		seg := pathSeg{idx: i, isIdx: true}
		var name, raw string
		if n.kind == '{' {
			k = n.keys[i]
			seg = pathSeg{key: k}
			out, drop, r := e.apply(e.keyMask, e.keyAllow, k)
			rep.add(r)
			if drop {
				continue
			}
			name, raw = k, n.raws[i]
			if r.Redacted+r.Skipped > 0 {
				name = out
			}
		}
		out, drop := e.walk(kid, k, append(path, seg), rep)
		if drop {
			continue
		}
		if n.kind == '{' {
			masked = append(masked, name != k)
			keys = append(keys, name)
			raws = append(raws, raw)
		}
		kids = append(kids, out)
	}
	numberKeys(keys, raws, masked)
	return &jnode{kind: n.kind, keys: keys, raws: raws, kids: kids}, false
}

// numberKeys adds " (2)", " (3)" and so on to each masked key that equals
// another key of the object, since JSON parsers keep one value per key.
func numberKeys(keys, raws []string, masked []bool) {
	if !slices.Contains(masked, true) {
		return
	}
	used := make(map[string]bool, len(keys))
	for i, k := range keys {
		if !masked[i] {
			used[k] = true
		}
	}
	last := map[string]int{}
	for i, base := range keys {
		if !masked[i] {
			continue
		}
		for used[keys[i]] {
			last[base]++
			keys[i] = fmt.Sprintf("%s (%d)", base, last[base]+1)
		}
		used[keys[i]] = true
		b, _ := json.Marshal(keys[i])
		raws[i] = string(b)
	}
}

// keyRules returns the body:json rules that match object keys.
func keyRules(rules []*compiled) []*compiled {
	var out []*compiled
	for _, c := range rules {
		if c.in[LocJSON] && c.valueMatched() && len(c.keys) == 0 && len(c.except) == 0 && len(c.paths) == 0 {
			out = append(out, c)
		}
	}
	return out
}

func (e *Engine) wholeAllowed(key string, path []pathSeg) bool {
	for _, c := range e.allow {
		if !c.valueMatched() && c.selects(LocJSON, key, path) {
			return true
		}
	}
	return false
}

func (e *Engine) wholeMask(key string, path []pathSeg) []*compiled {
	var out []*compiled
	for _, c := range e.mask {
		if !c.valueMatched() && c.selects(LocJSON, key, path) {
			out = append(out, c)
		}
	}
	return out
}
