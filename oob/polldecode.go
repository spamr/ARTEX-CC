package oob

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Bounds on what one poll keeps in memory. A callback past them is read and
// thrown away, and counted, so the reply is always read as far as the aes_key
// that opens the rest. They are variables so tests can lower them.
var (
	// maxPollItem is the longest base64 callback kept.
	maxPollItem = 4 << 20
	// maxPollBytes is the most base64 kept from one poll.
	maxPollBytes = 256 << 20
	// maxPollItems is the most callbacks kept from one poll.
	maxPollItems = 50000
)

const maxPollField = 4096

// pollReply is an interactsh poll reply: the sealed callbacks, how many were
// left out for their size or number, and the sealed key that opens them.
type pollReply struct {
	items   []string
	skipped int
	aesKey  string
}

// decodePoll reads a poll reply as a stream. encoding/json would buffer each
// callback whole before its size is known, and a cap on the reply would cut off
// the aes_key, which interactsh sends after the callbacks it has by then
// already dropped. Reading stops once both are in hand, since what may follow
// (tlddata) is not used.
func decodePoll(r io.Reader) (pollReply, error) {
	d := pollDecoder{bufio.NewReaderSize(r, 64<<10)}
	var reply pollReply
	if c, err := d.next(); err != nil {
		return reply, err
	} else if c != '{' {
		return reply, errors.New("want a JSON object")
	}
	var haveItems, haveKey bool
	for first := true; ; first = false {
		c, err := d.next()
		if err != nil {
			return reply, err
		}
		if c == '}' {
			if !haveKey {
				return reply, errors.New("no aes_key in the reply") // interactsh always sends one
			}
			return reply, nil
		}
		if !first {
			if c != ',' {
				return reply, unexpected(c)
			}
			if c, err = d.next(); err != nil {
				return reply, err
			}
		}
		if c != '"' {
			return reply, unexpected(c)
		}
		name, _, err := d.str(maxPollField)
		if err != nil {
			return reply, err
		}
		if c, err = d.next(); err != nil {
			return reply, err
		} else if c != ':' {
			return reply, unexpected(c)
		}
		switch name {
		case "data":
			if reply.items, reply.skipped, err = d.items(); err != nil {
				return reply, err
			}
			haveItems = true
		case "aes_key":
			if c, err = d.next(); err != nil {
				return reply, err
			} else if c != '"' {
				return reply, errors.New("aes_key is not a string")
			}
			if reply.aesKey, _, err = d.str(maxPollField); err != nil {
				return reply, err
			}
			haveKey = true
		default:
			if err := d.skip(); err != nil {
				return reply, err
			}
		}
		if haveItems && haveKey {
			return reply, nil
		}
	}
}

type pollDecoder struct{ r *bufio.Reader }

func unexpected(c byte) error { return fmt.Errorf("unexpected %q in the reply", c) }

// next returns the next byte that is not white space. Input that ends here ends
// too early, so io.EOF becomes io.ErrUnexpectedEOF.
func (d pollDecoder) next() (byte, error) {
	for {
		c, err := d.r.ReadByte()
		if err != nil {
			return 0, midway(err)
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c, nil
		}
	}
}

func midway(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// str reads the rest of a string whose opening quote was read. One longer than
// limit is read to its end without being kept, and ok is false.
func (d pollDecoder) str(limit int) (s string, ok bool, err error) {
	var raw []byte
	ok = true
	backslashes := 0 // how many the text so far ends in
	for {
		chunk, err := d.r.ReadSlice('"')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return "", false, midway(err)
		}
		closed := err == nil
		text := chunk
		if closed {
			text = chunk[:len(chunk)-1]
		}
		if kept := bytes.TrimRight(text, `\`); len(kept) > 0 {
			backslashes = len(text) - len(kept)
		} else {
			backslashes += len(text)
		}
		if closed && backslashes%2 == 1 { // an escaped quote
			closed, text, backslashes = false, chunk, 0
		}
		if ok && len(raw)+len(text) > limit {
			ok, raw = false, nil
		}
		if ok {
			raw = append(raw, text...)
		}
		if closed {
			break
		}
	}
	if !ok {
		return "", false, nil
	}
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw), true, nil
	}
	quoted := append(append([]byte{'"'}, raw...), '"')
	if err := json.Unmarshal(quoted, &s); err != nil {
		return "", false, err
	}
	return s, true, nil
}

// items reads the data array, or the null an empty poll sends.
func (d pollDecoder) items() (items []string, skipped int, err error) {
	c, err := d.next()
	if err != nil {
		return nil, 0, err
	}
	if c == 'n' {
		return nil, 0, d.literal()
	}
	if c != '[' {
		return nil, 0, errors.New("data is not an array")
	}
	size := 0
	for first := true; ; first = false {
		if c, err = d.next(); err != nil {
			return nil, skipped, err
		}
		if c == ']' {
			return items, skipped, nil
		}
		if !first {
			if c != ',' {
				return nil, skipped, unexpected(c)
			}
			if c, err = d.next(); err != nil {
				return nil, skipped, err
			}
		}
		if c != '"' {
			if err := d.r.UnreadByte(); err != nil {
				return nil, skipped, err
			}
			if err := d.skip(); err != nil {
				return nil, skipped, err
			}
			skipped++
			continue
		}
		limit := min(maxPollItem, maxPollBytes-size)
		if len(items) >= maxPollItems {
			limit = -1
		}
		item, ok, err := d.str(limit)
		if err != nil {
			return nil, skipped, err
		}
		if !ok {
			skipped++
			continue
		}
		size += len(item)
		items = append(items, item)
	}
}

// skip reads one value of any kind without keeping it.
func (d pollDecoder) skip() error {
	depth := 0
	for {
		c, err := d.next()
		if err != nil {
			return err
		}
		switch c {
		case '"':
			if _, _, err := d.str(-1); err != nil {
				return err
			}
		case '{', '[':
			depth++
			continue
		case '}', ']':
			if depth == 0 {
				return unexpected(c)
			}
			depth--
		case ',', ':':
			if depth == 0 {
				return unexpected(c)
			}
			continue
		default:
			if err := d.literal(); err != nil {
				return err
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// literal reads the rest of a number, true, false or null.
func (d pollDecoder) literal() error {
	for {
		c, err := d.r.ReadByte()
		if err != nil {
			return midway(err)
		}
		switch c {
		case ',', ']', '}', ':', ' ', '\t', '\r', '\n':
			return d.r.UnreadByte()
		}
	}
}
