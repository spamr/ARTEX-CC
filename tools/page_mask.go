package tools

import (
	"context"
	"fmt"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
)

type pageMaskKey struct{}

// WithPageMask has the tools mask stored passwords in what a target sent before
// they cut a page out of it or write out hidden characters. The masking of whole
// results recognizes none of them afterwards. engine returns nil when there is
// nothing to mask.
func WithPageMask(ctx context.Context, engine func(context.Context) (*redact.Engine, error)) context.Context {
	return context.WithValue(ctx, pageMaskKey{}, engine)
}

// pageMask masks passwords in a page, also those that cross an edge of it.
type pageMask struct {
	engine *redact.Engine
	margin int64 // how much text beside the page apply needs, 0 for none
}

func newPageMask(ctx context.Context) (pageMask, error) {
	engine, ok := ctx.Value(pageMaskKey{}).(func(context.Context) (*redact.Engine, error))
	if !ok {
		return pageMask{}, nil
	}
	e, err := engine(ctx)
	if e == nil || err != nil {
		return pageMask{}, err
	}
	const boundary = 8 // an escape or a character that decides where a token starts
	return pageMask{e, int64(e.LongestValue() + boundary)}, nil
}

// apply returns page, which stands between before and after in the text.
func (m pageMask) apply(before, page, after []byte) []byte {
	if m.engine == nil || len(page) == 0 {
		return page
	}
	text := string(before) + string(page) + string(after)
	return []byte(m.engine.Page(text, len(before), len(before)+len(page)))
}

// start returns the first limit characters of text, masked and then with hidden
// characters written out.
func (m pageMask) start(text string, limit int) string {
	page := firstChars(text, limit)
	after := text[len(page):]
	out := printableBytes(m.apply(nil, []byte(page), []byte(after[:min(len(after), int(m.margin))])))
	if after == "" && utf8.RuneCountInString(out) <= limit {
		return out
	}
	return firstChars(out, limit) + fmt.Sprintf("\n... [truncated, %d bytes total] ...", len(text))
}

func firstChars(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// maskPage applies a pageMask to the page that read returned for offset.
func maskPage(ctx context.Context, page []byte, offset int64, read func(offset, length int64) ([]byte, error)) ([]byte, error) {
	m, err := newPageMask(ctx)
	if err != nil || m.engine == nil || len(page) == 0 {
		return page, err
	}
	var before []byte
	if n := min(offset, m.margin); n > 0 {
		if before, err = read(offset-n, n); err != nil {
			return nil, err
		}
	}
	after, err := read(offset+int64(len(page)), m.margin)
	if err != nil {
		return nil, err
	}
	return m.apply(before, page, after), nil
}
