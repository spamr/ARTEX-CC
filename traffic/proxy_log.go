package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

// LogProxyText makes go-mitmproxy, which logs through logrus, write its lines
// to w as text.
func LogProxyText(w io.Writer) { logProxy(w, &logrus.TextFormatter{}) }

// LogProxyJSON makes go-mitmproxy write its lines to w as slog's JSON handler
// writes ARTEX's own, each with attrs. They do not go through slog.Default,
// which also feeds the web UI's log page.
func LogProxyJSON(w io.Writer, attrs []slog.Attr) { logProxy(w, proxyLogJSON{attrs}) }

func logProxy(w io.Writer, f logrus.Formatter) {
	logrus.SetFormatter(urlRedactor{f})
	logrus.SetOutput(w)
}

// urlRedactor redacts the URLs in an entry before next formats it, since
// go-mitmproxy logs a failed request's in full.
type urlRedactor struct{ next logrus.Formatter }

func (f urlRedactor) Format(e *logrus.Entry) ([]byte, error) {
	if !e.Logger.IsLevelEnabled(e.Level) { // a hook lowered the level
		return nil, nil
	}
	data := make(logrus.Fields, len(e.Data))
	for k, v := range e.Data {
		if u, ok := v.(*url.URL); ok {
			data[k] = redactedURL(u)
		} else {
			data[k] = redactURLs(fmt.Sprint(v))
		}
	}
	return f.next.Format(&logrus.Entry{
		Logger: e.Logger, Data: data, Time: e.Time, Level: e.Level, Caller: e.Caller,
		Message: redactURLs(e.Message), Buffer: e.Buffer, Context: e.Context,
	})
}

// shortErrors turns go-mitmproxy's error with a stack trace for a connection
// that timed out, as one does whose client reads nothing, into one line. Over
// HTTP/2 the error only says that the client is gone, once for each request.
// A request that its client canceled is a line at debug level.
type shortErrors struct{}

var logShortErrors = sync.OnceFunc(func() { logrus.AddHook(shortErrors{}) })

func (shortErrors) Levels() []logrus.Level { return []logrus.Level{logrus.ErrorLevel} }

func (shortErrors) Fire(e *logrus.Entry) error {
	msg, _, traced := strings.Cut(e.Message, "\n")
	if traced && msg == "client disconnected" {
		e.Level, e.Message = logrus.InfoLevel, msg
	}
	if traced && strings.HasSuffix(msg, "context canceled") {
		e.Level, e.Message = logrus.DebugLevel, msg
	}
	if traced && (strings.HasPrefix(msg, "write tcp ") || strings.HasPrefix(msg, "read tcp ")) && strings.HasSuffix(msg, ": connection timed out") {
		e.Level, e.Message = logrus.InfoLevel, "connection through the proxy timed out: "+msg
	}
	return nil
}

type proxyLogJSON struct{ attrs []slog.Attr }

func (f proxyLogJSON) Format(e *logrus.Entry) ([]byte, error) {
	level := slog.LevelDebug
	switch {
	case e.Level <= logrus.ErrorLevel:
		level = slog.LevelError
	case e.Level == logrus.WarnLevel:
		level = slog.LevelWarn
	case e.Level == logrus.InfoLevel:
		level = slog.LevelInfo
	}
	r := slog.NewRecord(e.Time, level, strings.TrimSpace(e.Message), 0)
	for _, k := range slices.Sorted(maps.Keys(e.Data)) {
		r.AddAttrs(slog.Any(k, e.Data[k]))
	}
	var buf bytes.Buffer
	err := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}).WithAttrs(f.attrs).Handle(context.Background(), r)
	return buf.Bytes(), err
}

// loggedURL matches a quoted URL to its closing quote, as url.Error writes it,
// since it can hold escaped quotes and spaces, or an unquoted one. The closing
// quote is optional: requiring it takes quadratic time on text without one.
var loggedURL = regexp.MustCompile(`(?i)"[a-z][a-z0-9+.-]*://(?:[^"\\\n]|\\.)*"?|\b[a-z][a-z0-9+.-]*://[^\s"]+`)

func redactURLs(s string) string {
	return loggedURL.ReplaceAllStringFunc(s, func(m string) string {
		if !strings.HasPrefix(m, `"`) {
			return redactRawURL(m)
		}
		raw, err := strconv.Unquote(m)
		if err != nil {
			return strconv.Quote(unparsableURL)
		}
		return strconv.Quote(redactRawURL(raw))
	})
}

const unparsableURL = "[unparsable URL]"

func redactRawURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return unparsableURL
	}
	return redactedURL(u)
}
