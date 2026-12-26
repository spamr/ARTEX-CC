package traffic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/sirupsen/logrus"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureProxyLog(t *testing.T, start func(io.Writer)) *syncBuffer {
	t.Helper()
	std := logrus.StandardLogger()
	formatter, out := std.Formatter, std.Out
	t.Cleanup(func() {
		logrus.SetFormatter(formatter)
		logrus.SetOutput(out)
	})
	buf := &syncBuffer{}
	start(buf)
	return buf
}

func TestProxyLogJSON(t *testing.T) {
	var buf bytes.Buffer
	log := logrus.New()
	log.SetFormatter(urlRedactor{proxyLogJSON{[]slog.Attr{slog.String("service.name", "artex-cc")}}})
	log.SetOutput(&buf)
	u, _ := url.Parse("https://bob:hunter2@h.test/reset?token=s3cret")
	log.WithFields(logrus.Fields{"url": u, "err": &url.Error{Op: "Get", URL: u.String(), Err: io.EOF}}).
		Errorf("Get %q: EOF\ngoroutine 1", u)
	log.Warn("WSS://h.test/?k=s3cret")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2: %q", len(lines), lines)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["level"] != "ERROR" || rec["service.name"] != "artex-cc" || rec["time"] == nil {
		t.Errorf("record = %v", rec)
	}
	const want = "https://h.test/reset?token=REDACTED"
	if rec["url"] != want || rec["msg"] != `Get "`+want+"\": EOF\ngoroutine 1" || rec["err"] != `Get "`+want+`": EOF` {
		t.Errorf("record = %v", rec)
	}
	for _, secret := range []string{"hunter2", "bob", "s3cret"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("log carries %q: %s", secret, buf.String())
		}
	}
}

// go-mitmproxy logs the URL of a request whose upstream fails in an unusual
// way.
func TestProxyLogOfFailedRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = http.ReadRequest(bufio.NewReader(c))
			_, _ = io.WriteString(c, "not http\r\n\r\n")
			c.Close()
		}
	}()
	for name, start := range map[string]func(io.Writer){
		"text": LogProxyText,
		"json": func(w io.Writer) { LogProxyJSON(w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			buf := captureProxyLog(t, start)
			res, err := proxyClient(t, startProxy(t)).Get("http://" + ln.Addr().String() + "/reset?token=s3cret")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			out := buf.String()
			if !strings.Contains(out, "/reset?token=REDACTED") {
				t.Errorf("the failed request was not logged: %s", out)
			}
			if strings.Contains(out, "s3cret") {
				t.Errorf("log carries the token: %s", out)
			}
			for line := range strings.Lines(out) {
				if json.Valid([]byte(line)) != (name == "json") {
					t.Errorf("not %s: %s", name, line)
				}
			}
		})
	}
}

func TestRedactURLs(t *testing.T) {
	for in, want := range map[string]string{
		`Get "http://h.test/s?q=\"><script>&sid=s3cret": EOF`:               `Get "http://h.test/s?q=REDACTED&sid=REDACTED": EOF`,
		`Get "http://h.test/?q=a b&token=s3cret": EOF`:                      `Get "http://h.test/?q=REDACTED&token=REDACTED": EOF`,
		`Get "ftp://bob:pw@h.test/f?token=s3cret": bad scheme`:              `Get "ftp://h.test/f?token=REDACTED": bad scheme`,
		`Get "http://h.test/%zz?token=s3cret": bad`:                         `Get "[unparsable URL]": bad`,
		`dial wss://h.test/a?k=s3cret and gopher://h.test/?x=s3cret failed`: `dial wss://h.test/a?k=REDACTED and gopher://h.test/?x=REDACTED failed`,
		`Get "https://h.test/?a=\"&t=s3cret`:                                `Get "[unparsable URL]"`,
		`"quoted" 127.0.0.1:443 a:b`:                                        `"quoted" 127.0.0.1:443 a:b`,
	} {
		if got := redactURLs(in); got != want {
			t.Errorf("redactURLs(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	if got := redactURLs(strings.Repeat(`\"a://b?k=s3cret `, 1<<16)); strings.Contains(got, "s3cret") {
		t.Error("quotes that never close left a secret")
	}
}

// ARTEX logs the error that made it stop intercepting a host, which holds
// the request's URL.
func TestMITMFailureLogIsRedacted(t *testing.T) {
	buf := captureLogs(t)
	tr := openTestTraffic(t)
	u, _ := url.Parse("https://h.test/reset?token=s3cret")
	f := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodGet, URL: u}}
	tr.maybePassthrough(f, &url.Error{Op: "Get", URL: u.String(), Err: errors.New("malformed HTTP response")})
	if out := buf.String(); !strings.Contains(out, "MITM failed") || strings.Contains(out, "s3cret") {
		t.Errorf("log = %s", out)
	}
}

func TestProxyLogTextKeepsOtherLines(t *testing.T) {
	e := &logrus.Entry{
		Logger:  logrus.New(),
		Time:    time.Now(),
		Level:   logrus.ErrorLevel,
		Message: "write tcp 127.0.0.1:1->127.0.0.1:2: broken pipe\n",
		Data:    logrus.Fields{"in": "Proxy.attack", "host": "h.test:443", "n": 3, "err": io.EOF},
	}
	want, err := (&logrus.TextFormatter{}).Format(e)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (urlRedactor{&logrus.TextFormatter{}}).Format(e); err != nil || string(got) != string(want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}
