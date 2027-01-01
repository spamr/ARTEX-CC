package traffic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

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

// go-mitmproxy logs the URL of a request to an Anthropic host whose upstream
// fails in an unusual way. ARTEX logs the others (failed_answer.go).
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
			tr := startProxy(t)
			if err := tr.SetAnthropic(AnthropicConfig{Hosts: []string{"127.0.0.1"}}); err != nil {
				t.Fatal(err)
			}
			res, err := proxyClient(t, tr).Get("http://" + ln.Addr().String() + "/reset?token=s3cret")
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

// A client can give up before the answer starts or while it is sent.
func TestProxyLogOfCanceledRequest(t *testing.T) {
	level := logrus.GetLevel()
	t.Cleanup(func() { logrus.SetLevel(level) })
	started := make(chan struct{})
	targets := tunnelTargets(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			return
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: x\n\n")
			w.(http.Flusher).Flush()
		}
		started <- struct{}{}
		<-r.Context().Done()
	})
	tr := startProxy(t)
	for name, target := range targets {
		for _, path := range []string{"/wait", "/stream"} {
			client := proxyClient(t, tr)
			if name != "http" {
				client = connectTunnel(t, tr, target, name == "h2")
			}
			logrus.SetLevel(logrus.DebugLevel)
			buf := captureProxyLog(t, LogProxyText)
			ctx, cancel := context.WithCancel(t.Context())
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+path, nil)
			go func() {
				<-started
				if path == "/wait" {
					cancel()
				}
			}()
			if res, err := client.Do(req); err == nil {
				cancel()
				res.Body.Close()
			}
			waitFor(t, "the canceled request is logged", func() bool { return strings.Contains(buf.String(), "context canceled") })
			for line := range strings.Lines(buf.String()) {
				if strings.Contains(line, "goroutine ") || strings.Contains(line, "context canceled") && !strings.Contains(line, "level=debug") {
					t.Errorf("%s%s: %s", name, path, line)
				}
			}
			logrus.SetLevel(level)
		}
	}

	e := &logrus.Entry{Logger: logrus.New(), Level: logrus.DebugLevel, Message: "context canceled"}
	if line, err := (urlRedactor{&logrus.TextFormatter{}}).Format(e); err != nil || len(line) != 0 {
		t.Errorf("a debug entry was written at level info: %q, %v", line, err)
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
