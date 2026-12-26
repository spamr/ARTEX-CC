package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestLogFormat(t *testing.T) {
	for _, tc := range []struct{ flag, env, want string }{
		{"", "", "text"},
		{"", "json", "json"},
		{"text", "json", "text"},
		{"json", "bogus", "json"},
	} {
		if got, err := logFormat(tc.flag, tc.env); err != nil || got != tc.want {
			t.Errorf("logFormat(%q, %q) = %q, %v, want %q", tc.flag, tc.env, got, err, tc.want)
		}
	}
	for _, bad := range []string{"JSON", "logfmt"} {
		if _, err := logFormat("", bad); err == nil {
			t.Errorf("logFormat accepted %q", bad)
		}
	}
}

func TestInitJSONLogging(t *testing.T) {
	prev, formatter, out := slog.Default(), logrus.StandardLogger().Formatter, logrus.StandardLogger().Out
	t.Cleanup(func() {
		slog.SetDefault(prev)
		logrus.SetFormatter(formatter)
		logrus.SetOutput(out)
	})
	t.Setenv("OTEL_SERVICE_NAME", "artex-lab")
	var buf bytes.Buffer
	initServeLogging(&buf, "json", false)
	slog.Debug("hidden")
	slog.Info("from slog", "n", 1)
	logrus.Info("from the proxy library")

	log, err := openAuditLog(t.TempDir(), 0, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	records := map[any]map[string]any{}
	for line := range strings.Lines(buf.String()) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		records[rec["msg"]] = rec
	}
	if records["hidden"] != nil {
		t.Error("a debug line was logged without --debug")
	}
	for _, msg := range []string{"from slog", "from the proxy library"} {
		rec := records[msg]
		if rec["level"] != "INFO" || rec["service.name"] != "artex-lab" || rec["service.instance.id"] != log.InstanceID() {
			t.Errorf("record = %v, want msg %q and the audit log's service.instance.id %s", rec, msg, log.InstanceID())
		}
	}
}

func TestAnnounceWebUI(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	info := webInfo{URL: "http://localhost:9400", AuthRequired: true, SetupToken: "s3tup", DataDir: t.TempDir()}
	for format, wantToken := range map[string]bool{"text": true, "json": false} {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		announceWebUI(&buf, format, info)
		if out := buf.String(); strings.Contains(out, "s3tup") != wantToken || !strings.Contains(out, info.URL) || json.Valid(buf.Bytes()) == wantToken {
			t.Errorf("%s: %s", format, out)
		}
	}
}

func TestServeTextLogRedactsURLs(t *testing.T) {
	prev, formatter, out := slog.Default(), logrus.StandardLogger().Formatter, logrus.StandardLogger().Out
	t.Cleanup(func() {
		slog.SetDefault(prev)
		logrus.SetFormatter(formatter)
		logrus.SetOutput(out)
	})
	var buf bytes.Buffer
	initServeLogging(&buf, "text", false)
	logrus.Info("http://h.test/?token=s3cret")
	if got := buf.String(); !strings.Contains(got, "token=REDACTED") || strings.Contains(got, "s3cret") {
		t.Errorf("log = %s", got)
	}
}
