package main

import (
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// logFormat is the serve log format, the --log-format flag before
// ARTEX_LOG_FORMAT.
func logFormat(flagValue, env string) (string, error) {
	v := flagValue
	if v == "" {
		v = strings.TrimSpace(env)
	}
	switch v {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	}
	return "", fmt.Errorf("invalid log format %q (--log-format or ARTEX_LOG_FORMAT): use text or json", v)
}

func logLevel(debug bool) *slog.HandlerOptions {
	if debug {
		return &slog.HandlerOptions{Level: slog.LevelDebug}
	}
	return &slog.HandlerOptions{Level: slog.LevelInfo}
}

func initLogging(w io.Writer, debug bool) {
	slog.SetDefault(slog.New(slog.NewTextHandler(w, logLevel(debug))))
}

func initServeLogging(w io.Writer, format string, debug bool) {
	if format == "json" {
		initJSONLogging(w, debug, processResource(0))
	} else {
		initLogging(w, debug)
		traffic.LogProxyText(w)
	}
}

// initJSONLogging writes every log line of the process to w as one JSON
// object, the recording proxy library's included. res joins them with the
// audit records of the same process.
func initJSONLogging(w io.Writer, debug bool, res audit.Resource) {
	attrs := []slog.Attr{
		slog.String("service.name", res.ServiceName),
		slog.String("service.namespace", res.ServiceNamespace),
		slog.String("service.version", res.ServiceVersion),
		slog.String("service.instance.id", res.InstanceID),
	}
	if res.DeploymentEnvironment != "" {
		attrs = append(attrs, slog.String("deployment.environment", res.DeploymentEnvironment))
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, logLevel(debug)).WithAttrs(attrs)))
	traffic.LogProxyJSON(w, attrs)
}

// announceWebUI prints how to reach the web UI. The banner goes to w and not
// through slog, so the setup token stays out of the /api/logs buffer; a JSON
// log, which is meant to be shipped, does not get the token at all.
func announceWebUI(w io.Writer, format string, info webInfo) {
	if format == "json" {
		slog.Info("web UI address; artex-cc web-info --data DIR shows how to log in", "url", info.URL, "data", info.DataDir)
		return
	}
	printWebInfo(w, info)
}
