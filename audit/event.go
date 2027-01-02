package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// SchemaVersion is artex.schema_version: the major part changes only on a
// breaking change, the minor part when fields, events or detectors are added.
const SchemaVersion = "1.4"

const ServiceName = "artex-cc"

type Stream string

const (
	StreamTarget    Stream = "target"
	StreamAgent     Stream = "agent"
	StreamAnthropic Stream = "anthropic"
)

// Streams lists every stream; each has one active file, <stream>.jsonl.
var Streams = []Stream{StreamTarget, StreamAgent, StreamAnthropic}

// Severity is the OTel log severity number of a record.
type Severity int

const (
	SeverityInfo  Severity = 9
	SeverityWarn  Severity = 13
	SeverityError Severity = 17
)

func (s Severity) Text() string {
	switch {
	case s >= SeverityError:
		return "ERROR"
	case s >= SeverityWarn:
		return "WARN"
	default:
		return "INFO"
	}
}

const EventHeartbeat = "artex.heartbeat"

// Event is what a producer emits. Attrs holds the flat, dotted record
// attributes; the writer sets the record, resource and time fields itself and
// drops any attribute that would collide with them.
type Event struct {
	Time     time.Time
	Severity Severity
	Name     string
	Body     string
	TraceID  string
	SpanID   string
	Attrs    map[string]any
}

// Resource holds the resource attributes repeated on every JSONL line.
// Build it with BuildResource so every signal shares one definition.
type Resource struct {
	ServiceName           string
	ServiceNamespace      string
	ServiceVersion        string
	InstanceID            string
	DeploymentEnvironment string
	EngagementID          int64
}

// Record is an event as written: the event (cut down if it was truncated),
// the fields the writer assigned, and the encoded line with its newline.
type Record struct {
	Event
	Stream    Stream
	UID       string
	Seq       uint64
	Truncated bool
	Line      []byte
}

var reservedKeys = map[string]bool{
	"time": true, "severity_number": true, "severity_text": true, "event_name": true,
	"body": true, "trace_id": true, "span_id": true,
	"log.record.uid": true, "artex.seq": true, "artex.schema_version": true,
	"artex.stream": true, "artex.truncated": true,
	"service.name": true, "service.namespace": true,
	"service.version": true, "service.instance.id": true,
	"deployment.environment": true,
	"artex.engagement_id":    true,
}

// FormatTime renders t as the time fields of a record do.
func FormatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func encode(rec *Record, res *Resource) []byte {
	var buf bytes.Buffer
	sev := rec.Severity
	if sev == 0 {
		sev = SeverityInfo
	}
	buf.WriteString(`{"time":"`)
	buf.WriteString(rec.Time.UTC().Format(timeLayout))
	buf.WriteString(`","severity_number":`)
	buf.WriteString(strconv.Itoa(int(sev)))
	field(&buf, "severity_text", sev.Text())
	field(&buf, "event_name", rec.Name)
	field(&buf, "body", rec.Body)
	if rec.TraceID != "" {
		field(&buf, "trace_id", rec.TraceID)
	}
	if rec.SpanID != "" {
		field(&buf, "span_id", rec.SpanID)
	}
	field(&buf, "log.record.uid", rec.UID)
	field(&buf, "artex.seq", rec.Seq)
	field(&buf, "artex.schema_version", SchemaVersion)
	field(&buf, "artex.stream", string(rec.Stream))
	if rec.Truncated {
		field(&buf, "artex.truncated", true)
	}
	sn := res.ServiceName
	if sn == "" {
		sn = ServiceName
	}
	field(&buf, "service.name", sn)
	if res.ServiceNamespace != "" {
		field(&buf, "service.namespace", res.ServiceNamespace)
	}
	field(&buf, "service.version", res.ServiceVersion)
	field(&buf, "service.instance.id", res.InstanceID)
	if res.DeploymentEnvironment != "" {
		field(&buf, "deployment.environment", res.DeploymentEnvironment)
	}
	if res.EngagementID != 0 {
		field(&buf, "artex.engagement_id", res.EngagementID)
	}
	for _, k := range slices.Sorted(maps.Keys(rec.Attrs)) {
		if !reservedKeys[k] {
			field(&buf, k, rec.Attrs[k])
		}
	}
	buf.WriteString("}\n")
	return buf.Bytes()
}

func field(buf *bytes.Buffer, key string, v any) {
	buf.WriteByte(',')
	buf.Write(marshal(key))
	buf.WriteByte(':')
	buf.Write(marshal(v))
}

func marshal(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		buf.Reset()
		enc.Encode(fmt.Sprint(v))
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// encodeCapped encodes rec in at most maxLine bytes. An event over the cap has
// its body and its string and string list attributes cut, shorter each pass, and
// as a last resort loses its attributes, except which rule an alert is from and
// its severity; rec is updated to what was written and marked truncated.
func encodeCapped(rec *Record, res *Resource, maxLine int) []byte {
	line := encode(rec, res)
	if len(line) <= maxLine {
		return line
	}
	orig := rec.Event
	rec.Truncated = true
	for limit := maxLine / 4; limit >= 64; limit /= 2 {
		rec.Event = shrink(orig, limit)
		if line = encode(rec, res); len(line) <= maxLine {
			return line
		}
	}
	rec.Event = shrink(orig, 256)
	maps.DeleteFunc(rec.Attrs, func(k string, _ any) bool {
		return !strings.HasPrefix(k, "security_rule.") && k != "artex.alert.severity"
	})
	return encode(rec, res)
}

func shrink(ev Event, limit int) Event {
	ev.Body = cut(ev.Body, limit)
	attrs := make(map[string]any, len(ev.Attrs))
	for k, v := range ev.Attrs {
		switch s := v.(type) {
		case string:
			v = cut(s, limit)
		case []string:
			list := make([]string, len(s))
			for i := range s {
				list[i] = cut(s[i], limit)
			}
			v = list
		}
		attrs[k] = v
	}
	ev.Attrs = attrs
	return ev
}

func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
