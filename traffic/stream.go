package traffic

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Stream recording (WebSocket and Server-Sent Events). go-mitmproxy reports a
// stream as Start, one Message hook per message, then End; a stream never reaches
// the Response hook, so record() never sees it. Each stream becomes one exchange
// (status 101 "websocket", or the real text/event-stream response) whose messages
// go to stream_messages in arrival order.

const (
	// wsText and wsBinary are the WebSocket data opcodes (RFC 6455 §5.2), the
	// values go-mitmproxy reports in WebSocketMessage.Type.
	wsText   = 1
	wsBinary = 2
	// streamPreview caps one message's payload in a StreamMessages row; a longer
	// payload lives in the blob store and the row carries its hash.
	streamPreview = 4 * 1024
	// maxStreamInline is the inline threshold for message payloads: anything
	// longer spills to the blob store, so a page of 200 rows stays bounded.
	maxStreamInline = streamPreview
	// maxStreamName is how much of an event's name, and of its id, is recorded
	// and shown.
	maxStreamName = 1024
)

// streamState tracks one live stream. mu serializes the two WebSocket forwarding
// goroutines, which both fire WebSocketMessage on the same flow.
type streamState struct {
	mu     sync.Mutex
	id     string     // exchange id; "" when the stream is not recorded or has ended
	kind   string     // "websocket" | "sse"
	tap    *sseTap    // SSE only
	parser *sseParser // SSE only
	seq    int64
	stored int
	// storedBytes counts what the kept messages occupy: the payload after
	// truncation, plus the inline preview spill keeps for a spilled payload.
	storedBytes  int64
	dropped      bool
	droppedMsgs  int64
	droppedBytes int64
	// reqBytes and respBytes are the bytes observed in each direction, dropped
	// messages included.
	reqBytes, respBytes int64
}

// streamRow is one stream_messages row before it is written.
type streamRow struct {
	ts        int64 // unix seconds, like exchanges.ts; seq carries the order
	direction string
	kind      int
	event     string
	eventID   string
	retry     int
	size      int
	payload   []byte // kept bytes (after maxStreamPayload truncation)
	truncated bool
	ctype     string // content type handed to spill for the binary check
	lost      bool   // only size is known: counted as dropped
}

func (s *sink) WebSocketStart(f *mproxy.Flow) {
	endHandshake(f.ConnContext)
	s.limitWebSocket(f)
	if !s.t.anthropicOwns(f) {
		s.startStream(f, "websocket")
	}
}

// SSEStart rewrites the head of a target's event stream and starts its
// recorder, which ends with the flow: go-mitmproxy stops reading without a hook
// when the client leaves.
func (s *sink) SSEStart(f *mproxy.Flow) {
	if s.t.anthropicOwns(f) {
		return
	}
	watchOf(f).events = true
	st, start := s.prepareStream(f, "sse")
	st.tap, st.parser = newSSETap(&s.t.recorders), newSSEParser(maxStreamPayload, false)
	if !s.t.goRecord(f, st.tap, func() { cutClient(f) }, func() { s.recordSSE(f, st, start) }, func() { s.abandonStream(f) }) {
		s.takeStream(f)
		replayOf(f).recorded("")
		cutClient(f)
	}
}

// cutClient closes the connection of f's client, which ends the flow.
func cutClient(f *mproxy.Flow) {
	if cc := f.ConnContext; cc != nil && cc.ClientConn != nil && cc.ClientConn.Conn != nil {
		_ = cc.ClientConn.Conn.Close()
	}
}

func (s *sink) WebSocketMessage(f *mproxy.Flow) {
	st := s.stream(f)
	if st != nil {
		st.mu.Lock()
		defer st.mu.Unlock()
	}
	msgs := takeMessages(f.WebSocket)
	s.countMessages(f, msgs)
	if st != nil {
		s.t.persistStream(st, messageRows(msgs, st))
	}
}

func (s *sink) WebSocketEnd(f *mproxy.Flow) {
	msgs, lost := takeMessages(f.WebSocket), s.lostMessages(f)
	st := s.takeStream(f)
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, r := range lost {
		if r.direction == "c2s" {
			st.reqBytes += int64(r.size)
		} else {
			st.respBytes += int64(r.size)
		}
	}
	s.t.persistStream(st, append(messageRows(msgs, st), lost...))
	s.t.endStream(st)
}

func (s *sink) recordSSE(f *mproxy.Flow, st *streamState, start func()) {
	defer replayOf(f).finished()
	start()
	keep := func(events []sseEvent, size int) {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.respBytes += int64(size)
		rows, late := eventRows(events), s.t.recorders.late()
		for i := range rows {
			rows[i].lost = late
		}
		if !s.t.persistStream(st, rows) || late {
			s.t.recorders.lost.Add(int64(size))
		}
	}
	st.tap.record(f.Done(), nil, func(p []byte) { keep(st.parser.feed(p), len(p)) })
	keep(st.parser.finish(), 0)
	s.takeStream(f)
	st.mu.Lock()
	defer st.mu.Unlock()
	s.t.endStream(st)
}

// abandonStream drops f's stream after a panic, so that nothing keeps it.
func (s *sink) abandonStream(f *mproxy.Flow) {
	if st := s.takeStream(f); st != nil {
		s.t.wmu.Lock()
		defer s.t.wmu.Unlock()
		delete(s.t.live, st.id)
	}
}

// takeStream returns the state of f's stream to the one caller that ends it,
// and nil to any other.
func (s *sink) takeStream(f *mproxy.Flow) *streamState {
	v, ok := s.streams.LoadAndDelete(f)
	if !ok {
		return nil
	}
	return v.(*streamState)
}

func (s *sink) stream(f *mproxy.Flow) *streamState {
	v, ok := s.streams.Load(f)
	if !ok {
		return nil
	}
	return v.(*streamState)
}

func (s *sink) startStream(f *mproxy.Flow, kind string) {
	_, start := s.prepareStream(f, kind)
	start()
}

// prepareStream registers f's stream and applies the rewrite rules to its head.
// start records the exchange; it writes to the store and changes nothing the
// client gets.
func (s *sink) prepareStream(f *mproxy.Flow, kind string) (st *streamState, start func()) {
	st = &streamState{kind: kind}
	s.streams.Store(f, st)
	if f.Request == nil || f.Request.URL == nil || (kind == "sse" && f.Response == nil) {
		return st, func() {}
	}
	rq, rs, lines, res := s.rewriteStream(f, kind)
	rq.attr = s.t.attributionOf(f)
	rq.egress = egressOf(f)
	s.applyStreamResponse(f, res)
	flight := replayOf(f)
	if flight != nil {
		flight.stream.Store(true)
	}
	return st, func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		defer func() { flight.recorded(st.id) }()
		id, err := s.t.recordStreamStart(rq, rs, kind, lines)
		if err != nil {
			var re *recordError
			errors.As(err, &re)
			if rewritten, ruleIDs := appliedRules(lines); rewritten {
				slog.Error("failed to record rewritten stream", "kind", kind, "host", f.Request.URL.Hostname(), "step", re.step, "rules", ruleIDs)
				return
			}
			slog.Error("failed to record stream", "kind", kind, "host", f.Request.URL.Hostname(), "url", redactedURL(f.Request.URL), "step", re.step, "err", re.err)
			return
		}
		st.id = id
		if kind == "sse" {
			st.reqBytes = int64(len(rq.body))
		}
		s.t.emitStreamStart(id, rq, rs, kind, f.StartTime)
	}
}

// recordError names the step of a recording that failed. Its text is the step
// and the cause, as recordStreamStart always reported.
type recordError struct {
	step string
	err  error
}

func (e *recordError) Error() string { return e.step + ": " + e.err.Error() }
func (e *recordError) Unwrap() error { return e.err }

// libMutex returns the unexported mu sync.Mutex that go-mitmproxy holds while it
// appends to WebSocketData.Messages. The library exposes no accessor, and the
// two WebSocket goroutines append concurrently, so touching the slice without
// that lock is a data race. Reaching a private field ties this to the pinned
// go-mitmproxy: TestLibMutexFound is the upgrade guard. Nil when the field is
// absent, and then nothing is read (see lockLib).
func libMutex(v any) *sync.Mutex {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return nil
	}
	f := rv.Elem().FieldByName("mu")
	if !f.IsValid() || f.Type() != reflect.TypeOf(sync.Mutex{}) || !f.CanAddr() {
		return nil
	}
	return (*sync.Mutex)(unsafe.Pointer(f.UnsafeAddr()))
}

var libMutexMissing sync.Once

// lockLib takes the library's lock on v. ok is false when the lock cannot be
// found; callers then read nothing rather than race the library.
func lockLib(v any) (unlock func(), ok bool) {
	mu := libMutex(v)
	if mu == nil {
		libMutexMissing.Do(func() {
			slog.Warn("go-mitmproxy stream data has no mu field; stream messages are not recorded")
		})
		return nil, false
	}
	mu.Lock()
	return mu.Unlock, true
}

// takeMessages returns the WebSocket messages the library added since the last
// call, in its order, and clears them from the flow, which would otherwise hold
// every message of the connection until it closes.
func takeMessages(ws *mproxy.WebSocketData) []*mproxy.WebSocketMessage {
	if ws == nil {
		return nil
	}
	unlock, ok := lockLib(ws)
	if !ok {
		return nil
	}
	defer unlock()
	msgs := ws.Messages
	ws.Messages = nil
	return msgs
}

func messageRows(msgs []*mproxy.WebSocketMessage, st *streamState) []streamRow {
	rows := make([]streamRow, 0, len(msgs))
	for _, m := range msgs {
		dir, ctype := "s2c", "text/plain; charset=utf-8"
		if m.FromClient {
			dir = "c2s"
			st.reqBytes += int64(len(m.Content))
		} else {
			st.respBytes += int64(len(m.Content))
		}
		if m.Type == wsBinary {
			ctype = "application/octet-stream"
		}
		rows = append(rows, streamRow{ts: m.Timestamp.Unix(), direction: dir, kind: m.Type, size: len(m.Content), payload: m.Content, ctype: ctype})
	}
	return rows
}

func eventRows(events []sseEvent) []streamRow {
	rows := make([]streamRow, 0, len(events))
	for _, e := range events {
		rows = append(rows, streamRow{ts: e.at.Unix(), direction: "s2c", event: e.event, eventID: e.id,
			retry: e.retry, size: e.dataSize, payload: e.data, truncated: e.truncated, ctype: "text/event-stream"})
	}
	return rows
}

// streamDisplayURL is the URL shown for a WebSocket exchange: http→ws and
// https→wss. A plain ws:// connection reaches the WebSocket hooks through its
// CONNECT tunnel, where only the target authority is known, not the path.
func streamDisplayURL(reqMethod string, reqURL *url.URL, kind string) (method, display, tmpl string) {
	u := *reqURL
	method = reqMethod
	if kind == "websocket" && strings.EqualFold(method, "CONNECT") {
		host := u.Host
		if host == "" {
			host = u.Opaque
		}
		return "GET", (&url.URL{Scheme: "ws", Host: host, Path: "/"}).String(), "/"
	}
	if kind == "websocket" {
		switch strings.ToLower(u.Scheme) {
		case "http", "":
			u.Scheme = "ws"
		case "https":
			u.Scheme = "wss"
		}
	}
	return method, u.String(), TemplatePath(reqURL.EscapedPath())
}

// recordStreamStart writes the stream's exchange: metadata, request head and
// body, the response head (synthetic 101 for WebSocket), the rewrite trace,
// and the header text in the full-text index. Messages are never indexed. rq
// is the request the client sent and rs (SSE only) the status and headers the
// target sent, whatever the rules changed.
func (t *Traffic) recordStreamStart(rq requestView, rs responseView, kind string, lines []rewrite.TraceLine) (string, error) {
	now := time.Now()
	id := t.newExchangeID(now)
	method, display, tmpl, host, target := rq.method, "", "", "", ""
	if rq.url != nil {
		method, display, tmpl = streamDisplayURL(rq.method, rq.url, kind)
		host = rq.url.Hostname()
		target = rq.url.RequestURI()
		if strings.EqualFold(rq.method, "CONNECT") {
			target = rq.url.Host // authority-form, as on the wire
		}
	}
	reqHead := requestHead(rq, target)
	status, ct, respHead := 101, "websocket", "HTTP/1.1 101 Switching Protocols\n"
	if kind == "sse" {
		status = rs.status
		ct = rs.header.Get("Content-Type")
		respHead = fmt.Sprintf("HTTP %d\n%s", status, headerLines(rs.header))
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()
	reqB := t.spill(rq.body, rq.header.Get("Content-Type"))
	trace := t.spillTrace(lines)
	tx, err := t.db.Begin()
	if err != nil {
		return "", &recordError{"beginning transaction", err}
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	// An id can repeat (seconds plus a rolling counter); the trace of the
	// exchange it replaces must not stay attached to this one.
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, id); err != nil {
		return "", &recordError{"clearing rewrite trace", err}
	}
	who, tagValid, client := attributionArgs(rq.attr)
	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,identity,tag_valid,client_addr)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)`, id, now.Unix(), host, method, tmpl, display, status, storedField(ct), len(rq.body), 0, who, tagValid, client)
	if err != nil {
		return "", &recordError{"writing index", err}
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return "", &recordError{"fetching rowid", err}
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,NULL,NULL)`, id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead); err != nil {
		return "", &recordError{"writing body", err}
	}
	if reqB.hash != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, reqB.hash, id); err != nil {
			return "", &recordError{"registering blob reference", err}
		}
	}
	if err := writeTrace(tx, id, lines, trace); err != nil {
		return "", err
	}
	if t.fts {
		idx := strings.Join([]string{display, reqHead, reqB.index, respHead}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			return "", &recordError{"writing full-text index", err}
		}
	}
	if err := tx.Commit(); err != nil {
		return "", &recordError{"committing", err}
	}
	t.live[id] = true
	return id, nil
}

// persistStream applies the per-message and per-exchange limits to rows and
// writes what is kept. The first message past a per-exchange limit stores one
// 'meta' row instead; nothing is stored after it. Caller holds st.mu. Errors are
// logged: a recording failure never interrupts the stream. It reports false when
// a write failed while serve stops, which leaves no time to try again: its
// messages then count as dropped.
func (t *Traffic) persistStream(st *streamState, rows []streamRow) bool {
	if st.id == "" || len(rows) == 0 {
		return true
	}
	keep := make([]streamRow, 0, len(rows))
	addMeta := false
	for _, r := range rows {
		if len(r.payload) > maxStreamPayload {
			r.payload = r.payload[:maxStreamPayload]
			r.truncated = true
		}
		cost := streamStoredCost(r)
		if r.lost || st.dropped || st.stored >= maxStreamMessages || st.storedBytes+cost > maxStreamBytes {
			if !st.dropped {
				st.dropped = true
				addMeta = true
			}
			st.droppedMsgs++
			st.droppedBytes += int64(r.size)
			continue
		}
		st.stored++
		st.storedBytes += cost
		keep = append(keep, r)
	}
	var meta []byte
	if addMeta {
		meta = streamMetaPayload(st)
	}
	if len(keep) == 0 && meta == nil {
		return true
	}
	seq := st.seq
	err := t.writeMessages(st, keep, meta)
	if err != nil && t.recorders.finishing() {
		for _, r := range keep {
			st.droppedMsgs++
			st.droppedBytes += int64(r.size)
		}
		st.stored -= len(keep)
		if !st.dropped || addMeta {
			st.dropped = true
			if err := t.writeMessages(st, nil, streamMetaPayload(st)); err != nil {
				slog.Error("failed to record stream limit marker", "exchange_id", st.id, "err", err)
			}
		}
		return false
	}
	if err != nil && len(keep) > 1 {
		// One at a time, so that a message that cannot be written takes no
		// other with it.
		st.seq = seq
		for _, r := range keep {
			if err := t.writeMessages(st, []streamRow{r}, nil); err != nil {
				slog.Error("failed to record stream message", "exchange_id", st.id, "seq", st.seq, "err", err)
			}
		}
		err = nil
		if meta != nil {
			err = t.writeMessages(st, nil, meta)
		}
	}
	if err != nil {
		slog.Error("failed to record stream messages", "exchange_id", st.id, "messages", len(keep), "err", err)
	}
	return true
}

// writeMessages stores rows and, when meta is set, the limit marker in one
// transaction, or nothing. Caller holds st.mu.
func (t *Traffic) writeMessages(st *streamState, rows []streamRow, meta []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if found, err := t.Exists(st.id); err == nil && !found {
		if st.id != "" {
			slog.Warn("stream was deleted while open; its further messages are not recorded", "exchange_id", st.id)
			delete(t.live, st.id)
			st.id = ""
		}
		return nil
	}
	// Sequence numbers and blob writes come first, as in record(): blob writes are
	// filesystem work and must not sit inside the SQLite transaction. Holding wmu
	// keeps gcBlobs from collecting a blob before its reference is committed.
	first := st.seq + 1
	bodies := make([]storedBody, len(rows))
	for i, r := range rows {
		st.seq++
		bodies[i] = t.spillAt(r.payload, r.ctype, maxStreamInline)
	}
	if meta != nil {
		st.seq++
	}

	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for i, r := range rows {
		seq, body := first+int64(i), bodies[i]
		inline := body.inline
		if inline == nil {
			inline = []byte{}
		}
		if _, err := tx.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, st.id, seq, r.ts, r.direction, r.kind, r.event, r.eventID, r.retry, r.size,
			inline, nullIfEmpty(body.hash), boolInt(r.truncated)); err != nil {
			return fmt.Errorf("writing message %d: %w", seq, err)
		}
		if body.hash != "" {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, body.hash, st.id); err != nil {
				return fmt.Errorf("registering the blob of message %d: %w", seq, err)
			}
		}
	}
	if meta != nil {
		if _, err := tx.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload)
VALUES(?,?,?,'meta',0,?,?)`, st.id, st.seq, time.Now().Unix(), len(meta), meta); err != nil {
			return fmt.Errorf("writing the limit marker: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// streamStoredCost is what keeping r adds to the index and blob store: the
// event's name and id, the payload, plus the inline preview spillAt keeps when the payload spills (a text
// prefix of at most blobPreview, or a one-line tag for binary).
func streamStoredCost(r streamRow) int64 {
	n := int64(len(r.event) + len(r.eventID) + len(r.payload))
	if len(r.payload) <= maxStreamInline {
		return n
	}
	if isBinaryBody(r.ctype, r.payload) {
		return n + int64(len(binaryTag(r.ctype, r.payload)))
	}
	return n + int64(len(truncateUTF8(r.payload, blobPreview)))
}

func streamMetaPayload(st *streamState) []byte {
	b, _ := json.Marshal(map[string]int64{"dropped_messages": st.droppedMsgs, "dropped_bytes": st.droppedBytes})
	return b
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// finishStream records the bytes observed in each direction and the final
// counts of the limit marker. Caller holds st.mu.
func (t *Traffic) finishStream(st *streamState) {
	if st.id == "" {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	delete(t.live, st.id)
	if _, err := t.db.Exec(`UPDATE exchanges SET req_len=?, resp_len=? WHERE id=?`, st.reqBytes, st.respBytes, st.id); err != nil {
		slog.Error("failed to record stream sizes", "exchange_id", st.id, "err", err)
	}
	if st.dropped {
		meta := streamMetaPayload(st)
		if _, err := t.db.Exec(`UPDATE stream_messages SET payload=?, size=? WHERE exchange_id=? AND direction='meta'`, meta, len(meta), st.id); err != nil {
			slog.Error("failed to update stream limit marker", "exchange_id", st.id, "err", err)
		}
	}
}

// endStream finishes st and keeps anything later from being stored. Caller
// holds st.mu.
func (t *Traffic) endStream(st *streamState) {
	t.finishStream(st)
	st.id = ""
}

// StreamMessage is one recorded WebSocket message or SSE event.
type StreamMessage struct {
	Seq       int64  `json:"seq"`
	TS        int64  `json:"ts"` // unix seconds, like an exchange's ts; Seq orders
	Direction string `json:"direction"`
	Kind      int    `json:"kind"`
	// Type is "text" or "binary" (WebSocket), "event" (SSE), or "meta" (the
	// limit marker).
	Type    string `json:"type"`
	Event   string `json:"event,omitempty"`
	EventID string `json:"event_id,omitempty"`
	Retry   int    `json:"retry,omitempty"`
	Size    int    `json:"size"`
	Payload string `json:"payload"`
	// Encoding is "base64" for binary payloads, empty for UTF-8 text.
	Encoding  string `json:"encoding,omitempty"`
	Blob      string `json:"blob,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// StreamMessages returns one page of an exchange's stream messages in order.
// limit is 1..200 (default 50) and offset >= 0. Every payload comes back as at
// most streamPreview (4 KiB); a longer one lives in the blob store and the row
// carries its hash for the rest (traffic_blob, GET /api/traffic/blob). An
// event's name and id come back as at most maxStreamName, also from a store an
// earlier version wrote, which kept them whole.
func (t *Traffic) StreamMessages(exchangeID string, offset, limit int) ([]StreamMessage, int, error) {
	return t.StreamMessagesByDirection(exchangeID, "", offset, limit)
}

// ErrBadStreamDirection is returned by StreamMessagesByDirection for a
// direction other than "", "c2s" or "s2c".
var ErrBadStreamDirection = errors.New(`direction must be "c2s", "s2c" or empty`)

// streamDirectionFilter returns the SQL condition (after exchange_id=?) and its
// argument for a direction filter. A filtered page keeps the 'meta' limit
// marker, so a reader never misses that messages were dropped.
func streamDirectionFilter(direction string) (cond string, args []any, err error) {
	switch direction {
	case "":
		return "", nil, nil
	case "c2s", "s2c":
		return ` AND direction IN (?, 'meta')`, []any{direction}, nil
	default:
		return "", nil, ErrBadStreamDirection
	}
}

// StreamMessagesByDirection is StreamMessages restricted to one direction:
// "c2s" (client to server), "s2c" (server to client), or "" for both. total
// counts only the matching rows, so offset pages through the filtered list.
// The 'meta' row (messages dropped past the recorder's limits) is kept in a
// filtered page. Seq stays the message's position in the whole stream.
func (t *Traffic) StreamMessagesByDirection(exchangeID, direction string, offset, limit int) ([]StreamMessage, int, error) {
	page, err := t.StreamMessagePageByDirection(exchangeID, direction, offset, limit)
	return page.Items, page.Total, err
}

// StreamMessagePage is one page of StreamMessagePageByDirection. Items and
// Total include the 'meta' limit marker, so Total pages through the rows;
// MessageTotal counts only the recorded WebSocket messages or SSE events.
type StreamMessagePage struct {
	Items        []StreamMessage
	Total        int
	MessageTotal int
}

// StreamMessagePageByDirection is StreamMessagesByDirection plus a message
// total that leaves out the limit marker.
func (t *Traffic) StreamMessagePageByDirection(exchangeID, direction string, offset, limit int) (StreamMessagePage, error) {
	cond, dirArgs, err := streamDirectionFilter(direction)
	if err != nil {
		return StreamMessagePage{}, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	var page StreamMessagePage
	args := append([]any{exchangeID}, dirArgs...)
	if err := t.db.QueryRow(`SELECT COUNT(*), COUNT(CASE WHEN direction<>'meta' THEN 1 END) FROM stream_messages WHERE exchange_id=?`+cond, args...).
		Scan(&page.Total, &page.MessageTotal); err != nil {
		return StreamMessagePage{}, err
	}
	// Read as text, substr would end at a NUL byte.
	name := func(col string) string {
		return "COALESCE(substr(CAST(" + col + " AS BLOB),1," + strconv.Itoa(maxStreamName+1) + "),'')"
	}
	rows, err := t.db.Query(`SELECT seq,ts,direction,kind,`+name("event")+`,`+name("event_id")+`,retry,size,payload,payload_blob,truncated
FROM stream_messages WHERE exchange_id=?`+cond+` ORDER BY seq LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return StreamMessagePage{}, err
	}
	defer rows.Close()
	page.Items = []StreamMessage{}
	for rows.Next() {
		var m StreamMessage
		var payload []byte
		var blob sql.NullString
		var truncated int
		if err := rows.Scan(&m.Seq, &m.TS, &m.Direction, &m.Kind, &m.Event, &m.EventID, &m.Retry, &m.Size, &payload, &blob, &truncated); err != nil {
			return StreamMessagePage{}, err
		}
		m.Truncated = truncated != 0 || len(m.Event) > maxStreamName || len(m.EventID) > maxStreamName
		m.Event, m.EventID = truncateUTF8([]byte(m.Event), maxStreamName), truncateUTF8([]byte(m.EventID), maxStreamName)
		m.Blob = blob.String
		switch {
		case m.Direction == "meta":
			m.Type = "meta"
		case m.Kind == wsBinary:
			m.Type = "binary"
		case m.Kind == wsText:
			m.Type = "text"
		default:
			m.Type = "event"
		}
		if m.Type == "binary" {
			if m.Blob != "" {
				// A spilled binary payload keeps only a descriptive tag inline;
				// the preview is the payload's own leading bytes.
				payload, _, _ = t.BlobRange(m.Blob, 0, streamPreview)
			}
			m.Payload, m.Encoding = base64.StdEncoding.EncodeToString(clipBytes(payload, streamPreview)), "base64"
		} else {
			m.Payload = truncateUTF8(payload, streamPreview)
		}
		page.Items = append(page.Items, m)
	}
	if err := rows.Err(); err != nil {
		return StreamMessagePage{}, err
	}
	return page, nil
}

// StreamInfo reports how many stream messages an exchange holds and whether it
// is a WebSocket or SSE exchange ("" for an ordinary exchange).
func (t *Traffic) StreamInfo(exchangeID string) (count int, kind string, err error) {
	var ct sql.NullString
	err = t.db.QueryRow(`SELECT `+listColumn("content_type")+` FROM exchanges WHERE id=?`, exchangeID).Scan(&ct)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	switch c := strings.ToLower(ct.String); {
	case c == "websocket":
		kind = "websocket"
	case strings.Contains(c, "text/event-stream"):
		kind = "sse"
	}
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, exchangeID).Scan(&count); err != nil {
		return 0, "", err
	}
	return count, kind, nil
}
