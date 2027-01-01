package traffic

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// sseLineSlack is what a line may hold beside its value (field name, spaces,
// line ending) for a value of the parser's limit to be kept whole.
const sseLineSlack = 1024

// sseEvent is one event of an event stream. data holds at most the parser's
// limit of the dataSize bytes the event carried, and event and id at most
// maxStreamName bytes each.
type sseEvent struct {
	at        time.Time
	event, id string
	retry     int
	data      []byte
	dataSize  int
	size      int // the event's bytes without the blank line that ends it
	truncated bool
	// stray marks lines that are part of no event (addStray), in data.
	stray bool
}

// sseParser splits an event stream into events as its bytes arrive. It looks
// at each byte once and holds at most one event, cut to limit, however the
// stream is chunked and whether or not an event ever ends. Fields are read as
// browsers read them, and lines end in LF or CRLF.
type sseParser struct {
	limit int
	line  []byte // the current line, cut to limit and sseLineSlack
	// past counts the current line's bytes that line does not hold, and
	// pastEnd how many of those are its ending.
	past, pastEnd int
	ev            sseEvent
	// raw is the text of the events with data so far, kept with keepRaw up to
	// limit; rawCut is set once some was left out. rawStart is where the
	// current event begins in it.
	keepRaw  bool
	raw      []byte
	rawStart int
	rawCut   bool
	// stray holds the lines that are part of no event since the last one, cut
	// to limit, of straySize bytes in all. fields holds those that name or
	// number the current event, which is none if it carries no data. Neither
	// is kept with keepRaw.
	stray     []byte
	straySize int
	fields    []byte
}

// strayPiece is how much of an event stream that is part of no event is kept
// for one message.
const strayPiece = 64 * 1024

func newSSEParser(limit int, keepRaw bool) *sseParser {
	return &sseParser{limit: limit, keepRaw: keepRaw, ev: sseEvent{event: "message"}}
}

// feed returns the events that p completes.
func (s *sseParser) feed(p []byte) (events []sseEvent) {
	for len(p) > 0 {
		n := bytes.IndexByte(p, '\n') + 1
		if n == 0 {
			s.add(p)
			return events
		}
		s.add(p[:n])
		p = p[n:]
		if s.ev.size > 0 && s.past == 0 && (string(s.line) == "\n" || string(s.line) == "\r\n") {
			s.line = s.line[:0]
			s.ev.size--
			events = s.emit(events)
			continue
		}
		s.endLine()
		if len(s.stray) >= strayPiece {
			events = s.emitStray(events)
		}
	}
	return events
}

// finish returns the event the stream ended in, if it carried data, and what
// was part of no event.
func (s *sseParser) finish() []sseEvent {
	s.endLine()
	if s.keepRaw && !s.rawCut {
		s.raw = append(s.raw, "\n\n"...)
	}
	return s.emitStray(s.emit(nil))
}

// addStray keeps a line, of which cut bytes are missing, that a client drops,
// since a target could put anything there and call it an event stream.
func (s *sseParser) addStray(line []byte, cut int) {
	if s.keepRaw {
		return
	}
	s.straySize += len(line) + cut
	s.stray = append(s.stray, line[:min(len(line), s.limit-len(s.stray))]...)
}

func (s *sseParser) emitStray(events []sseEvent) []sseEvent {
	if s.straySize > 0 {
		events = append(events, sseEvent{at: time.Now(), stray: true, data: s.stray, dataSize: s.straySize, truncated: s.straySize > len(s.stray)})
	}
	s.stray, s.straySize = nil, 0
	return events
}

func (s *sseParser) add(p []byte) {
	if s.keepRaw && !s.rawCut {
		n := min(len(p), s.limit-len(s.raw))
		s.raw = append(s.raw, p[:n]...)
		s.rawCut = n < len(p)
	}
	n := min(len(p), s.limit+sseLineSlack-len(s.line))
	s.line = append(s.line, p[:n]...)
	if p = p[n:]; len(p) == 0 {
		return
	}
	s.past += len(p)
	switch {
	case bytes.HasSuffix(p, []byte("\r\n")), string(p) == "\n" && s.pastEnd == 1:
		s.pastEnd = 2
	case p[len(p)-1] == '\n' || p[len(p)-1] == '\r':
		s.pastEnd = 1
	default:
		s.pastEnd = 0
	}
}

// endLine applies the current line to the event.
func (s *sseParser) endLine() {
	whole, past, cut := s.line, s.past, s.past-s.pastEnd
	s.ev.size += len(whole) + past
	s.line, s.past, s.pastEnd = s.line[:0], 0, 0
	line := bytes.TrimSuffix(whole, []byte("\n"))
	if cut == 0 {
		line = bytes.TrimSuffix(line, []byte("\r"))
	}
	name, value, ok := bytes.Cut(line, []byte(":"))
	if !ok && len(line) == 0 || ok && len(line) == 1 {
		return // an empty line or comment
	}
	value = bytes.TrimPrefix(value, []byte(" "))
	ev := &s.ev
	field := string(name)
	// The event keeps only the last of each.
	if ok && (field == "event" || field == "id" || field == "retry") && bytes.Contains(s.fields, []byte(field+":")) {
		s.addStray(s.fields, 0)
		s.fields = nil
	}
	switch {
	case !ok:
		field = ""
	case field == "data":
		if ev.dataSize > 0 {
			s.addData([]byte("\n"), 0)
		}
		s.addData(value, cut)
		return
	case field == "event":
		ev.event = truncateUTF8(value, maxStreamName)
		ev.truncated = ev.truncated || cut > 0 || len(value) > maxStreamName
	case field == "id":
		ev.id = truncateUTF8(value, maxStreamName)
		ev.truncated = ev.truncated || cut > 0 || len(value) > maxStreamName
	case field == "retry":
		n, err := strconv.Atoi(string(value))
		if err == nil && cut == 0 {
			ev.retry = n
		}
		if err != nil || strconv.Itoa(n) != string(value) {
			field = "" // the number is not all of the value
		}
	default:
		field = ""
	}
	if field == "" || len(whole)+past > maxStreamName {
		s.addStray(whole, past)
		return
	}
	s.fields = append(s.fields, whole...)
}

// addData appends value to the event's data. cut is how many of the value's
// bytes the line did not hold.
func (s *sseParser) addData(value []byte, cut int) {
	ev := &s.ev
	if ev.dataSize == len(ev.data) {
		ev.data = append(ev.data, value[:min(len(value), s.limit-len(ev.data))]...)
	}
	ev.dataSize += len(value) + cut
	ev.truncated = ev.truncated || ev.dataSize > len(ev.data)
}

// emit appends the current event to events, unless it carried no data, and
// starts the next one.
func (s *sseParser) emit(events []sseEvent) []sseEvent {
	if s.ev.dataSize > 0 {
		events = s.emitStray(events)
		s.ev.at = time.Now()
		events = append(events, s.ev)
	} else {
		if !s.rawCut {
			s.raw = s.raw[:s.rawStart]
		}
		s.addStray(s.fields, 0)
	}
	s.fields = nil
	s.rawStart = len(s.raw)
	s.ev = sseEvent{event: "message"}
	return events
}

// sseBacklog is how much of an event stream may wait to be recorded before the
// stream waits for its recorder. ssePiece is how much is recorded at a time.
const (
	sseBacklog = 1024 * 1024
	ssePiece   = 32 * 1024
)

// sseTap passes an event stream through unchanged and leaves what was read to a
// recorder in its own goroutine (record), so that the client waits for none of
// the recording: go-mitmproxy sends a piece only after Read returned it, and
// closes a client's connection without sending what is left when the upstream
// closes before the end was read.
type sseTap struct {
	body io.Reader
	all  *recorders

	ended atomic.Bool // the body ended, and not only its flow
	ready chan struct{}

	mu      sync.Mutex
	room    sync.Cond // sseBacklog has room again, or stopped
	backlog []byte
	stopped bool // nothing reads the backlog any more
}

func newSSETap(all *recorders) *sseTap {
	r := &sseTap{all: all, ready: make(chan struct{}, 1)}
	r.room.L = &r.mu
	return r
}

func (r *sseTap) Read(p []byte) (int, error) {
	r.mu.Lock()
	for len(r.backlog) >= sseBacklog && !r.stopped {
		r.room.Wait()
	}
	r.mu.Unlock()
	n, err := r.body.Read(p)
	if err != nil {
		r.ended.Store(true)
		if r.all.finishing() {
			err = io.EOF // the client's connection is cut, and the library logs any other with a stack
		}
	}
	if n == 0 {
		return n, err // the end of the flow wakes the recorder, not this
	}
	r.mu.Lock()
	if !r.stopped {
		r.backlog = append(r.backlog, p[:n]...)
		r.all.waiting.Add(int64(n))
	}
	r.mu.Unlock()
	select {
	case r.ready <- struct{}{}:
	default:
	}
	return n, err
}

func (r *sseTap) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	r.room.Broadcast()
}

// record hands what Read returned to feed until flow is done or ending is
// closed, after which nothing more is taken in.
func (r *sseTap) record(flow, ending <-chan struct{}, feed func([]byte)) {
	for last := false; !last; {
		select {
		case <-r.ready:
		case <-flow:
			last = true
		case <-ending:
			last = true
			r.stop()
		}
		r.mu.Lock()
		p := r.backlog
		r.backlog = nil
		r.room.Broadcast()
		r.mu.Unlock()
		for piece := range slices.Chunk(p, ssePiece) {
			feed(piece)
			r.all.waiting.Add(-int64(len(piece)))
		}
	}
}

// recorderGrace is how long the recorders of event streams have, together, to
// end their streams and write what is waiting when serve stops.
const recorderGrace = 2 * time.Second

// recorders are the goroutines that record the open event streams.
type recorders struct {
	waiting atomic.Int64  // bytes read and not recorded yet
	lost    atomic.Int64  // bytes given up when serve stopped
	ending  chan struct{} // closed when until is set

	mu    sync.Mutex // keeps start from adding to wg once finish has run
	wg    sync.WaitGroup
	cuts  map[*sseTap]func() // end the streams that are recorded
	until time.Time          // when wait gives up
	// enough is when what still waits is only counted, which leaves time to say
	// so in the records.
	enough time.Time
}

// start runs fn, the recorder of tap, which must return soon once ending is
// closed or cut, which may be nil, has ended the stream. It reports false,
// without running fn, when ending is closed already.
func (r *recorders) start(tap *sseTap, cut, fn func()) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finishing() {
		return false
	}
	if cut != nil {
		if r.cuts == nil {
			r.cuts = map[*sseTap]func(){}
		}
		r.cuts[tap] = cut
	}
	r.wg.Go(func() {
		defer func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			delete(r.cuts, tap)
		}()
		fn()
	})
	return true
}

// finish ends the streams and gives the recorders until then, unless they have
// a time already. It does not leave the first to the recorders, which may be
// waiting for the store.
func (r *recorders) finish(until time.Time) {
	r.mu.Lock()
	var cuts []func()
	if r.ending != nil && !r.finishing() {
		r.until, r.enough = until, until.Add(-time.Until(until)/4)
		close(r.ending)
		cuts = slices.Collect(maps.Values(r.cuts))
	}
	r.mu.Unlock()
	for _, cut := range cuts {
		cut()
	}
}

func (r *recorders) finishing() bool {
	select {
	case <-r.ending:
		return true
	default:
		return false
	}
}

func (r *recorders) late() bool { return r.finishing() && time.Now().After(r.enough) }

// wait returns once the recorders have finished or their time is up, and
// reports which. A write that is stuck behind another process's lock is left to
// fail on its own.
func (r *recorders) wait() (finished bool) {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	finished = r.ending == nil
	if !finished {
		select {
		case <-done:
			finished = true
		case <-time.After(time.Until(r.until)):
		}
	}
	if n := r.waiting.Load() + r.lost.Load(); n > 0 {
		slog.Warn("stopped before the open event streams were recorded in full", "bytes_not_recorded", n)
	}
	return finished
}

// goRecord runs record for r in a goroutine that Close waits for. It reports
// false when serve is stopping.
func (t *Traffic) goRecord(f *mproxy.Flow, r *sseTap, cut, record, failed func()) bool {
	return t.recorders.start(r, cut, func() {
		defer r.stop()
		defer func() {
			if v := recover(); v != nil {
				slog.Error("recording an event stream panicked", "host", f.Request.URL.Hostname(), "panic", v)
				failed()
			}
		}()
		record()
	})
}

var libSSEReaderMissing sync.Once

// tapSSE returns the body of f's event stream to send to the client, recorded
// as it is read. go-mitmproxy's own reader is left out: it keeps every event
// on the flow, and an unfinished one whole, which it scans again on each read.
func (s *sink) tapSSE(f *mproxy.Flow, in io.Reader) io.Reader {
	if body := libBufio(in, "reader"); body != nil {
		in = body
		if _, err := body.Peek(1); err != nil {
			sendEmpty(f)
		}
	} else {
		libSSEReaderMissing.Do(func() {
			slog.Warn("go-mitmproxy's event stream reader has no reader field; open event streams are kept in memory whole")
		})
	}
	if st := s.stream(f); st != nil {
		st.tap.body = in
		return st.tap
	}
	if s.t.anthropicOwns(f) {
		return s.t.tapAnthropicSSE(f, in)
	}
	return in
}

// sendEmpty has the client of an event stream without a byte get its head.
// go-mitmproxy sends the head with the first bytes, and closes a TLS client's
// connection right after a streamed response when the upstream closed during
// it, which loses a head that is not sent yet. Nothing waits for the head while
// tapSSE looks for the first byte.
func sendEmpty(f *mproxy.Flow) {
	if f.ConnContext == nil || f.ConnContext.ClientConn == nil || !f.ConnContext.ClientConn.Tls {
		return
	}
	f.Stream = false
	f.Response.Header = f.Response.Header.Clone()
	f.Response.Header.Set("Connection", "close")
}

// libBufio returns the *bufio.Reader in the unexported field of a go-mitmproxy
// struct, for which the library has no accessor, or nil when the pinned
// version changed. TestLibReadersFound is the upgrade guard.
func libBufio(v any, field string) *bufio.Reader {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return nil
	}
	f := rv.Elem().FieldByName(field)
	if !f.IsValid() || f.Type() != reflect.TypeOf((*bufio.Reader)(nil)) {
		return nil
	}
	return *(**bufio.Reader)(unsafe.Pointer(f.UnsafeAddr())) //nolint:gosec // see the doc comment
}
