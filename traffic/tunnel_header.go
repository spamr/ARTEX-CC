package traffic

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// tunnelHeaderWait is how long the header of a tunnel's first request may take.
// A variable so tests can shorten it.
var tunnelHeaderWait = 10 * time.Second

// What other protocols send first can look like the start of a short request
// line, and their client may be waiting for an answer, so the proxy waits only
// tunnelLineWait for the rest of one of up to shortLine bytes.
const (
	tunnelLineWait = time.Second
	shortLine      = 512
)

var (
	requestLine      = regexp.MustCompile("^[-!#$%&'*+.^_`|~0-9A-Za-z]+ \\S+ HTTP/1\\.[01]\r?$")
	requestLineStart = regexp.MustCompile("^[-!#$%&'*+.^_`|~0-9A-Za-z]+(?: \\S*(?: [HTP/1.0]*\r?)?)?$")
	headerEnd        = regexp.MustCompile("\n\r?\n")
)

// readTunnelHeader waits for the whole header of the first request in f, a
// CONNECT that was just answered. go-mitmproxy decides by what one read into
// its 4 KiB buffer gave it, and copies a tunnel without a whole, valid header
// there as raw bytes to its end. A target could cause that with a redirect to a
// long or malformed path. Nothing else reads from the connection at this point.
func (s *sink) readTunnelHeader(f *mproxy.Flow) {
	if f.ConnContext == nil {
		return
	}
	v, ok := s.clients.Load(f.ConnContext.ClientConn)
	if !ok {
		return
	}
	r, client := v.(*clientReader), f.ConnContext.ClientConn.Conn
	r.hosts.end()
	buf := libBufio(client, "r")
	if _, err := buf.Peek(1); err != nil { // go-mitmproxy waits for the client too
		return
	}
	peeked, _ := buf.Peek(buf.Buffered())
	head := bytes.Clone(peeked)
	refuse := func(status int) {
		slog.Warn("closed a tunnel whose first request the proxy cannot read", "host", hostOnly(f.Request.URL.Host), "status", status)
		_, _ = fmt.Fprintf(client, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
		buf.Reset(r) // or what is left in it still goes to the target
		_ = client.Close()
	}
	start, piece := time.Now(), make([]byte, 4<<10)
	defer func() { _ = r.conn.SetReadDeadline(time.Time{}) }()
	var ended error
	more := func(wait time.Duration) {
		_ = r.conn.SetReadDeadline(start.Add(wait))
		n, err := r.Read(piece)
		head = append(head, piece[:n]...)
		ended = err
	}
	for from := 0; ended == nil && len(head) <= maxClientHeaderBytes && bytes.IndexByte(head[from:], '\n') < 0 && requestLineStart.Match(head[:min(len(head), shortLine)]); {
		from = len(head)
		wait := tunnelLineWait
		if len(head) > shortLine {
			wait = tunnelHeaderWait
		}
		more(wait)
	}
	late := errors.Is(ended, os.ErrDeadlineExceeded) && len(head) > shortLine
	if line, _, _ := bytes.Cut(head, []byte("\n")); requestLine.Match(line) {
		if _, err := http.ReadRequest(bufio.NewReader(io.MultiReader(bytes.NewReader(line), strings.NewReader("\n\r\n")))); err != nil {
			refuse(http.StatusBadRequest)
			return
		}
		for from := len(line); ended == nil && len(head) <= maxClientHeaderBytes && !headerEnd.Match(head[from:]); {
			from = max(len(line), len(head)-2)
			more(tunnelHeaderWait)
		}
		late = errors.Is(ended, os.ErrDeadlineExceeded)
	}
	if len(head) > maxClientHeaderBytes {
		refuse(http.StatusRequestHeaderFieldsTooLarge)
		return
	}
	if late {
		refuse(http.StatusRequestTimeout)
		return
	}
	if len(head) > len(peeked) {
		*buf = *bufio.NewReaderSize(io.MultiReader(bytes.NewReader(head), r), max(len(head), len(piece)))
		_, _ = buf.Peek(len(head))
	}
}
