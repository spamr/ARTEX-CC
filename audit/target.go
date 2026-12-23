package audit

// Event names of the target stream, written by the recording proxy.
const (
	EventHTTP   = "artex.http"
	EventTunnel = "artex.tunnel"
	EventTCP    = "artex.tcp"
	// EventOOB is one stored out-of-band callback (DNS, HTTP, SMTP), fetched
	// from the interactsh server.
	EventOOB = "artex.oob"
)
