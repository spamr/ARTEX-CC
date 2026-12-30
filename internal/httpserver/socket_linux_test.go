package httpserver

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The proxy's connections have no write deadline, so for them the kernel ends
// the wait, in one long write as well.
func TestSocketEndsUnreadWrite(t *testing.T) {
	saved := writeWait
	writeWait = testWait
	t.Cleanup(func() { writeWait = saved })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial(t, ln.Addr().String(), "")
	c, err := LimitSockets(ln).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ended := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, 32<<20))
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Error("the write went through without a reader")
		}
	case <-time.After(40 * testWait):
		t.Error("a write that nobody reads did not end")
	}
}

func TestSocketBuffersAreFixed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want := dial(t, ln.Addr().String(), "").(*net.TCPConn)
	_ = want.SetReadBuffer(socketBuffer) // the system may allow less
	_ = want.SetWriteBuffer(socketBuffer)
	c, err := LimitSockets(ln).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for name, opt := range map[string]int{"send": unix.SO_SNDBUF, "receive": unix.SO_RCVBUF} {
		if got, want := sockopt(t, c.(*net.TCPConn), opt), sockopt(t, want, opt); got != want {
			t.Errorf("%s buffer: %d, want %d", name, got, want)
		}
	}
}

func sockopt(t *testing.T, c *net.TCPConn, opt int) (n int) {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if cerr := rc.Control(func(fd uintptr) { n, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt) }); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	return n
}
