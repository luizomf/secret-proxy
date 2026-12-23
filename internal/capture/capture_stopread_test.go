package capture

import (
	"errors"
	"net"
	"testing"
	"time"
)

// noDeadlineConn is a connection that takes no deadline, as one already
// closed (or a kind that has none) answers.
type noDeadlineConn struct {
	net.Conn
	closed bool
}

func (c *noDeadlineConn) SetReadDeadline(time.Time) error { return errors.New("no deadline") }
func (c *noDeadlineConn) Close() error                    { c.closed = true; return nil }

// A read the catcher waits on must end even when its deadline can't be
// set: stopRead closes the connection then, and says so, so peek
// doesn't hand pass() a dead upstream.
func TestStopReadClosesWithoutDeadline(t *testing.T) {
	c := &noDeadlineConn{}
	if !stopRead(c, time.Now()) || !c.closed {
		t.Fatalf("stopRead on a conn without deadlines: closed=%v, want it closed and reported", c.closed)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if stopRead(a, time.Now()) {
		t.Fatal("stopRead reported a close on a conn that took its deadline")
	}
}
