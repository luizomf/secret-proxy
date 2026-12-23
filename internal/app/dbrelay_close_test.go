package app

import (
	"errors"
	"io"
	"syscall"
)

// closedUnanswered reports whether a read error means the relay closed the
// connection without answering. macOS reads EOF; Linux reads ECONNRESET
// when the relay closes with the client's request still unread, as it does
// when it refuses before reading it.
func closedUnanswered(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}
