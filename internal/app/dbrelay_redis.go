package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
)

// The Redis relay. Redis has no greeting, so the relay logs in as soon
// as the client connects (TLS first unless tls is off; AUTH with the
// binding's user, or the bare password for requirepass) and only then
// reads the client. After that every client command is parsed (RESP
// arrays of bulk strings only; inline commands are refused): AUTH gets
// the binding's user and the real password in place of whatever the
// client sent, so a client configured with a placeholder password works
// and none logs in as anyone else, and HELLO loses its AUTH; commands
// that log out, read the password or log the server in elsewhere close
// the connection (redisCommand lists them).

const (
	redisMaxLine = 64        // a "*N" or "$N" line
	redisMaxArgs = 1<<31 - 1 // Redis's own bound
	redisMaxBulk = 512 << 20 // proto-max-bulk-len's default
	redisMaxAuth = 64 << 10  // an AUTH or HELLO argument
	redisMaxName = 64        // a command name the relay looks at
)

func redisLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
	up, err := ss.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			up.Close()
		}
	}()
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	if ss.db.TLS != "off" {
		tc, err := ss.startTLS(ctx, up)
		if err != nil {
			return nil, nil, err
		}
		up = tc
	}
	args := [][]byte{[]byte("AUTH"), []byte(password)}
	if ss.db.User != "" {
		args = [][]byte{[]byte("AUTH"), []byte(ss.db.User), []byte(password)}
	}
	if _, err := up.Write(respArray(args)); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	line, err := readRESPLine(ur, 1024)
	if err != nil {
		return nil, nil, failDB("server went away during login", err)
	}
	if line != "+OK" {
		// "-WRONGPASS ...": the server's words hold no password.
		msg := strings.TrimPrefix(line, "-")
		return nil, nil, &dbError{
			verdict: verdictFailed, status: 502, reason: "the server refused the login",
			tell: "secret-proxy: the server refused the login: " + clip(msg), err: errors.New(clip(msg)), raw: []byte(line),
		}
	}
	ok = true
	return up, ur, nil
}

// redisPipe passes the client's commands on, one at a time.
func redisPipe(ss *dbSession, w io.Writer, r *bufio.Reader) error {
	bw := bufio.NewWriterSize(w, 32<<10)
	for {
		if r.Buffered() == 0 { // nothing more queued: send what is
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		if err := redisCommand(bw, r, ss.db.User, ss.password); err != nil {
			bw.Flush()
			if errors.Is(err, io.EOF) {
				return nil // the client hung up between commands
			}
			return err
		}
	}
}

var (
	errRedisInline  = refuseDB("redis inline command", "")
	errRedisReset   = refuseDB("redis RESET (it logs the connection out)", "")
	errRedisConfig  = refuseDB("redis CONFIG (it reads requirepass)", "")
	errRedisReplica = refuseDB("redis REPLICAOF or CLUSTER MEET/REPLICATE (the server would log in to an address the client names)", "")
	errRedisACL     = refuseDB("redis ACL that reads or changes users", "")
	errRedisHello   = refuseDB("redis HELLO with an option the relay doesn't know", "")
	errRedisName    = refuseDB("redis command name outside printable ASCII or too long", "")
	errRedisFrame   = refuseDB("malformed redis command", "")
)

// redisACLRead are the ACL subcommands that neither show credentials
// (LIST and GETUSER show password hashes) nor change users.
var redisACLRead = []string{"WHOAMI", "CAT", "LOG", "USERS", "DRYRUN", "GENPASS", "HELP"}

// redisCommand copies one command from r to w. Redis matches command
// names (and HELLO's options) case-insensitively up to a NUL, so a name
// must be printable ASCII and short, or the command is refused. AUTH
// becomes the relay's own AUTH with the binding's user and password;
// HELLO is rebuilt as HELLO [protover [SETNAME name]] (the connection is
// logged in already; the client's AUTH is dropped, so the password never
// sits among a client's words). RESET, CONFIG, REPLICAOF/SLAVEOF and the
// ACL subcommands that read or change users close the connection, as
// does anything that isn't a RESP array of bulk strings. None of these
// run from a script (they're noscript), so EVAL can't reach them.
func redisCommand(w *bufio.Writer, r *bufio.Reader, user, password string) error { //nolint:gocognit // the RESP frame, then one case per command the relay refuses or rewrites: the whole command filter in one table
	line, err := readRESPLine(r, redisMaxLine)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		return errRedisFrame
	}
	if line == "" {
		return nil // an empty line between commands, as Redis allows
	}
	if line[0] != '*' {
		return errRedisInline
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n > redisMaxArgs || line[1:] != strconv.Itoa(n) {
		return errRedisFrame
	}
	if n <= 0 {
		return nil // "*0", "*-1": Redis skips them; so does the relay
	}
	name, err := redisWord(r)
	if err != nil {
		return err
	}
	switch redisKeyword(name) {
	case "RESET":
		return errRedisReset
	case "CONFIG":
		return errRedisConfig
	case "REPLICAOF", "SLAVEOF":
		return errRedisReplica
	case "CLUSTER":
		// MEET then REPLICATE: a cluster-enabled server would log in to
		// a node the client names, as REPLICAOF would.
		if n < 2 {
			break
		}
		sub, err := redisWord(r)
		if err != nil {
			return err
		}
		if k := redisKeyword(sub); k == "MEET" || k == "REPLICATE" {
			return errRedisReplica
		}
		fmt.Fprintf(w, "*%d\r\n", n)
		writeBulk(w, name)
		writeBulk(w, sub)
		return copyArgs(w, r, n-2)
	case "ACL":
		if n < 2 {
			break // the server answers the arity error
		}
		sub, err := redisWord(r)
		if err != nil {
			return err
		}
		if !slices.Contains(redisACLRead, redisKeyword(sub)) {
			return errRedisACL
		}
		fmt.Fprintf(w, "*%d\r\n", n)
		writeBulk(w, name)
		writeBulk(w, sub)
		return copyArgs(w, r, n-2)
	case "AUTH", "HELLO":
		if n > 64 {
			return errRedisFrame
		}
		args := [][]byte{name}
		for i := 1; i < n; i++ {
			size, err := redisBulkLen(r)
			if err != nil {
				return err
			}
			if size > redisMaxAuth {
				return errRedisFrame
			}
			a, err := readBulk(r, size)
			if err != nil {
				return err
			}
			args = append(args, a)
		}
		if redisKeyword(name) == "AUTH" {
			_, err := w.Write(respArray(redisAuth(name, user, password)))
			return err
		}
		hello, err := redisHello(args)
		if err != nil {
			return err
		}
		_, err = w.Write(respArray(hello))
		return err
	}
	fmt.Fprintf(w, "*%d\r\n", n)
	writeBulk(w, name)
	return copyArgs(w, r, n-1)
}

// redisWord reads a command name or subcommand: printable ASCII, at
// most redisMaxName bytes.
func redisWord(r *bufio.Reader) ([]byte, error) {
	size, err := redisBulkLen(r)
	if err != nil {
		return nil, err
	}
	if size == 0 || size > redisMaxName {
		return nil, errRedisName
	}
	b, err := readBulk(r, size)
	if err != nil {
		return nil, err
	}
	for _, c := range b {
		if c <= ' ' || c > '~' {
			return nil, errRedisName
		}
	}
	return b, nil
}

// redisKeyword is b in upper case, or "" if b holds a byte outside
// printable ASCII (Unicode case folding would match words Redis doesn't).
func redisKeyword(b []byte) string {
	for _, c := range b {
		if c <= ' ' || c > '~' {
			return ""
		}
	}
	return strings.ToUpper(string(b))
}

// writeBulk leaves errors to w's Flush: bufio keeps the first one.
func writeBulk(w *bufio.Writer, b []byte) {
	fmt.Fprintf(w, "$%d\r\n", len(b))
	_, _ = w.Write(b)
	_, _ = w.WriteString("\r\n")
}

// redisAuth is the relay's AUTH, whatever the client's said: the
// binding's user (none for requirepass) and the real password.
func redisAuth(name []byte, user, password string) [][]byte {
	if user == "" {
		return [][]byte{name, []byte(password)}
	}
	return [][]byte{name, []byte(user), []byte(password)}
}

// redisHello rebuilds HELLO [protover [AUTH user pass] [SETNAME name]]
// without AUTH; an option it doesn't know (or spelled with a byte Redis
// would ignore) closes the connection.
func redisHello(args [][]byte) ([][]byte, error) {
	out := [][]byte{args[0]}
	if len(args) == 1 {
		return out, nil
	}
	ver := string(args[1])
	if len(ver) == 0 || len(ver) > 2 || strings.Trim(ver, "0123456789") != "" {
		return nil, errRedisHello
	}
	out = append(out, args[1])
	for i := 2; i < len(args); i++ {
		switch redisKeyword(args[i]) {
		case "AUTH":
			if i+2 >= len(args) {
				return nil, errRedisHello
			}
			i += 2 // logged in already: dropped
		case "SETNAME":
			if i+1 >= len(args) {
				return nil, errRedisHello
			}
			out = append(out, args[i], args[i+1])
			i++
		default:
			return nil, errRedisHello
		}
	}
	return out, nil
}

func copyArgs(w *bufio.Writer, r *bufio.Reader, n int) error {
	for range n {
		size, err := redisBulkLen(r)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "$%d\r\n", size)
		if err := copyBulk(w, r, size); err != nil {
			return err
		}
	}
	return nil
}

// redisBulkLen reads a "$N" line: a bulk string of N bytes follows.
func redisBulkLen(r *bufio.Reader) (int, error) {
	line, err := readRESPLine(r, redisMaxLine)
	if err != nil || len(line) < 2 || line[0] != '$' {
		return 0, errRedisFrame
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 || n > redisMaxBulk || line[1:] != strconv.Itoa(n) {
		return 0, errRedisFrame
	}
	return n, nil
}

// copyBulk copies n bytes and the CRLF after them.
func copyBulk(w *bufio.Writer, r *bufio.Reader, n int) error {
	if _, err := io.CopyN(w, r, int64(n)); err != nil {
		return errRedisFrame
	}
	return crlf(w, r)
}

func readBulk(r *bufio.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, errRedisFrame
	}
	var end [2]byte
	if _, err := io.ReadFull(r, end[:]); err != nil || end != [2]byte{'\r', '\n'} {
		return nil, errRedisFrame
	}
	return b, nil
}

func crlf(w *bufio.Writer, r *bufio.Reader) error {
	var end [2]byte
	if _, err := io.ReadFull(r, end[:]); err != nil || end != [2]byte{'\r', '\n'} {
		return errRedisFrame
	}
	_, err := w.Write(end[:])
	return err
}

// readRESPLine reads a line ending in CRLF of at most maxLen bytes, without
// the CRLF.
func readRESPLine(r *bufio.Reader, maxLen int) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if len(b) > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		if c == '\n' {
			if len(b) == 0 || b[len(b)-1] != '\r' {
				return "", errors.New("bare LF")
			}
			return string(b[:len(b)-1]), nil
		}
		if len(b) > maxLen {
			return "", errors.New("line too long")
		}
		b = append(b, c)
	}
}

func respArray(args [][]byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n", len(a))
		b.Write(a)
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

// redisTell answers the client's first command with an error.
func redisTell(ss *dbSession, e *dbError) {
	if e.tell == "" {
		return
	}
	_, _ = ss.client.Write([]byte("-ERR " + strings.NewReplacer("\r", " ", "\n", " ").Replace(e.tell) + "\r\n"))
}
