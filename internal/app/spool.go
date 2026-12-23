package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// A body past bodyMax, to inspect, is spooled: read whole into a file
// under the state dir's spool/ (0700), opened 0600 and unlinked at once,
// so it has no name while in use and a crash leaves nothing behind (the
// startup sweep takes what a crash between the two left). The file holds
// what the client sent, placeholders included, and never a real value:
// the swapped body goes out as pieces of the file with each real value,
// held in memory, between them. As for any body, it is read whole before
// the dial, and goes out decoded when swapped.

// BodyLimits is the config's "bodies": how big a request body the proxy
// reads to swap a placeholder in it.
type BodyLimits struct {
	MaxMB  int `json:"max_mb,omitzero"`  // the biggest body read, past 32 MiB to disk (default 1024)
	DiskMB int `json:"disk_mb,omitzero"` // all spooled bodies at once (default 4096, at least max_mb)
	// SignMB: the biggest body held in memory to hash or sign it (a
	// SigV4 request that declares no payload hash, an HMAC over the
	// body); default 32 (signBodyCap).
	SignMB int `json:"sign_mb,omitzero"`
}

// Bounds and defaults of bodies.
const (
	bodyMaxMBDefault  = 1024
	bodyDiskMBDefault = 4096
	bodyMBLimit       = 1 << 20 // 1 TiB
	signMBLimit       = 256     // held in memory, not spooled: one per request at once
)

// mib is a MiB of bodies' limits: tests shrink it.
var mib int64 = 1 << 20

func (b *BodyLimits) validate() error {
	if b == nil {
		return nil
	}
	minMB := int(bodyMax / mib)
	if b.MaxMB != 0 && (b.MaxMB < minMB || b.MaxMB > bodyMBLimit) {
		return fmt.Errorf("bodies.max_mb: %d to %d (0 or absent: %d)", minMB, bodyMBLimit, bodyMaxMBDefault)
	}
	maxMB := b.MaxMB
	if maxMB == 0 {
		maxMB = bodyMaxMBDefault
	}
	if b.DiskMB != 0 && (b.DiskMB > bodyMBLimit || b.DiskMB < maxMB) {
		return fmt.Errorf("bodies.disk_mb: at least bodies.max_mb, at most %d (0 or absent: %d)", bodyMBLimit, bodyDiskMBDefault)
	}
	if b.SignMB < 0 || b.SignMB > signMBLimit {
		return fmt.Errorf("bodies.sign_mb: 1 to %d (0 or absent: %d)", signMBLimit, signBodyCap>>20)
	}
	return nil
}

// signCap is the most body the proxy holds to hash or sign a request:
// bodies.sign_mb, else signBodyCap.
func (c *Config) signCap() int64 {
	if c != nil && c.Bodies != nil && c.Bodies.SignMB > 0 {
		return int64(c.Bodies.SignMB) * mib
	}
	return signBodyCap
}

// spoolLimits is what bodies sets, in bytes.
type spoolLimits struct{ max, disk int64 }

func (c *Config) spoolLimits() spoolLimits {
	maxMB, diskMB := bodyMaxMBDefault, 0
	if c.Bodies != nil {
		if c.Bodies.MaxMB > 0 {
			maxMB = c.Bodies.MaxMB
		}
		diskMB = c.Bodies.DiskMB
	}
	if diskMB == 0 {
		diskMB = max(bodyDiskMBDefault, maxMB)
	}
	return spoolLimits{max: int64(maxMB) * mib, disk: int64(diskMB) * mib}
}

func (l spoolLimits) overCap() string {
	return fmt.Sprintf("over the size cap (%d MiB; bodies.max_mb in the config raises it)", l.max/mib)
}

var (
	// spoolSlots bound the bodies spooled at once (each holds a file and
	// the client's connection); one that finds none within
	// bodyReadTimeout goes out unswapped.
	spoolSlots = make(chan struct{}, 4)
	// spoolMinRate is the pace a spooled body must keep (after
	// bigBodyGrace), or it goes out unswapped: a body crawling in holds
	// its disk and slot for no one else.
	spoolMinRate = int64(256 << 10)
	// spoolFreeFloor is the free space a spool leaves on its disk, where
	// the store and the logs live too.
	spoolFreeFloor = int64(1 << 30)
	// spoolCheckEvery is how often, in bytes written, a spool looks at
	// the free space again.
	spoolCheckEvery = int64(64 << 20)
	// spoolOpened sees each spool file opened (tests read it back).
	spoolOpened = func(*os.File) {}
)

// spooler holds a proxy's spool dir and how much of disk_mb its spooled
// bodies take.
type spooler struct {
	dir  string
	log  *slog.Logger // where a failure's OS error goes (it names paths)
	mu   sync.Mutex
	used int64
}

// newSpooler is the spool under state, swept of what a crash left.
func newSpooler(state string, log *slog.Logger) *spooler {
	s := &spooler{dir: filepath.Join(state, "spool"), log: log}
	if names, err := filepath.Glob(filepath.Join(s.dir, "body-*")); err == nil {
		for _, n := range names {
			_ = os.Remove(n) // an open one, of a proxy still running, has no name to find
		}
	}
	return s
}

// create opens a spool file, 0600, already without a name.
func (s *spooler) create() (*os.File, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(s.dir, 0o700); err != nil { //nolint:gosec // G302 is for files: a directory owner-only needs its x bit
		return nil, err
	}
	f, err := os.CreateTemp(s.dir, "body-*")
	if err != nil {
		return nil, err
	}
	// A start's sweep may have taken the name already.
	if err := os.Remove(f.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.Close()
		return nil, err
	}
	spoolOpened(f)
	return f, nil
}

// failed logs why a spool failed and is the reason a client may see:
// the OS error stays in the log, since it names the state dir's path.
func (s *spooler) failed(err error) string {
	if s.log != nil {
		s.log.Warn("request body spool failed", "err", err)
	}
	return skipSpoolFailed
}

// skipSpoolFailed is the reason for a body the spool couldn't take.
const skipSpoolFailed = "couldn't spool it (the proxy's log says why)"

// reserve takes n bytes of disk, if the spooled bodies' total stays
// within it.
func (s *spooler) reserve(n, disk int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used+n > disk {
		return false
	}
	s.used += n
	return true
}

func (s *spooler) give(n int64) {
	s.mu.Lock()
	s.used -= n
	s.mu.Unlock()
}

// diskFree is the space an unprivileged writer has left where dir is.
func diskFree(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	// In float: Bsize is uint32 on darwin, int64 on Linux, and the
	// product fits an int64 only because disks are small.
	return int64(min(float64(st.Bavail)*float64(st.Bsize), 1<<62)), nil
}

// held is a body read whole: in memory (mem), or past bodyMax in a spool
// file (its first n bytes), then with mem what was read past the file
// when reading stopped short.
type held struct {
	mem []byte
	f   *os.File
	n   int64
}

func (h held) size() int64 { return h.n + int64(len(h.mem)) }

// reader yields h from its start.
func (h held) reader() io.Reader {
	if h.f == nil {
		return bytes.NewReader(h.mem)
	}
	return io.MultiReader(io.NewSectionReader(h.f, 0, h.n), bytes.NewReader(h.mem))
}

// at reads h anywhere: a held body read whole is in memory or in its
// file, never both.
func (h held) at() io.ReaderAt {
	if h.f == nil {
		return bytes.NewReader(h.mem)
	}
	return h.f
}

// spooledBody is a request body past bodyMax: as sent, and decoded
// (plain is raw for one without a coding). Either may be in memory.
type spooledBody struct{ raw, plain held }

// bodyReader reads one request's body for readBody: its memory slot, its
// spool slot, files and disk.
type bodyReader struct {
	mem     *bodySlot
	spool   *bodySlot
	sp      *spooler
	lim     spoolLimits
	files   []*os.File
	used    int64 // bytes of disk_mb reserved
	endOnce sync.Once
}

// end closes the files and gives back the disk and slots: once what was
// read has gone on, or when the request ends.
func (rd *bodyReader) end() {
	rd.endOnce.Do(func() {
		for _, f := range rd.files {
			f.Close()
		}
		if rd.sp != nil {
			rd.sp.give(rd.used)
		}
		rd.mem.free()
		rd.spool.free()
	})
}

// hold reads src whole, in memory up to bodyMax (readHeld), then on to
// lim.max in a spool file. size is src's length if known (-1: not);
// client says src is the client's body (paced, its read deadline moved),
// not a decoder.
func (rd *bodyReader) hold(ctx context.Context, src io.Reader, size int64, client bool) (held, string, error) {
	if size > bodyMax {
		return rd.spill(ctx, nil, src, client)
	}
	var pace func(int64) bool
	if client {
		pace = rd.mem.pace
	}
	b, skip, err := readHeld(src, size, func() bool { return rd.mem.grow(ctx, client) }, pace)
	if err != nil || skip != skipPastMax {
		return held{mem: b}, skip, err
	}
	return rd.spill(ctx, b, src, client)
}

// spill writes head, then the rest of src, to a spool file, up to
// lim.max. Reading from the client, it gives the memory slot back once
// head is on disk, and paces what's left at spoolMinRate.
func (rd *bodyReader) spill(ctx context.Context, head []byte, src io.Reader, client bool) (held, string, error) {
	h := held{mem: head}
	if rd.sp == nil || rd.lim.max <= bodyMax {
		return h, rd.lim.overCap(), nil
	}
	if !rd.spool.grow(ctx, client) {
		return h, "busy (other spooled bodies hold every slot)", nil
	}
	f, skip := rd.create()
	if skip != "" {
		return h, skip, nil
	}
	h = held{f: f}
	if skip := rd.write(&h, head); skip != "" {
		return h, skip, nil
	}
	if client {
		rd.mem.free()
	}
	buf := make([]byte, 1<<20)
	var read int64
	for {
		n, err := src.Read(buf)
		read += int64(n)
		if n > 0 {
			if h.size()+int64(n) > rd.lim.max {
				h.mem = append(h.mem, buf[:n]...)
				return h, rd.lim.overCap(), nil
			}
			if skip := rd.write(&h, buf[:n]); skip != "" {
				return h, skip, nil
			}
			if client && rd.spool.pace(read) {
				return h, fmt.Sprintf("too slow (under %d KiB/s)", spoolMinRate>>10), nil
			}
		}
		if errors.Is(err, io.EOF) {
			return h, "", nil
		}
		if err != nil {
			return h, "", err
		}
	}
}

// write appends p to h's file, within disk_mb and spoolFreeFloor; what
// it can't write stays in h.mem, and skip says why.
func (rd *bodyReader) write(h *held, p []byte) (skip string) {
	if len(p) == 0 {
		return ""
	}
	keep := func(why string, from int) string {
		h.mem = append(h.mem, p[from:]...)
		return why
	}
	if !rd.sp.reserve(int64(len(p)), rd.lim.disk) {
		return keep(fmt.Sprintf("the spool is full (%d MiB of bodies being read; bodies.disk_mb in the config raises it)", rd.lim.disk/mib), 0)
	}
	rd.used += int64(len(p))
	if h.n/spoolCheckEvery != (h.n+int64(len(p)))/spoolCheckEvery || h.n == 0 {
		if free, err := diskFree(rd.sp.dir); err == nil && free-int64(len(p)) < spoolFreeFloor {
			return keep(fmt.Sprintf("the disk is nearly full (under %d MiB free where the state dir is)", spoolFreeFloor>>20), 0)
		}
	}
	n, err := h.f.Write(p)
	h.n += int64(n)
	if err != nil {
		return keep(rd.sp.failed(err), n)
	}
	return ""
}

// create opens a spool file for this body; skip says why it couldn't.
func (rd *bodyReader) create() (*os.File, string) {
	f, err := rd.sp.create()
	if err != nil {
		return nil, rd.sp.failed(err)
	}
	rd.files = append(rd.files, f)
	return f, ""
}

// toDisk moves a body held in memory to a spool file, so a spooled
// request holds no memory slot.
func (rd *bodyReader) toDisk(h held) (held, string) {
	if h.f != nil || len(h.mem) == 0 {
		return h, ""
	}
	f, skip := rd.create()
	if skip != "" {
		return h, skip
	}
	out := held{f: f}
	if skip := rd.write(&out, h.mem); skip != "" {
		return h, skip
	}
	return out, ""
}

// swappedStream is how a spooled body goes out swapped: the decoded body
// between the sites, read from its file each time open is called (a
// retry calls it again), and each real value in memory; n is its length.
func (sb *spooledBody) swappedStream(swaps []swap, value func(*Secret) string) (open func() io.Reader, n int64, err error) {
	body := sb.plain
	ss := slices.Clone(swaps)
	slices.SortFunc(ss, func(a, b swap) int { return a.start - b.start })
	puts := make([]string, len(ss))
	n = body.size()
	var prev int64
	for i, sw := range ss {
		if int64(sw.start) < prev || int64(sw.end) > body.size() || sw.start > sw.end {
			return nil, 0, errors.New("overlapping or out-of-range swap sites")
		}
		puts[i] = sw.put(value(sw.secret))
		n += int64(len(puts[i]) - (sw.end - sw.start))
		prev = int64(sw.end)
	}
	at := body.at()
	open = func() io.Reader {
		rs := make([]io.Reader, 0, 2*len(ss)+1)
		var prev int64
		for i, sw := range ss {
			rs = append(rs, io.NewSectionReader(at, prev, int64(sw.start)-prev), strings.NewReader(puts[i]))
			prev = int64(sw.end)
		}
		return io.MultiReader(append(rs, io.NewSectionReader(at, prev, body.size()-prev))...)
	}
	return open, n, nil
}

// view is the decoded body, to read anywhere, and its size.
func (b *reqBody) view() (io.ReaderAt, int64) {
	if b.spooled != nil {
		return b.spooled.plain.at(), b.spooled.plain.size()
	}
	return memAt(b.plain), int64(len(b.plain))
}

// memAt is a body held in memory, read anywhere: the finders that need
// the bytes whole (json_base64, protobuf) take it as it is.
type memAt []byte

func (m memAt) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(m).ReadAt(p, off)
}
