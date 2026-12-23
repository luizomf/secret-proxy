package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// pbVar is a varint field num holding v.
func pbVar(num int, v uint64) []byte { return binary.AppendUvarint(pbTag(nil, num, 0), v) }

func crc32c(s string) uint64 { return uint64(crc32.Checksum([]byte(s), castagnoli)) }

// pbAt is the payload at path in msg, or false when it isn't there once.
func pbAt(msg []byte, path ...int) ([]byte, bool) {
	cur := msg
	for _, num := range path {
		fs, ok := pbFields(cur)
		if !ok {
			return nil, false
		}
		var hit []pbField
		for _, f := range fs {
			if f.num == num {
				hit = append(hit, f)
			}
		}
		if len(hit) != 1 {
			return nil, false
		}
		cur = hit[0].val
		if hit[0].typ != 2 {
			cur = hit[0].raw
		}
	}
	return cur, true
}

func TestParseGRPCLoc(t *testing.T) {
	l, err := parseGRPCLoc("/google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion/2/1")
	if err != nil || l.method != "/google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion" || !slices.Equal(l.path, []int{2, 1}) {
		t.Errorf("got %+v, %v", l, err)
	}
	if l, err := parseGRPCLoc("/Greeter/SayHello/536870911"); err != nil || l.path[0] != 1<<29-1 {
		t.Errorf("no package, largest field: %+v, %v", l, err)
	}
	for _, bad := range []string{
		"", "/", "/svc/Method", "svc/Method/1", "/svc//1", "//Method/1", "/svc/Method/", "/svc/Method/0",
		"/svc/Method/01", "/svc/Method/-1", "/svc/Method/536870912", "/svc/Method/x", "/svc/Me thod/1", "/svc/Add%53/1",
		"/svc/Method/1//2",
	} {
		if _, err := parseGRPCLoc(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// A field found whole at its path is swapped with every length around it
// written again (a value whose length crosses 127 grows each prefix by a
// byte), the fields beside it kept in order, unknown ones included, and
// a CRC32C of the placeholder beside it recomputed for the real value.
func TestGRPCFindSet(t *testing.T) {
	const p = "ph-proxymanaged0000000"
	long := strings.Repeat("R", 200) // past 127: two-byte lengths
	unknown := pbVar(99, 7)
	cases := []struct {
		name      string
		msg       []byte
		path      []int
		real      string
		want      []byte // nil: not found
		unread    string
		partial   bool
		checkBack func(t *testing.T, out []byte)
	}{
		{
			name: "top level, KMS shape (Int64Value crc beside)", path: []int{2}, real: "real-value",
			msg:  slices.Concat(pbBytes(1, []byte("projects/p/keys/k")), pbBytes(2, []byte(p)), pbBytes(7, pbVar(1, crc32c(p))), unknown),
			want: slices.Concat(pbBytes(1, []byte("projects/p/keys/k")), pbBytes(2, []byte("real-value")), pbBytes(7, pbVar(1, crc32c("real-value"))), unknown),
		},
		{
			name: "nested, Secret Manager shape (int64 crc beside)", path: []int{2, 1}, real: long,
			msg:  slices.Concat(pbBytes(1, []byte("projects/p/secrets/s")), pbBytes(2, slices.Concat(pbBytes(1, []byte(p)), pbVar(2, crc32c(p)))), unknown),
			want: slices.Concat(pbBytes(1, []byte("projects/p/secrets/s")), pbBytes(2, slices.Concat(pbBytes(1, []byte(long)), pbVar(2, crc32c(long)))), unknown),
		},
		{
			name: "an echo's newline goes with the real value", path: []int{2, 1}, real: "real-value",
			msg:  pbBytes(2, slices.Concat(pbVar(2, crc32c(p+"\n")), pbBytes(1, []byte(p+"\n")))),
			want: pbBytes(2, slices.Concat(pbVar(2, crc32c("real-value\n")), pbBytes(1, []byte("real-value\n")))),
		},
		{
			name: "another checksum, or one a level up, stays", path: []int{2, 1}, real: "real-value",
			msg:  slices.Concat(pbVar(3, crc32c(p)), pbBytes(2, slices.Concat(pbBytes(1, []byte(p)), pbVar(2, 12345), pbBytes(4, pbVar(2, crc32c(p)))))),
			want: slices.Concat(pbVar(3, crc32c(p)), pbBytes(2, slices.Concat(pbBytes(1, []byte("real-value")), pbVar(2, 12345), pbBytes(4, pbVar(2, crc32c(p)))))),
		},
		{name: "not there", path: []int{3}, msg: pbBytes(2, []byte(p))},
		{name: "a varint at the path", path: []int{2}, msg: pbVar(2, 5)},
		{name: "elsewhere in the message", path: []int{1}, msg: slices.Concat(pbBytes(1, []byte("x")), pbBytes(2, []byte(p)))},
		{name: "the leaf twice", path: []int{2}, msg: slices.Concat(pbBytes(2, []byte(p)), pbBytes(2, []byte("x"))), unread: unreadDuplicateField},
		{name: "a message on the way twice", path: []int{2, 1}, msg: slices.Concat(pbBytes(2, pbBytes(1, []byte(p))), pbBytes(2, nil)), unread: unreadDuplicateField},
		{name: "a group", path: []int{2}, msg: slices.Concat(pbTag(nil, 5, 3), pbTag(nil, 5, 4), pbBytes(2, []byte(p))), unread: unreadMalformedProtobuf},
		{name: "a string on the way", path: []int{2, 1}, msg: pbBytes(2, []byte("not protobuf "+p)), unread: unreadMalformedProtobuf},
		{name: "cut", path: []int{2}, msg: pbBytes(2, []byte(p))[:10], unread: unreadMalformedProtobuf},
		{name: "beside something else", path: []int{2}, msg: pbBytes(2, []byte("KEY="+p)), partial: true},
		{name: "twice in the field", path: []int{2}, msg: pbBytes(2, []byte(p+p)), partial: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found, nl, unread, partial := grpcFind(c.msg, c.path, p)
			if unread != c.unread || partial != c.partial || found != (c.want != nil) {
				t.Fatalf("found %v, unread %q, partial %v", found, unread, partial)
			}
			if !found {
				return
			}
			old, leaf := p, c.real
			if nl {
				old, leaf = p+"\n", c.real+"\n"
			}
			out := grpcSet(c.msg, c.path, []byte(old), []byte(leaf))
			if !bytes.Equal(out, c.want) {
				t.Errorf("got  %x\nwant %x", out, c.want)
			}
			if got, ok := pbAt(out, c.path...); !ok || string(got) != leaf {
				t.Errorf("the field reads %q back", got)
			}
		})
	}
}

// grpcTestJob swaps TEST_KEY's placeholder at field 2/1 and OTHER_KEY's at
// field 3, with deny for OTHER_KEY when set.
func grpcTestJob(enc string, deny error) *grpcJob {
	k := &Secret{Name: "TEST_KEY", Placeholder: ph}
	o := &Secret{Name: "OTHER_KEY", Placeholder: ph2}
	return &grpcJob{
		secrets: []grpcSecret{{s: k, paths: [][]int{{2, 1}}}, {s: o, paths: [][]int{{3}}, deny: deny}},
		vals:    map[*Secret]string{k: realVal, o: real2},
		enc:     enc,
	}
}

// smMsg is a Secret Manager AddSecretVersion request carrying v.
func smMsg(v string) []byte {
	return slices.Concat(pbBytes(1, []byte("projects/p/secrets/s")), pbBytes(2, slices.Concat(pbBytes(1, []byte(v)), pbVar(2, crc32c(v)))))
}

func grpcFrameB(flag byte, m []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(m))), m...)
}

// The request reader swaps message by message, whatever the read sizes:
// a message holding a placeholder at its field goes on swapped,
// uncompressed, with its new length; any other goes on byte for byte,
// compressed or not.
func TestGRPCSwapReader(t *testing.T) {
	gz := func(m []byte) []byte { return encodeAs(t, "gzip", m) }
	plain := pbBytes(1, []byte("no secret here "+ph)) // the placeholder outside a field: as it came
	in := slices.Concat(
		grpcFrameB(0, smMsg(ph)),
		grpcFrameB(0, plain),
		grpcFrameB(0, nil),
		grpcFrameB(1, gz(smMsg(ph))),
		grpcFrameB(1, gz(plain)),
		grpcFrameB(0, slices.Concat(smMsg(ph), pbBytes(3, []byte(ph2)))),
	)
	want := slices.Concat(
		grpcFrameB(0, smMsg(realVal)),
		grpcFrameB(0, plain),
		grpcFrameB(0, nil),
		grpcFrameB(0, smMsg(realVal)),
		grpcFrameB(1, gz(plain)),
		grpcFrameB(0, slices.Concat(smMsg(realVal), pbBytes(3, []byte(real2)))),
	)
	j := grpcTestJob("gzip", nil)
	r := j.reader(io.NopCloser(iotest.OneByteReader(bytes.NewReader(in))))
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%v\ngot  %x\nwant %x", err, got, want)
	}
	if u := j.swapped(); !slices.Equal(u, []string{"TEST_KEY", "OTHER_KEY"}) || j.skipNote() != "" {
		t.Errorf("swapped %v, note %q", u, j.skipNote())
	}
	// zstd and deflate, gRPC's other codings the proxy decodes; zstd's
	// decoder serves the whole stream.
	for _, enc := range []string{"zstd", "deflate"} {
		j = grpcTestJob(enc, nil)
		m := grpcFrameB(1, encodeAs(t, enc, smMsg(ph)))
		got, err = io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(slices.Concat(m, m, m)))))
		if one := grpcFrameB(0, smMsg(realVal)); err != nil || !bytes.Equal(got, slices.Concat(one, one, one)) {
			t.Errorf("%s: %v, %x", enc, err, got)
		}
	}
}

// Walking a message to a field allocates nothing, whatever it holds: a
// million two-byte fields mustn't cost a million field records.
// AllocsPerRun counts the whole process, goroutines other tests left
// running included (under -race, enough to show), so the runs are many
// and a stray allocation passes; one per field would be half a million.
func TestGRPCFindAllocs(t *testing.T) {
	msg := slices.Concat(bytes.Repeat([]byte{0x08, 0x00}, 1<<19), smMsg(ph))
	if n := testing.AllocsPerRun(50, func() {
		if found, _, _, _ := grpcFind(msg, []int{2, 1}, ph); !found {
			t.Fatal("not found")
		}
	}); n > 2 {
		t.Errorf("%v allocations", n)
	}
	// The swap's own walk, a CRC sibling's included, allocates only the
	// message it writes, whatever the leaf's neighbours hold.
	tiny := bytes.Repeat([]byte{0x08, 0x00}, 1<<18)
	msg = slices.Concat(tiny, pbBytes(2, slices.Concat(pbBytes(1, []byte(ph)), pbBytes(9, tiny))))
	j := grpcTestJob("", nil)
	if n := testing.AllocsPerRun(50, func() {
		if out, err := j.swap(msg); err != nil || out == nil {
			t.Fatal(err)
		}
	}); n > 20 {
		t.Errorf("swap: %v allocations", n)
	}
}

// The transport may close the body from another goroutine while a
// message is being decoded (HTTP/2 does on a reset): no race (-race).
func TestGRPCSwapReaderCloseWhileReading(t *testing.T) {
	m := grpcFrameB(1, encodeAs(t, "zstd", smMsg(ph)))
	r := grpcTestJob("zstd", nil).reader(io.NopCloser(bytes.NewReader(bytes.Repeat(m, 200))))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, r)
	}()
	_ = r.Close()
	<-done
}

// What the reader can't read goes on as it came, and so does the rest of
// the stream, a later placeholder included: never a real value where it
// didn't read. The note says why, once.
func TestGRPCSwapReaderPasses(t *testing.T) {
	defer func(old int) { grpcMaxScrub = old }(grpcMaxScrub)
	grpcMaxScrub = 4 << 10
	later := grpcFrameB(0, smMsg(ph))
	for name, c := range map[string]struct {
		enc   string
		first []byte
		note  string
	}{
		"snappy":       {"snappy", grpcFrameB(1, smMsg(ph)), "a message compressed in a coding the proxy doesn't decode"},
		"no encoding":  {"", grpcFrameB(1, smMsg(ph)), "a message compressed in a coding the proxy doesn't decode"},
		"not gzip":     {"gzip", grpcFrameB(1, smMsg(ph)), "an undecodable compressed message"},
		"bomb":         {"gzip", grpcFrameB(1, encodeAs(t, "gzip", bytes.Repeat([]byte("x"), 8<<10))), "a message over 16 MiB decoded"},
		"odd flag":     {"", grpcFrameB(2, smMsg(ph)), "an unknown message flag"},
		"trailer flag": {"", grpcFrameB(0x80, smMsg(ph)), "an unknown message flag"},
		"over the cap": {"", grpcFrameB(0, slices.Concat(smMsg(ph), pbBytes(9, make([]byte, 4<<10)))), "a message over 16 MiB"},
	} {
		var told []string
		j := grpcTestJob(c.enc, nil)
		j.skipped = func(why string) { told = append(told, why) }
		in := slices.Concat(c.first, later)
		got, err := io.ReadAll(j.reader(io.NopCloser(iotest.HalfReader(bytes.NewReader(in)))))
		if err != nil || !bytes.Equal(got, in) || bytes.Contains(got, []byte(realVal)) {
			t.Errorf("%s: %v, %d bytes, want the %d sent", name, err, len(got), len(in))
		}
		if !slices.Equal(told, []string{c.note}) || j.skipNote() != c.note || len(j.swapped()) != 0 {
			t.Errorf("%s: told %q, note %q, swapped %v", name, told, j.skipNote(), j.swapped())
		}
	}
	// A cut message or prefix goes on as it came, and the cut with it: the
	// request fails rather than end as if whole. So does the client's own
	// read error.
	for _, cut := range [][]byte{later[:3], later[:12]} {
		j := grpcTestJob("", nil)
		got, err := io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(cut))))
		if !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got, cut) {
			t.Errorf("cut at %d: %v, %x", len(cut), err, got)
		}
	}
	gone := errors.New("client gone")
	j0 := grpcTestJob("", nil)
	got0, err := io.ReadAll(j0.reader(io.NopCloser(io.MultiReader(bytes.NewReader(later[:12]), iotest.ErrReader(gone)))))
	if !errors.Is(err, gone) || !bytes.Equal(got0, later[:12]) {
		t.Errorf("a read error mid-message: %v, %x", err, got0)
	}
	// A field it can't read goes on as it came, noted only when the
	// message holds the placeholder; the stream goes on being read.
	dup := slices.Concat(pbBytes(2, pbBytes(1, []byte(ph))), pbBytes(2, nil))
	j := grpcTestJob("", nil)
	in := slices.Concat(grpcFrameB(0, dup), later)
	got, err := io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(in))))
	if want := slices.Concat(grpcFrameB(0, dup), grpcFrameB(0, smMsg(realVal))); err != nil || !bytes.Equal(got, want) || j.skipNote() != unreadDuplicateField {
		t.Errorf("duplicate: %v, note %q\ngot  %x\nwant %x", err, j.skipNote(), got, want)
	}
	j = grpcTestJob("", nil)
	noPh := slices.Concat(pbBytes(2, pbBytes(1, []byte("x"))), pbBytes(2, nil))
	if _, err := io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(grpcFrameB(0, noPh))))); err != nil || j.skipNote() != "" {
		t.Errorf("a duplicate without a placeholder: %v, note %q", err, j.skipNote())
	}
}

// A message the proxy refuses never leaves, not a byte of it: the read
// fails with the refusal after the messages before it.
func TestGRPCSwapReaderRefuses(t *testing.T) {
	denied := &refusal{"OTHER_KEY is not granted to sandbox s", "not granted"}
	first := grpcFrameB(0, smMsg(ph))
	for name, c := range map[string]struct {
		msg  []byte
		want error
	}{
		"beside something else": {smMsg("KEY=" + ph), nil},
		"denied":                {pbBytes(3, []byte(ph2)), denied},
	} {
		j := grpcTestJob("", denied)
		in := slices.Concat(first, grpcFrameB(0, c.msg), grpcFrameB(0, smMsg(ph)))
		got, err := io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(in))))
		var rf *refusal
		if !errors.As(err, &rf) || c.want != nil && err != c.want { //nolint:errorlint // the very error the job was given
			t.Errorf("%s: %v", name, err)
		}
		if !bytes.Equal(got, grpcFrameB(0, smMsg(realVal))) {
			t.Errorf("%s: %x went out, want only the first message", name, got)
		}
		if strings.Contains(err.Error(), realVal) || strings.Contains(err.Error(), ph) {
			t.Errorf("%s: the refusal quotes a value: %v", name, err)
		}
	}
	// A message the swap takes past the cap: refused, nothing of it sent.
	defer func(n int) { grpcMaxScrub = n }(grpcMaxScrub)
	grpcMaxScrub = len(smMsg(ph)) // the real value is a byte longer
	j := grpcTestJob("", nil)
	got, err := io.ReadAll(j.reader(io.NopCloser(bytes.NewReader(grpcFrameB(0, smMsg(ph))))))
	var rf *refusal
	if !errors.As(err, &rf) || !strings.Contains(err.Error(), "over 16 MiB once swapped") || len(got) != 0 || len(j.swapped()) != 0 {
		t.Errorf("over the cap once swapped: %v, %x, swapped %v", err, got, j.swapped())
	}
}

// A message that goes on as it came counts no secret as swapped, even
// one swapped in it before another field stopped the read.
func TestGRPCSwapCountsOnlySent(t *testing.T) {
	j := grpcTestJob("", nil)
	msg := slices.Concat(smMsg(ph), pbBytes(3, []byte(ph2)), pbBytes(3, nil)) // OTHER_KEY's field twice
	out, err := j.swap(msg)
	if err != nil || out != nil || len(j.swapped()) != 0 || j.skipNote() != unreadDuplicateField {
		t.Errorf("out %x, err %v, swapped %v, note %q", out, err, j.swapped(), j.skipNote())
	}
}

// A secret's grpc locations parse, and none of one method lies inside
// another (which swapped would hang on their order).
func TestGRPCLocationsValidate(t *testing.T) {
	const m = "/pkg.Svc/Put"
	for locs, want := range map[string]string{
		m + "/2/1":                   "",
		m + "/2/1 " + m + "/3":       "",
		m + "/2/1 /pkg.Svc/Other/2":  "",
		m + "/2 " + m + "/2/1":       "overlap",
		m + "/2/1 " + m + "/2":       "overlap",
		m + "/2/1 " + m + "/2/1":     "overlap",
		"/pkg.Svc/Put?x/2":           "protobuf names",
		m + "/1/1/1/1/1/1/1/1/1/1/1": "at most 10",
		m + "/0":                     "field numbers",
	} {
		s := &Secret{Name: "K", Placeholder: "k-proxymanagedK", Hosts: []string{"a.example"}, GRPC: strings.Fields(locs)}
		err := s.validateLocations()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", locs, err, want)
		}
	}
}
