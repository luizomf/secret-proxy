package app

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
)

// A sandbox's egress policy reads like a firewall's: a profile gives the
// base lists, the sandbox's own lists add to them, and any list entry may
// be "@FILE", a file of entries. Precedence, strongest first:
//
//  1. the address floor: an internal address is never dialed unless an
//     internal entry names the host (resolveFor);
//  2. deny: refused before anything that allows, whatever allows it
//     (allow, internal, raw or a granted secret's hosts);
//  3. allow, internal and raw entries;
//  4. the granted secrets' hosts.
//
// Anything none of them names is refused (default deny).

// Profile is a named set of lists sandboxes can start from. It grants no
// secrets: grants stay per sandbox, since they decide what its
// environment holds.
type Profile struct {
	Name     string   `json:"name"`
	Allow    []string `json:"allow,omitzero"`
	Deny     []string `json:"deny,omitzero"`
	Internal []string `json:"internal,omitzero"`
	Raw      []string `json:"raw,omitzero"`

	listErr error // a list file of its is broken (validateSandboxes)
}

// builtinProfiles can't be redefined. open is any public host on 443 and
// 80 (devvm's internet tier, sbx's allow-all minus the address floor);
// closed is nothing beyond the granted secrets' hosts (devvm's none tier,
// sbx's deny-all), which is also what a sandbox with no lists gets.
var builtinProfiles = map[string]Profile{
	"open":   {Name: "open", Allow: []string{"*", "*:80"}},
	"closed": {Name: "closed"},
}

// reasonDenied is a deny entry's refusal (reasonNotAllowed, in
// sandbox.go, is default deny's). `log -hints` never suggests an allow
// line for it.
const reasonDenied = "on the sandbox's deny list"

// policy is a sandbox's effective lists: its profile's, then its own,
// list files read and every entry normalized. Built by validate; never
// written back to the config.
type policy struct {
	allow, deny, internal, raw []string
	files                      []string // list files read, absolute
	denied                     denySet  // deny, parsed once per load
}

// listKind is one of the four lists: how its entries parse.
type listKind struct {
	field string
	parse func(string) (string, error)
	want  string // what an entry looks like, for errors
}

var (
	allowList    = listKind{"allow", parseAllowPattern, "host, *.suffix, host:port, * or *:port"}
	denyList     = listKind{"deny", parseDenyPattern, "host, *.suffix, host:port, host:* or *:port"}
	internalList = listKind{"internal", parseExactPattern, "one host or host:port, no wildcards"}
	rawList      = listKind{"raw", parseExactPattern, "one host:port, no wildcards"}
)

// parseExactPattern is an internal or raw entry: one host, no wildcard.
func parseExactPattern(a string) (string, error) {
	if strings.Contains(a, "*") {
		return "", errors.New("internal and raw entries name one host, no wildcards")
	}
	return parseHostPattern(a)
}

// parseDenyPattern is an allow pattern whose missing port means every
// port ("name:*"): a deny of evil.com must not leave evil.com:80 open
// under "*:80". "*:port" denies every host on that port (address
// literals too). A bare "*" would deny every name: use the closed
// profile instead.
func parseDenyPattern(a string) (string, error) {
	if a == "*" || a == "*:*" {
		return "", fmt.Errorf("deny %s would refuse every host; use \"profile\": \"closed\" and list what it may reach", a)
	}
	if strings.HasPrefix(a, "*:") {
		return parseAllowPattern(a)
	}
	if h, p, err := net.SplitHostPort(a); err == nil {
		if p == "*" {
			n, err := parseHostPattern(h)
			if err != nil {
				return "", err
			}
			h, _, _ := net.SplitHostPort(n)
			return net.JoinHostPort(h, "*"), nil
		}
		return parseHostPattern(a)
	}
	n, err := parseHostPattern(a)
	if err != nil {
		return "", err
	}
	h, _, _ := net.SplitHostPort(n)
	return net.JoinHostPort(h, "*"), nil
}

// listReader reads each list file once per load, so every sandbox and
// profile naming it sees the same content, and keeps the stamp of what it
// read: a file written during the load differs from its stamp, so the
// next poll reads it again.
type listReader struct {
	dir    string     // the config's folder: names resolve against it
	files  []string   // every list file named, in order
	stamps fileStamps // each one's state when read
	read   map[string]listContent
}

type listContent struct {
	lines   []string
	openErr error // the file couldn't be opened
	err     error // it was opened, not read through
}

func newListReader(dir string) *listReader {
	return &listReader{dir: dir, stamps: fileStamps{}, read: map[string]listContent{}}
}

// expandList reads one list: inline entries and "@FILE" entries, each
// parsed by kind. Files resolve against the config's folder, hold one
// entry per line, '#' starts a comment, and may not name other files.
// An error names the file and line. files collects the files named. A
// broken file doesn't stop it: the rest is still checked, so a bad
// inline entry fails the config whatever file is broken beside it, and
// the first file error comes back once nothing else is wrong.
func (r *listReader) expandList(kind listKind, entries []string, files *[]string) ([]string, error) {
	var out []string
	var fileErr error
	for i, e := range entries {
		path, isFile := strings.CutPrefix(e, "@")
		if !isFile {
			p, err := kind.parse(e)
			if err != nil {
				return nil, fmt.Errorf("%s, entry %d: %w", kind.field, i+1, err)
			}
			out = append(out, p)
			continue
		}
		path = listPath(path, r.dir)
		if !slices.Contains(*files, path) {
			*files = append(*files, path)
		}
		got, err := r.entries(kind, path)
		if err != nil {
			fileErr = cmp.Or(fileErr, err)
			continue
		}
		out = append(out, got...)
	}
	return out, fileErr
}

// listPath resolves an @FILE name: ~ expanded, relative to dir.
func listPath(name, dir string) string {
	name = files.ExpandHome(name)
	if !filepath.IsAbs(name) {
		name = filepath.Join(dir, name)
	}
	return filepath.Clean(name)
}

// listFileError is a list file that can't be used: missing, unreadable,
// or a line that isn't an entry. It closes the sandboxes that name it
// (validateSandboxes), not the whole config. Its text names the file and
// line, never the line.
type listFileError struct{ error }

func (e listFileError) Unwrap() error { return e.error }

// entries parses path's lines as kind's entries; any error is a
// listFileError.
func (r *listReader) entries(kind listKind, path string) ([]string, error) {
	got, err := r.fileEntries(kind, path)
	if err != nil {
		return nil, listFileError{err}
	}
	return got, nil
}

func (r *listReader) fileEntries(kind listKind, path string) ([]string, error) {
	c, ok := r.read[path]
	if !ok {
		c = r.readFile(path)
		r.read[path] = c
	}
	if c.openErr != nil {
		return nil, fmt.Errorf("%s list file: %w", kind.field, c.openErr)
	}
	if c.err != nil {
		return nil, fmt.Errorf("%s: %w", path, c.err)
	}
	var out []string
	for i, raw := range c.lines {
		n := i + 1
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "@"):
			return nil, fmt.Errorf("%s:%d: a list file can't name another (%s)", path, n, kind.field)
		}
		p, err := kind.parse(line)
		if err != nil {
			// Never quote the line: a mistyped @path may name a file of
			// secrets, and this error reaches the proxy's log and doctor.
			return nil, fmt.Errorf("%s:%d: not a valid %s entry (%s)", path, n, kind.field, kind.want)
		}
		out = append(out, p)
	}
	return out, nil
}

// readFile reads path's lines, stamping the open file before reading it:
// a write after that stat changes the file's stamp, so the next poll sees
// it, however long the rest of the load takes.
func (r *listReader) readFile(path string) listContent {
	r.files = append(r.files, path)
	f, err := os.Open(path) //nolint:gosec // G304: a list file the user's config names
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			r.stamps[path] = fileStamp(nil, err) // its appearance is a change
		} else {
			r.stamps[path] = fileStamp(os.Stat(path))
		}
		return listContent{openErr: err}
	}
	defer f.Close()
	r.stamps[path] = fileStamp(f.Stat())
	var c listContent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c.lines = append(c.lines, sc.Text())
	}
	c.err = sc.Err()
	return c
}

// fileStamps is the state of list files by path (fileStamp): a file
// whose state differs is read again.
type fileStamps map[string]string

// fileStamp is one file's size, modification time and mode, or "-" when
// it can't be stat'ed.
func fileStamp(fi fs.FileInfo, err error) string {
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d %d %v", fi.Size(), fi.ModTime().UnixNano(), fi.Mode())
}

// changed reports whether any file's state differs from its stamp.
func (s fileStamps) changed() bool {
	for path, stamp := range s {
		if fileStamp(os.Stat(path)) != stamp {
			return true
		}
	}
	return false
}

// validateProfiles checks the config's own profiles and returns them by
// name, the built-in ones included.
func (c *Config) validateProfiles() (map[string]Profile, error) {
	out := map[string]Profile{}
	maps.Copy(out, builtinProfiles)
	for i, pr := range c.Profiles {
		if !cli.IsSandboxName(pr.Name) {
			return nil, fmt.Errorf("profile %d: bad name %q (lowercase letters, digits, '-' and '_'; 1-40 chars)", i, pr.Name)
		}
		if _, builtin := builtinProfiles[pr.Name]; builtin {
			return nil, fmt.Errorf("profile %s: built in, can't be redefined (give yours another name)", pr.Name)
		}
		if _, dup := out[pr.Name]; dup {
			return nil, fmt.Errorf("profile %s: duplicate name", pr.Name)
		}
		out[pr.Name] = pr
	}
	return out, nil
}

// buildPolicy is sb's effective policy: its profile's lists, then its
// own, each expanded and normalized.
func buildPolicy(sb *Sandbox, profiles map[string]Profile, r *listReader) (policy, error) {
	var pol policy
	var fileErr error // the first broken list file
	var base Profile
	if sb.Profile != "" {
		pr, ok := profiles[sb.Profile]
		if !ok {
			return pol, fmt.Errorf("profile %q is not defined (built in: open, closed; or add it to \"profiles\")", sb.Profile)
		}
		base = pr
	}
	for _, l := range []struct {
		kind      listKind
		dst       *[]string
		prof, own []string
	}{
		{allowList, &pol.allow, base.Allow, sb.Allow},
		{denyList, &pol.deny, base.Deny, sb.Deny},
		{internalList, &pol.internal, base.Internal, sb.Internal},
		{rawList, &pol.raw, base.Raw, sb.Raw},
	} {
		seen := map[string]bool{}
		for i, src := range [][]string{l.prof, l.own} {
			got, err := r.expandList(l.kind, src, &pol.files)
			if err != nil && i == 0 {
				err = fmt.Errorf("profile %s: %w", base.Name, err)
			}
			// A broken file closes the sandbox, once every list is
			// checked: anything else wrong fails the config first.
			if errors.As(err, new(listFileError)) {
				fileErr = cmp.Or(fileErr, err)
			} else if err != nil {
				return pol, err
			}
			for _, p := range got {
				if !seen[p] {
					seen[p] = true
					*l.dst = append(*l.dst, p)
				}
			}
		}
	}
	if fileErr != nil {
		return policy{files: pol.files}, fileErr
	}
	pol.denied = newDenySet(pol.deny)
	return pol, nil
}

// denies reports whether a deny entry matches host:port.
func (sb *Sandbox) denies(host, port string) bool {
	return sb.pol.denied.matches(host, port)
}

// deniesAddr reports whether a deny entry names address a on port: the
// proxy never dials a denied address, whichever name led to it. An IPv4
// address inside NAT64 or 6to4 is the address it carries, as for the
// floor.
func (sb *Sandbox) deniesAddr(a netip.Addr, port string) bool {
	d := &sb.pol.denied
	a = a.WithZone("").Unmap()
	if d.addrs[a].has(port) {
		return true
	}
	if v4, ok := embeddedIPv4(a); ok {
		return d.addrs[v4].has(port)
	}
	return false
}

// ports is a deny entry's ports by name; "*" is every port.
type ports map[string]bool

func (p ports) has(port string) bool { return p["*"] || p[port] }

// denySet is a deny list parsed once per load, so a check costs a few
// map lookups however long the list is. TestDenySetMatchesMatchDeny
// holds it to matchDeny, the entry-by-entry rule.
type denySet struct {
	any    ports                // "*:port": any host, address literals too
	names  map[string]ports     // exact names
	suffix map[string]ports     // "*.x.com", by "x.com"
	addrs  map[netip.Addr]ports // unmapped, no zone
}

func newDenySet(entries []string) denySet {
	d := denySet{any: ports{}, names: map[string]ports{}, suffix: map[string]ports{}, addrs: map[netip.Addr]ports{}}
	add := func(m map[string]ports, k, port string) {
		if m[k] == nil {
			m[k] = ports{}
		}
		m[k][port] = true
	}
	for _, e := range entries {
		ph, pp, err := net.SplitHostPort(e)
		if err != nil {
			continue // not parseDenyPattern's output
		}
		if a, err := netip.ParseAddr(ph); err == nil {
			a = a.WithZone("").Unmap()
			if d.addrs[a] == nil {
				d.addrs[a] = ports{}
			}
			d.addrs[a][pp] = true
		} else if ph == "*" {
			d.any[pp] = true
		} else if suffix, ok := strings.CutPrefix(ph, "*."); ok {
			add(d.suffix, suffix, pp)
		} else {
			add(d.names, ph, pp)
		}
	}
	return d
}

// matches reports whether any entry matches host:port.
func (d *denySet) matches(host, port string) bool {
	if d.any.has(port) || d.names[host].has(port) {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil && d.addrs[a.WithZone("").Unmap()].has(port) {
		return true
	}
	for i := range len(host) {
		if host[i] == '.' && d.suffix[host[i+1:]].has(port) {
			return true
		}
	}
	return false
}

// check is the one policy decision for sb reaching host:port: nil, or
// the refusal (deny first, then default deny). Every path that lets a
// sandbox's bytes out (CONNECT, a request inside an intercepted
// connection, plain http://) asks it; the address floor comes after, on
// the addresses the proxy resolved.
func (sb *Sandbox) check(c *Config, host, port string) error {
	if sb.closed {
		return policyBroken(sb.Name)
	}
	if sb.denies(host, port) {
		return &blocked{reason: reasonDenied}
	}
	if !sb.allows(c, host, port) {
		return &blocked{reason: reasonNotAllowed}
	}
	return nil
}
