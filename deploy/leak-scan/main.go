// Command leak-scan fails when the repo would publish a private name: a host,
// a user, a home domain, a private project. It reads every tracked path and
// its content as committed (HEAD), as staged (the index) and in the work
// tree, symlinks as their target string (never through them), plus the
// author, committer and message of each commit not yet on origin/HEAD.
// -history also reads every ref's commits (merges against their first
// parent), ref names, and what a ref names that isn't a commit: annotated
// tags, files, folders.
//
// The names never enter the repo: they live in a list outside it, one
// case-insensitive Go regexp per line (blank lines and # comments skipped).
// Hashing them instead would not hide them: short host names and IP
// addresses brute-force in seconds. The list is $LEAK_DENYLIST, else
// .leak-denylist at the root of the main checkout (gitignored; worktrees
// find it there). Without a list the scan says SKIPPED and passes, so CI
// and other people's clones (or a downloaded archive, which has no .git)
// still run `just check`; -require or
// LEAK_REQUIRE (1, true or yes; 0, false, no or empty leave it off; any
// other value is an error) makes a missing list, or unpushed commits it
// can't compare with origin/HEAD, a failure.
//
// -pushed reads git's pre-push lines on standard input and scans what each
// push would publish instead: the commits' authors, messages and diffs
// (for a new branch, the commits no remote ref has), an annotated tag's
// name, tagger and message, a tagged file's or folder's content, and the
// ref names.
//
// -github scans the text written on GitHub instead (github.go): the open
// issues and pull requests (-all: every one; or the numbers given), with
// their titles, bodies, comments and reviews, read through gh. -stdin
// checks a title, body or comment before it is posted.
//
// -post (post.go; just gh-post) scans a title, body or comment and posts it
// through gh only when the scan is clean, the list required: an issue or
// pull request created, commented on or edited.
//
// Output is safe to paste into an issue: hits name a path (or, when the
// path itself matches, its position), a line and the list's line, never the
// text; $HOME prints as ~; and with a list loaded any output line that
// would match it is withheld.
//
// Exit status: 0 clean or skipped, 1 private names found, 2 could not check;
// -post: 3 when the scan was clean but gh failed.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

type pattern struct {
	line int
	re   *regexp.Regexp
}

type scanner struct {
	dir       string
	pats      []pattern
	hits      int
	out       io.Writer
	unchecked bool // something it was asked to scan could not be
}

type options struct {
	dir                             string
	require, history, stdin, remind bool
	pushed, github, all, post       bool
	args                            []string // -github's items; -post's command line
}

func main() {
	dir := flag.String("dir", ".", "the checkout to scan")
	require := flag.Bool("require", false, "fail when there is no private list (LEAK_REQUIRE=1 does the same)")
	history := flag.Bool("history", false, "also scan every ref's commits, ref names, annotated tags and tagged files")
	stdin := flag.Bool("stdin", false, "scan standard input instead of the repo")
	remind := flag.Bool("remind", false, "only say SKIPPED again when there is no list (the end of just check)")
	pushed := flag.Bool("pushed", false, "scan what a push publishes, from git's pre-push lines on standard input")
	github := flag.Bool("github", false, "scan the repo's open issues and PRs on GitHub (titles, bodies, comments, reviews) through gh; or the numbers given")
	all := flag.Bool("all", false, "with -github, every issue and PR, closed ones included")
	post := flag.Bool("post", false, "scan a title and body, then post them through gh only if clean: issue|pr create|comment|edit (just gh-post)")
	flag.Parse()
	o := options{
		dir: *dir, require: *require, history: *history, stdin: *stdin, remind: *remind, pushed: *pushed,
		github: *github, all: *all, post: *post, args: flag.Args(),
	}
	if msg := o.conflict(); msg != "" {
		fmt.Println("leak-scan: " + msg)
		os.Exit(2)
	}
	switch v := strings.ToLower(os.Getenv("LEAK_REQUIRE")); v {
	case "", "0", "false", "no":
	case "1", "true", "yes":
		o.require = true
	default:
		fmt.Printf("leak-scan: LEAK_REQUIRE=%s isn't 1, true, yes, 0, false or no: set one of those\n", v)
		os.Exit(2)
	}
	os.Exit(run(os.Stdout, os.Stdin, o))
}

// conflict says what's wrong with a combination of flags, or "".
func (o options) conflict() string {
	modes := 0
	for _, on := range []bool{o.stdin, o.pushed, o.github, o.history, o.remind, o.post} {
		if on {
			modes++
		}
	}
	switch {
	case modes > 1:
		return "-stdin, -pushed, -github, -history, -remind and -post each pick what to scan: give one"
	case o.post && o.all:
		return "-all goes with -github, not -post"
	case o.post:
	case (len(o.args) > 0 || o.all) && !o.github:
		return "issue and PR numbers and -all go with -github"
	case len(o.args) > 0 && o.all:
		return "-all or issue and PR numbers, not both"
	}
	return ""
}

func run(out io.Writer, in io.Reader, o options) int {
	s := &scanner{dir: o.dir, out: out}
	if o.post {
		o.require = true // a post never goes out unchecked
		return runPost(s, in, o)
	}
	return s.run(in, o)
}

// load finds the list and reads it into s.pats, s.dir set to the whole
// checkout, and says whether it did; when it didn't, code is the exit
// status: 0 when the scan is skipped (no list, not required), 2 when it
// can't run.
func (s *scanner) load(o options) (code int, ok bool) {
	// Nothing printed before the list loads may name a path: the guard in
	// sayf has no list yet.
	where := ".leak-denylist at the main checkout's root"
	if os.Getenv("LEAK_DENYLIST") != "" {
		where = "the file LEAK_DENYLIST names"
	}
	list, err := listPath(o.dir)
	if err != nil {
		// A downloaded archive: no .git, so no list to find, as in a
		// clone without one. A missing directory is a typo, and a .git
		// git can't read (a dangling worktree, dubious ownership) is a
		// checkout that can't be scanned: both stay errors.
		if !o.require && noGitAbove(o.dir) {
			if o.remind {
				s.sayf("leak-scan: reminder: SKIPPED above, not a git checkout: private names were not checked")
			} else {
				s.sayf("leak-scan: SKIPPED: not a git checkout (a downloaded archive?), so no private name list (%s; LEAK_REQUIRE=1 makes this a failure): private names were not checked", where)
			}
			return 0, false
		}
		s.sayf("leak-scan: the directory to scan (here, or -dir) isn't a git checkout: run it inside one, or point -dir at one")
		return 2, false
	}
	// The whole checkout, wherever in it the scan starts.
	if top, err := s.output("rev-parse", "--show-toplevel"); err == nil {
		s.dir = strings.TrimSuffix(string(top), "\n") // a path may end in a space
	}
	s.pats, err = loadList(list)
	if errors.Is(err, os.ErrNotExist) {
		if o.require {
			s.sayf("leak-scan: no private name list (%s), so nothing was checked: put it there (one regexp per line) or set LEAK_DENYLIST=FILE", where)
			return 2, false
		}
		if o.remind {
			s.sayf("leak-scan: reminder: SKIPPED above, no private name list (%s): private names were not checked", where)
			return 0, false
		}
		s.sayf("leak-scan: SKIPPED: no private name list (%s; LEAK_DENYLIST=FILE sets one, LEAK_REQUIRE=1 makes this a failure): private names were not checked", where)
		return 0, false
	}
	if err != nil {
		s.sayf("leak-scan: %v", err)
		return 2, false
	}
	return 0, true
}

func (s *scanner) run(in io.Reader, o options) int {
	if code, ok := s.load(o); !ok {
		return code
	}
	if o.remind {
		return 0
	}
	var err error
	switch {
	case o.stdin:
		b, err := io.ReadAll(in)
		if err != nil {
			s.sayf("leak-scan: reading standard input: %v", err)
			return 2
		}
		s.scan("stdin", b)
	case o.pushed:
		err = s.pushed(in)
	case o.github:
		err = s.github(o.all, o.args)
	default:
		err = s.repo(o.history)
	}
	if err != nil {
		s.sayf("leak-scan: %v", err)
		return 2
	}
	if s.hits > 0 && o.github {
		s.sayf("leak-scan: %d line(s) on GitHub name something private: replace each with a generic name where it was written (just gh-post issue|pr edit N, or the comment's Edit), then delete the old revision from its edit history (the \"edited\" menu); an old title stays in the rename event", s.hits)
		return 1
	}
	if s.hits > 0 {
		s.sayf("leak-scan: %d line(s) name something private: replace each with a generic name (example.com, api.acme.example, host-a, ACME_API_KEY); reword a commit with git commit --amend or a rebase", s.hits)
		return 1
	}
	if s.unchecked && o.require {
		s.sayf("leak-scan: failing: LEAK_REQUIRE wants everything checked, and the line above says what wasn't")
		return 2
	}
	s.sayf("leak-scan: clean (%d private patterns)", len(s.pats))
	return 0
}

// sayf prints one line with $HOME as ~, and withholds it if it would still
// match the list: the scan must never be the leak.
func (s *scanner) sayf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if home, _ := os.UserHomeDir(); len(home) > 1 {
		line = strings.ReplaceAll(line, home, "~")
	}
	if s.matches([]byte(line)) != nil {
		line = "leak-scan: (an output line withheld: it would name something private)"
	}
	fmt.Fprintln(s.out, line)
}

func (s *scanner) matches(b []byte) []int {
	var lines []int
	for _, p := range s.pats {
		if p.re.Match(b) {
			lines = append(lines, p.line)
		}
	}
	return lines
}

// scan reports each line of text that matches, as label:line.
func (s *scanner) scan(label string, text []byte) {
	for n, l := range bytes.Split(text, []byte("\n")) {
		for _, p := range s.matches(bytes.TrimSuffix(l, []byte("\r"))) { // CRLF: $ anchors before the \r
			s.sayf("leak-scan: %s:%d matches the list, line %d", label, n+1, p)
			s.hits++
		}
	}
}

// name reports a name (a path, a ref) that matches, by its position in the
// listing a hint command prints, and returns the label to print for it.
func (s *scanner) name(name, kind string, pos int, hint string) string {
	m := s.matches([]byte(name))
	if m == nil {
		return name
	}
	label := fmt.Sprintf("%s %d", kind, pos)
	for _, p := range m {
		s.sayf("leak-scan: %s's name matches the list, line %d (see it: %s | sed -n %dp)", label, p, hint, pos)
		s.hits++
	}
	return label
}

type entry struct {
	mode, oid, path string
}

func (s *scanner) repo(history bool) error {
	// What is staged and what is committed: a name fixed only in the work
	// tree is still in the commit that would be pushed.
	idx, err := s.entries("ls-files", "-s", "-z")
	if err != nil {
		return err
	}
	var head []entry
	hasHead := s.git("rev-parse", "-q", "--verify", "HEAD^{commit}") == nil
	if hasHead {
		if head, err = s.entries("ls-tree", "-r", "-z", "HEAD"); err != nil {
			return err
		}
	}
	var oids []string
	for _, e := range append(append([]entry{}, idx...), head...) {
		if e.mode != "160000" { // a submodule's gitlink names a commit elsewhere
			oids = append(oids, e.oid)
		}
	}
	blobs, err := s.blobs(oids)
	if err != nil {
		return err
	}
	committed := map[string]entry{}
	for _, e := range head {
		committed[e.path] = e
	}
	seen := map[string]bool{}
	for i, e := range idx {
		seen[e.path] = true
		label := s.name(e.path, "tracked file", i+1, `git -C "$(git rev-parse --show-toplevel)" ls-files`)
		work, ok, err := s.workTree(e.path)
		if err != nil {
			return err
		}
		if ok {
			s.scan(label, work)
		}
		if e.mode != "160000" && (!ok || !bytes.Equal(work, blobs[e.oid])) {
			s.scan(label+" (staged)", blobs[e.oid])
		}
		if c, in := committed[e.path]; in && c.mode != "160000" && c.oid != e.oid && (!ok || !bytes.Equal(work, blobs[c.oid])) {
			s.scan(label+" (committed)", blobs[c.oid])
		}
	}
	for i, e := range head {
		if seen[e.path] {
			continue
		}
		label := s.name(e.path, "committed file", i+1, "git ls-tree -r --full-tree --name-only HEAD")
		if e.mode != "160000" {
			s.scan(label+" (committed)", blobs[e.oid])
		}
	}

	// Commits travel with the work: a push carries their authors and
	// messages. (A squash merge's message is the PR's title and body,
	// which this does not see.)
	switch {
	case history:
		if err := s.commits("--all"); err != nil {
			return err
		}
		return s.history()
	case !hasHead:
	case s.git("rev-parse", "-q", "--verify", "origin/HEAD") != nil:
		s.sayf("leak-scan: commit authors and messages not checked: no origin/HEAD to compare with (git remote set-head origin --auto sets it)")
		s.unchecked = true
	default:
		return s.commits("origin/HEAD..HEAD")
	}
	return nil
}

// workTree reads a tracked path as the work tree has it: a symlink as its
// target string, never through it; ok is false when it isn't there.
func (s *scanner) workTree(path string) (b []byte, ok bool, err error) {
	p := filepath.Join(s.dir, path)
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return nil, false, nil // deleted, not yet staged: the index still has it
	case err != nil:
		return nil, false, err
	case fi.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(p)
		return []byte(t), err == nil, err
	case !fi.Mode().IsRegular():
		return nil, false, nil // a submodule's directory
	}
	b, err = os.ReadFile(p) //nolint:gosec // G304: a tracked file of the checkout being scanned
	return b, err == nil, err
}

func (s *scanner) entries(args ...string) ([]entry, error) {
	out, err := s.output(args...)
	if err != nil {
		return nil, err
	}
	var es []entry
	for rec := range strings.SplitSeq(strings.TrimRight(string(out), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		// ls-files -s: "mode oid stage\tpath"; ls-tree: "mode type oid\tpath"
		meta, path, _ := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		e := entry{mode: f[0], path: path, oid: f[1]}
		if len(f) == 3 && (f[1] == "blob" || f[1] == "commit" || f[1] == "tree") {
			e.oid = f[2]
		}
		es = append(es, e)
	}
	return es, nil
}

// blobs reads objects of any kind through one git cat-file --batch.
func (s *scanner) blobs(oids []string) (map[string][]byte, error) {
	got := map[string][]byte{}
	if len(oids) == 0 {
		return got, nil
	}
	cmd := exec.Command("git", "--no-replace-objects", "-C", s.dir, "cat-file", "--batch") //nolint:gosec // G204: git with our own arguments
	cmd.Stdin = strings.NewReader(strings.Join(oids, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	r := bufio.NewReader(bytes.NewReader(out))
	for {
		hdr, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return got, nil
		}
		if err != nil {
			return nil, err
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			return nil, fmt.Errorf("git cat-file: unexpected header %q", strings.TrimSpace(hdr))
		}
		n, err := strconv.Atoi(f[2])
		if err != nil {
			return nil, err
		}
		b := make([]byte, n+1) // content and its newline
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		got[f[0]] = b[:n]
	}
}

// commits scans each commit's author, committer, message and other headers
// in revs.
func (s *scanner) commits(revs ...string) error {
	args := append([]string{"log", "--format=%x00%h%n%an%n%ae%n%cn%n%ce%n%B"}, revs...)
	out, err := s.output(args...)
	if err != nil {
		return err
	}
	for c := range bytes.SplitSeq(out, []byte{0}) {
		h, rest, ok := bytes.Cut(c, []byte("\n"))
		if !ok {
			continue
		}
		parts := bytes.SplitN(rest, []byte("\n"), 5)
		for i, who := range []string{"author name", "author email", "committer name", "committer email"} {
			if i < len(parts) {
				for _, p := range s.matches(parts[i]) {
					s.sayf("leak-scan: commit %s %s matches the list, line %d", h, who, p)
					s.hits++
				}
			}
		}
		if len(parts) == 5 {
			s.scan("commit "+string(h)+" message", parts[4])
		}
	}
	return s.headers(revs...)
}

// headers scans what the commits in revs carry in their other headers, which
// git log doesn't show: a merged signed tag, whole, in the merge's
// mergetag; a signature; whatever else a tool wrote there.
func (s *scanner) headers(revs ...string) error {
	out, err := s.output(append([]string{"rev-list"}, revs...)...)
	if err != nil {
		return err
	}
	oids := strings.Fields(string(out))
	raw, err := s.blobs(oids)
	if err != nil {
		return err
	}
	for _, oid := range oids {
		head, _, _ := bytes.Cut(raw[oid], []byte("\n\n"))
		lines := bytes.Split(head, []byte("\n"))
		// git log gives the author and committer; of two, only the last.
		once := func(key string) bool {
			return bytes.Count(append([]byte("\n"), head...), []byte("\n"+key+" ")) == 1
		}
		keys := make([][]byte, len(lines))
		var key string
		var merged [][]byte
		for i, l := range lines {
			// A value's further lines start with a space. The lines keep
			// their places: a hit's number is cat-file's.
			v, more := bytes.CutPrefix(l, []byte(" "))
			if !more {
				keys[i], v, _ = bytes.Cut(l, []byte(" "))
				if key = string(keys[i]); key == "mergetag" {
					merged = append(merged, nil)
				}
			}
			lines[i] = v
			switch {
			case key == "mergetag":
				last := len(merged) - 1
				merged[last] = append(append(merged[last], v...), '\n')
				lines[i] = nil
			case more:
			case (key == "tree" || key == "parent") && len(v) == len(oid) && len(bytes.Trim(v, "0123456789abcdef")) == 0,
				(key == "author" || key == "committer") && once(key):
				lines[i] = nil
			}
		}
		label := fmt.Sprintf("commit %.12s headers (git cat-file commit %.12s)", oid, oid)
		s.scan(label+" key", bytes.Join(keys, []byte("\n")))
		s.scan(label, bytes.Join(lines, []byte("\n")))
		for _, tag := range merged {
			if _, err := s.tagText(fmt.Sprintf("commit %.12s mergetag (the tag inside git cat-file commit %.12s)", oid, oid), tag); err != nil {
				return err
			}
		}
	}
	return nil
}

// history scans every commit's diff (a merge's against its first parent),
// every ref name and every ref's object that isn't a commit.
func (s *scanner) history() error {
	if err := s.diffs("--all"); err != nil {
		return err
	}
	refs, err := s.output("for-each-ref", "--format=%(refname)")
	if err != nil {
		return err
	}
	for i, r := range strings.Split(strings.TrimSpace(string(refs)), "\n") {
		if r != "" {
			s.name(r, "ref", i+1, "git for-each-ref --format='%(refname)'")
		}
	}
	objects, err := s.output("for-each-ref", "--format=%(objectname)")
	if err != nil {
		return err
	}
	oids := strings.Fields(string(objects))
	slices.Sort(oids)
	for _, oid := range slices.Compact(oids) {
		if err := s.object(oid); err != nil {
			return err
		}
	}
	return nil
}

// added blanks what a commit's diff only shows: the lines it removes and the
// ones around the change. The commit that added them is scanned itself, or is
// published already, and then a push that takes the name out must go through.
// The lines stay, empty, so a hit's number is still the diff's.
func added(diff []byte) []byte {
	lines := bytes.Split(diff, []byte("\n"))
	hunk := false
	for i, l := range lines {
		switch {
		case bytes.HasPrefix(l, []byte("diff ")):
			hunk = false
		case bytes.HasPrefix(l, []byte("@@ ")): // ends with a line of context
			hunk = true
			lines[i] = nil
		case hunk && (len(l) == 0 || strings.IndexByte(" -\\", l[0]) >= 0):
			lines[i] = nil
		case hunk && l[0] != '+':
			hunk = false // no diff line starts so: whatever it is gets read
		}
	}
	return bytes.Join(lines, []byte("\n"))
}

// diffs scans what each commit in revs adds, a merge against its first parent.
func (s *scanner) diffs(revs ...string) error {
	// Every added line has to be in its commit's diff, whatever the config
	// says: added relies on it. The mark parts commits, since with --text a
	// file's NUL can be in there too.
	mark := "\x00" + rand.Text()
	args := append([]string{
		"log", "-p", "--diff-merges=first-parent", "--format=%x00" + mark[1:] + "%h", "--no-color",
		"--root", "--text", "--no-ext-diff", "--no-textconv", "--submodule=short", "--ignore-submodules=none",
	}, revs...)
	out, err := s.output(args...)
	if err != nil {
		return err
	}
	for c := range bytes.SplitSeq(out, []byte(mark)) {
		if h, diff, ok := bytes.Cut(c, []byte("\n")); ok {
			s.scan("commit "+string(h)+" diff", added(diff))
		}
	}
	return nil
}

// object scans what a ref names, oid, when it isn't a commit, which commits
// and diffs read: an annotated tag and what it tags in turn, a file's
// content, a folder's paths and files.
func (s *scanner) object(oid string) error {
	for {
		out, err := s.output("cat-file", "-t", oid)
		if err != nil {
			return err
		}
		switch kind := strings.TrimSpace(string(out)); kind {
		case "commit":
			return nil
		case "blob":
			b, err := s.output("cat-file", "blob", oid)
			if err != nil {
				return err
			}
			s.scan(fmt.Sprintf("tagged blob %.12s (git cat-file blob %.12s)", oid, oid), b)
			return nil
		case "tree":
			return s.tree(oid)
		case "tag":
			b, err := s.output("cat-file", "tag", oid)
			if err != nil {
				return err
			}
			if oid, err = s.tagText(fmt.Sprintf("tag object %.12s (git cat-file tag %.12s)", oid, oid), b); err != nil {
				return err
			}
		default:
			return fmt.Errorf("object %.12s is a %q, which this can't read", oid, kind)
		}
	}
}

// tree scans every path and file of a tree no commit has to name.
func (s *scanner) tree(oid string) error {
	es, err := s.entries("ls-tree", "-r", "-t", "-z", "--full-tree", oid) // -t: a folder may be empty
	if err != nil {
		return err
	}
	files := func(e entry) bool { return e.mode != "160000" && e.mode != "040000" }
	var oids []string
	for _, e := range es {
		if files(e) {
			oids = append(oids, e.oid)
		}
	}
	blobs, err := s.blobs(oids)
	if err != nil {
		return err
	}
	for i, e := range es {
		label := s.name(e.path, fmt.Sprintf("tagged tree %.12s entry", oid), i+1, fmt.Sprintf("git ls-tree -r -t --full-tree --name-only %.12s", oid))
		if files(e) {
			s.scan(fmt.Sprintf("tagged tree %.12s: %s", oid, label), blobs[e.oid])
		}
	}
	return nil
}

// tagText scans an annotated tag's own name, tagger and message, and returns
// the object it tags.
func (s *scanner) tagText(label string, body []byte) (target string, err error) {
	head, message, _ := bytes.Cut(body, []byte("\n\n"))
	lines := bytes.Split(head, []byte("\n"))
	oid, ok := bytes.CutPrefix(lines[0], []byte("object "))
	if !ok {
		return "", fmt.Errorf("%s doesn't start with the object it tags", label)
	}
	lines[0] = nil
	for i, l := range lines {
		// Each name alone, so a pattern's ^ and $ work. The lines keep
		// their places: a hit's number is the tag's.
		if name, ok := bytes.CutPrefix(l, []byte("tag ")); ok {
			lines[i] = name
		}
		if who, ok := bytes.CutPrefix(l, []byte("tagger ")); ok {
			name, rest, _ := bytes.Cut(who, []byte(" <"))
			email, _, _ := bytes.Cut(rest, []byte("> "))
			s.scan(label+" tagger name", name)
			s.scan(label+" tagger email", email)
		}
	}
	s.scan(label, slices.Concat(bytes.Join(lines, []byte("\n")), []byte("\n\n"), message))
	return string(oid), nil
}

// pushed scans what a push publishes, from git's pre-push lines:
// "<local ref> <local oid> <remote ref> <remote oid>".
func (s *scanner) pushed(in io.Reader) error {
	sc := bufio.NewScanner(in)
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		if len(f) != 4 {
			return fmt.Errorf("pre-push line %d isn't '<local ref> <local oid> <remote ref> <remote oid>': run this from a pre-push hook (just install-hooks)", n)
		}
		for _, r := range []struct {
			i     int
			which string
		}{{0, "local"}, {2, "remote"}} {
			for _, p := range s.matches([]byte(f[r.i])) {
				s.sayf("leak-scan: push line %d's %s ref name matches the list, line %d", n, r.which, p)
				s.hits++
			}
		}
		if strings.Trim(f[1], "0") == "" {
			continue // a deletion publishes nothing
		}
		if err := s.object(f[1]); err != nil {
			return err
		}
		// What no remote has yet: a rebased branch's force-push brings
		// main's commits along, and those are published already. Any remote
		// counts, so a private one beside the public one hides what it has.
		revs := []string{f[1], "--not", "--remotes"}
		if strings.Trim(f[3], "0") != "" && s.git("cat-file", "-e", f[3]+"^{commit}") == nil {
			revs = append(revs, f[3])
		}
		if err := s.commits(revs...); err != nil {
			return err
		}
		if err := s.diffs(revs...); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *scanner) git(args ...string) error {
	_, err := s.output(args...)
	return err
}

// output runs git without replace refs: a push sends the real objects.
func (s *scanner) output(args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"--no-replace-objects", "-C", s.dir}, args...)...) //nolint:gosec // G204: git with our own arguments
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// noGitAbove reports whether dir, symlinks resolved, is a directory with
// no .git in it or in any directory above it. Anything it can't tell
// (a path that doesn't resolve, a .git it can't stat) counts as a .git:
// only a tree that surely isn't a checkout may skip the scan.
func noGitAbove(dir string) bool {
	d, err := filepath.Abs(dir)
	if err == nil {
		d, err = filepath.EvalSymlinks(d)
	}
	if err != nil {
		return false
	}
	if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
		return false
	}
	for {
		if _, err := os.Lstat(filepath.Join(d, ".git")); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		up := filepath.Dir(d)
		if up == d {
			return true
		}
		d = up
	}
}

// listPath is $LEAK_DENYLIST, else .leak-denylist beside the main checkout's
// .git, so every worktree of the repo reads the same list.
func listPath(dir string) (string, error) {
	if p := os.Getenv("LEAK_DENYLIST"); p != "" {
		return filepath.Abs(p)
	}
	s := &scanner{dir: dir}
	common, err := s.output("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(strings.TrimSuffix(string(common), "\n")), ".leak-denylist"), nil
}

func loadList(path string) ([]pattern, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the private-name list the user keeps
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var pats []pattern
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		re, err := regexp.Compile("(?i)" + l)
		if err != nil {
			why := "invalid syntax" // the error quotes the pattern: keep the name out of the output
			if se, ok := errors.AsType[*syntax.Error](err); ok {
				why = string(se.Code)
			}
			return nil, fmt.Errorf("the list, line %d, isn't a valid Go regexp (%s): fix or remove that line", n, why)
		}
		pats = append(pats, pattern{n, re})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(pats) == 0 {
		return nil, fmt.Errorf("the list has no patterns, so nothing would be checked: add one regexp per line, or delete it to skip knowingly")
	}
	return pats, nil
}
