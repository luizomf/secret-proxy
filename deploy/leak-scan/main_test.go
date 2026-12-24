package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Synthetic private names only: these tests must not need the real list.
const list = "# synthetic private names\n\n\\bzorblax\\b\nquuxcorp\n"

var bin string // leak-scan, built once

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "leak-scan-test")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "leak-scan")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// world is a HOME with its own git config, a repo in it, and the list in a
// directory whose name is itself private, so printing the list's path
// would show up as a leak.
type world struct {
	t          *testing.T
	home, repo string
	list       string
	env        []string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	home := t.TempDir()
	w := &world{t: t, home: home, repo: filepath.Join(home, "repo"), list: filepath.Join(home, "zorblax-notes", "list")}
	gitcfg := filepath.Join(home, "gitconfig")
	write(t, gitcfg, "[user]\n\tname = Test\n\temail = test@example.org\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n[tag]\n\tgpgsign = false\n")
	write(t, w.list, list)
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "LEAK_") || strings.HasPrefix(k, "GIT_") || k == "HOME" {
			continue
		}
		w.env = append(w.env, kv)
	}
	for _, k := range []string{"GOCACHE", "GOMODCACHE", "GOPATH"} { // a new HOME must not mean a cold Go cache
		v, _ := exec.Command("go", "env", k).Output()
		w.env = append(w.env, k+"="+strings.TrimSpace(string(v)))
	}
	w.env = append(w.env, "HOME="+home, "GIT_CONFIG_GLOBAL="+gitcfg, "GIT_CONFIG_NOSYSTEM=1", "LEAK_DENYLIST="+w.list)
	w.git(home, "init", "-q", w.repo)
	return w
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (w *world) git(dir string, args ...string) string {
	w.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, w.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		w.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (w *world) commit(files map[string]string, msg string) {
	w.t.Helper()
	for f, s := range files {
		write(w.t, filepath.Join(w.repo, f), s)
	}
	w.git(w.repo, "add", "-A")
	w.git(w.repo, "commit", "-q", "-m", msg)
}

// run runs a command with the world's env (plus extra) and checks that its
// output never names the synthetic private names, whatever it exits with.
func (w *world) run(dir string, extra []string, name string, args ...string) (string, int) {
	w.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(append([]string{}, w.env...), extra...)
	out, err := cmd.CombinedOutput()
	code := 0
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		code = e.ExitCode()
	} else if err != nil {
		w.t.Fatal(err)
	}
	low := strings.ToLower(string(out))
	if strings.Contains(low, "zorblax") || strings.Contains(low, "quuxcorp") {
		w.t.Errorf("output names a private name:\n%s", out)
	}
	if strings.Contains(string(out), w.home) {
		w.t.Errorf("output prints $HOME instead of ~:\n%s", out)
	}
	return string(out), code
}

func (w *world) scan(extra []string, args ...string) (string, int) {
	w.t.Helper()
	return w.run(w.repo, extra, bin, args...)
}

func want(t *testing.T, out string, code, wantCode int, parts ...string) {
	t.Helper()
	if code != wantCode {
		t.Errorf("exit %d, want %d:\n%s", code, wantCode, out)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Errorf("output lacks %q:\n%s", p, out)
		}
	}
}

func TestClean(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "hello\nexample.com\n"}, "first")
	out, code := w.scan(nil)
	want(t, out, code, 0, "leak-scan: clean (2 private patterns)")
}

func TestContentHitNamesLineNotText(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\nssh Zorblax.lab\n"}, "first")
	out, code := w.scan(nil)
	want(t, out, code, 1, "leak-scan: a.txt:2 matches the list, line 3")
}

// A path that names something is the leak: it prints by position, for the
// name and for its content alike.
func TestPathHitPrintsPosition(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n", "docs/quuxcorp-notes.md": "quuxcorp again\n"}, "first")
	out, code := w.scan(nil)
	want(t, out, code, 1, `tracked file 2's name matches the list, line 4 (see it: git -C "$(git rev-parse --show-toplevel)" ls-files | sed -n 2p)`, "tracked file 2:1 matches the list, line 4")
	if strings.Contains(out, "docs/") {
		t.Errorf("the path's directory printed:\n%s", out)
	}
}

// What would be pushed is the commit: fixing only the work tree hides
// nothing.
func TestCommittedNameFixedOnlyInWorkTree(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "zorblax\n"}, "first")
	write(t, filepath.Join(w.repo, "a.txt"), "fixed\n")
	out, code := w.scan(nil)
	want(t, out, code, 1, "a.txt (staged):1 matches")
	w.git(w.repo, "add", "a.txt")
	out, code = w.scan(nil)
	want(t, out, code, 1, "a.txt (committed):1 matches")
}

func TestStagedAndDeletedFiles(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	write(t, filepath.Join(w.repo, "b.txt"), "zorblax\n")
	w.git(w.repo, "add", "b.txt")
	out, code := w.scan(nil)
	want(t, out, code, 1, "b.txt:1 matches")
	os.Remove(filepath.Join(w.repo, "b.txt")) // gone from the work tree, still staged
	out, code = w.scan(nil)
	want(t, out, code, 1, "b.txt (staged):1 matches")
}

// A symlink is its target string; the scan never reads through it.
func TestSymlinks(t *testing.T) {
	w := newWorld(t)
	outside := filepath.Join(w.home, "outside.txt")
	write(t, outside, "zorblax\n")
	if err := os.Symlink(outside, filepath.Join(w.repo, "through")); err != nil {
		t.Fatal(err)
	}
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	out, code := w.scan(nil)
	want(t, out, code, 0, "clean")
	if err := os.Symlink("../zorblax/x", filepath.Join(w.repo, "named")); err != nil {
		t.Fatal(err)
	}
	w.git(w.repo, "add", "named")
	out, code = w.scan(nil)
	want(t, out, code, 1, "named:1 matches the list, line 3")
}

func TestMissingList(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "zorblax\n"}, "first")
	none := []string{"LEAK_DENYLIST=" + filepath.Join(w.home, "nolist")}
	out, code := w.scan(none)
	want(t, out, code, 0, "leak-scan: SKIPPED: no private name list (the file LEAK_DENYLIST names;")
	for _, v := range []string{"1", "true", "YES"} {
		out, code = w.scan(append(none, "LEAK_REQUIRE="+v))
		want(t, out, code, 2, "no private name list (the file LEAK_DENYLIST names), so nothing was checked")
	}
	for _, v := range []string{"0", "false", "no", ""} {
		out, code = w.scan(append(none, "LEAK_REQUIRE="+v))
		want(t, out, code, 0, "SKIPPED")
	}
	out, code = w.scan(append(none, "LEAK_REQUIRE=maybe"))
	want(t, out, code, 2, "LEAK_REQUIRE=maybe isn't 1, true, yes, 0, false or no")
	out, code = w.scan([]string{"LEAK_DENYLIST="})
	want(t, out, code, 0, "no private name list (.leak-denylist at the main checkout's root;")
	out, code = w.scan(none, "-require")
	want(t, out, code, 2, "so nothing was checked")
	out, code = w.scan(none, "-remind")
	want(t, out, code, 0, "reminder: SKIPPED above")
	out, code = w.scan(nil, "-remind")
	if code != 0 || out != "" {
		t.Errorf("-remind with a list: exit %d, %q; want silence", code, out)
	}
}

// The main checkout's .leak-denylist serves its worktrees too.
func TestWorktreeFindsMainCheckoutList(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "quuxcorp\n"}, "first")
	write(t, filepath.Join(w.repo, ".leak-denylist"), list)
	wt := filepath.Join(w.home, "wt")
	w.git(w.repo, "worktree", "add", "-q", wt)
	out, code := w.run(wt, []string{"LEAK_DENYLIST="}, bin)
	want(t, out, code, 1, "a.txt:1 matches the list, line 4")
}

func TestBadListsEchoNothing(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	write(t, w.list, "zorblax(\n")
	out, code := w.scan(nil)
	want(t, out, code, 2, "the list, line 1, isn't a valid Go regexp (missing closing ))")
	write(t, w.list, "# only comments\n\n")
	out, code = w.scan(nil)
	want(t, out, code, 2, "the list has no patterns")
}

func TestUnpushedCommits(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "pushed: zorblax was here before") // on origin: not this scan's business
	out, code := w.scan(nil)
	want(t, out, code, 0, "commit authors and messages not checked: no origin/HEAD")
	out, code = w.scan([]string{"LEAK_REQUIRE=1"})
	want(t, out, code, 2, "commit authors and messages not checked: no origin/HEAD", "LEAK_REQUIRE wants everything checked")
	up := filepath.Join(w.home, "up.git")
	w.git(w.home, "clone", "-q", "--bare", w.repo, up)
	clone := filepath.Join(w.home, "clone")
	w.git(w.home, "clone", "-q", up, clone)
	w.repo = clone
	out, code = w.scan(nil)
	want(t, out, code, 0, "clean")
	w.commit(map[string]string{"b.txt": "fine\n"}, "add b\n\nfor quuxcorp")
	w.git(clone, "-c", "user.email=ops@zorblax.example", "commit", "-q", "--amend", "--reset-author", "--no-edit")
	out, code = w.scan(nil)
	want(t, out, code, 1, "message:3 matches the list, line 4", "author email matches the list, line 3", "committer email matches the list, line 3")
}

func TestHistory(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "zorblax\n"}, "first")
	w.commit(map[string]string{"a.txt": "fine\n"}, "fix")
	out, code := w.scan(nil)
	want(t, out, code, 0, "clean")
	out, code = w.scan(nil, "-history")
	want(t, out, code, 1, "diff:")

	// A name only a merge's conflict resolution brought in.
	w = newWorld(t)
	w.commit(map[string]string{"f.txt": "base\n"}, "base")
	w.git(w.repo, "checkout", "-q", "-b", "side")
	w.commit(map[string]string{"f.txt": "side\n"}, "side")
	w.git(w.repo, "checkout", "-q", "main")
	w.commit(map[string]string{"f.txt": "main\n"}, "main")
	cmd := exec.Command("git", "merge", "-q", "side")
	cmd.Dir, cmd.Env = w.repo, w.env
	if cmd.Run() == nil {
		t.Fatal("the merge should conflict")
	}
	w.commit(map[string]string{"f.txt": "quuxcorp\n"}, "merge")
	merge := strings.TrimSpace(w.git(w.repo, "rev-parse", "--short", "HEAD"))
	w.commit(map[string]string{"f.txt": "fine\n"}, "fix")
	w.git(w.repo, "branch", "-q", "-D", "side")
	out, code = w.scan(nil, "-history")
	want(t, out, code, 1, "commit "+merge+" diff:")

	// Ref names and annotated tags.
	w = newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	w.git(w.repo, "branch", "feature/zorblax")
	w.git(w.repo, "tag", "-a", "v1", "-m", "release for quuxcorp")
	out, code = w.scan(nil, "-history")
	want(t, out, code, 1, "'s name matches the list, line 3 (see it: git for-each-ref", "leak-scan: tag object ")
}

// Whatever a ref or a commit carries besides files and messages is read:
// by -pushed before it goes out, by -history wherever it already is.
func TestTaggedObjectsAndMergedTags(t *testing.T) {
	pushed := func(w *world, ref string) (string, int) {
		w.t.Helper()
		line := "refs/tags/v1 " + strings.TrimSpace(w.git(w.repo, "rev-parse", ref)) + " refs/tags/v1 " + strings.Repeat("0", 40) + "\n"
		cmd := exec.Command(bin, "-pushed")
		cmd.Dir, cmd.Env, cmd.Stdin = w.repo, w.env, strings.NewReader(line)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	object := func(w *world, stdin string, args ...string) string {
		w.t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env, cmd.Stdin = w.repo, w.env, strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			w.t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	// merged is a merge of a signed tag, which embeds the tag, whose ref is
	// gone afterwards. Git embeds what has a signature's first line.
	merged := func(w *world, tagger, tag, msg string) {
		w.git(w.repo, "checkout", "-q", "-b", "side")
		w.commit(map[string]string{"s.txt": "fine\n"}, "side work")
		w.git(w.repo, "-c", "user.name="+tagger, "tag", "-a", tag, "-m", "a release", "-m", msg, "-m", "-----BEGIN PGP SIGNATURE-----")
		w.git(w.repo, "checkout", "-q", "main")
		w.git(w.repo, "merge", "-q", "--no-ff", "-m", "merge the release", tag)
		w.git(w.repo, "tag", "-d", tag)
		if !strings.Contains(w.git(w.repo, "cat-file", "commit", "HEAD"), "\nmergetag object ") {
			w.t.Fatal("git embedded no tag")
		}
	}
	// odd is HEAD's commit with its headers edited, on a branch.
	odd := func(edit func(head string) string) func(w *world) string {
		return func(w *world) string {
			head, msg, _ := strings.Cut(w.git(w.repo, "cat-file", "commit", "HEAD"), "\n\n")
			w.git(w.repo, "update-ref", "refs/heads/odd", object(w, edit(head)+"\n\n"+msg, "hash-object", "-w", "--literally", "-t", "commit", "--stdin"))
			return "odd"
		}
	}
	for _, c := range []struct {
		name  string
		setup func(w *world) string // the ref to push
		part  string                // "": nothing private in it
	}{
		{"clean blob", func(w *world) string {
			w.git(w.repo, "tag", "x", object(w, "fine\n", "hash-object", "-w", "--stdin"))
			return "x"
		}, ""},
		{"clean tree", func(w *world) string { w.git(w.repo, "tag", "x", "HEAD^{tree}"); return "x" }, ""},
		{"clean merged tag", func(w *world) string { merged(w, "Test", "v0", "thanks"); return "main" }, ""},
		{"blob", func(w *world) string {
			w.git(w.repo, "tag", "x", object(w, "fine\nzorblax\n", "hash-object", "-w", "--stdin"))
			return "x"
		}, ":2 matches"},
		{"annotated tag of a blob", func(w *world) string {
			w.git(w.repo, "tag", "-a", "x", "-m", "fine", object(w, "zorblax\n", "hash-object", "-w", "--stdin"))
			return "x"
		}, "tagged blob "},
		{"file in a tree", func(w *world) string {
			blob := object(w, "zorblax\n", "hash-object", "-w", "--stdin")
			sub := object(w, "100644 blob "+blob+"\tf\n", "mktree")
			w.git(w.repo, "tag", "x", object(w, "040000 tree "+sub+"\tdir\n", "mktree"))
			return "x"
		}, "dir/f"},
		{"path in a tree", func(w *world) string {
			blob := object(w, "fine\n", "hash-object", "-w", "--stdin")
			w.git(w.repo, "tag", "x", object(w, "100644 blob "+blob+"\tzorblax\n", "mktree"))
			return "x"
		}, "'s name matches"},
		{"empty folder in a tree", func(w *world) string {
			w.git(w.repo, "tag", "x", object(w, "040000 tree "+object(w, "", "mktree")+"\tzorblax\n", "mktree"))
			return "x"
		}, "'s name matches"},
		{"tag of a tag", func(w *world) string {
			w.git(w.repo, "tag", "-a", "inner", "-m", "for zorblax")
			w.git(w.repo, "tag", "-a", "x", "-m", "fine", "inner")
			w.git(w.repo, "tag", "-d", "inner")
			return "x"
		}, "tag object "},
		{"tag object's own name", func(w *world) string {
			w.git(w.repo, "tag", "-a", "zorblax", "-m", "fine")
			w.git(w.repo, "tag", "x", "zorblax")
			w.git(w.repo, "tag", "-d", "zorblax")
			return "x"
		}, "tag object "},
		{"merged tag's message", func(w *world) string { merged(w, "Test", "v0", "thanks to zorblax"); return "main" }, " mergetag "},
		{"merged tag's name", func(w *world) string { merged(w, "Test", "zorblax", "thanks"); return "main" }, " mergetag "},
		{"merged tag's tagger", func(w *world) string { merged(w, "zorblax", "v0", "thanks"); return "main" }, " mergetag "},
		{"clean odd header", odd(func(h string) string { return h + "\nx-note fine\n more" }), ""},
		{"a header git doesn't know", odd(func(h string) string { return h + "\nx-note fine\n zorblax" }), " headers "},
		{"a header's key", odd(func(h string) string { return h + "\nzorblax 1" }), " key:"},
		{"a line under the committer", odd(func(h string) string { return h + "\n zorblax" }), " headers "},
		{"a second parent that is no id", odd(func(h string) string { return h + "\nparent zorblax" }), " headers "},
		{"the first of two authors", odd(func(h string) string {
			return strings.Replace(h, "\nauthor ", "\nauthor by zorblax <a@example.org> 1 +0000\nauthor ", 1)
		}), " headers "},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.commit(map[string]string{"a.txt": "fine\n"}, "start")
			ref := c.setup(w)
			if c.part != "" {
				write(t, w.list, "^zorblax$\n\\bzorblax\\b\n") // each name alone, too
			}
			for mode, scan := range map[string]func() (string, int){
				"-pushed":  func() (string, int) { return pushed(w, ref) },
				"-history": func() (string, int) { return w.scan(nil, "-history") },
			} {
				out, code := scan()
				if c.part == "" {
					want(t, mode+": "+out, code, 0, "clean")
					continue
				}
				want(t, mode+": "+out, code, 1, c.part)
				if strings.Contains(strings.ToLower(out), "zorblax") {
					t.Errorf("%s names a private name:\n%s", mode, out)
				}
			}
		})
	}
}

func TestStdin(t *testing.T) {
	w := newWorld(t)
	cmd := exec.Command(bin, "-stdin")
	cmd.Dir, cmd.Env = w.repo, w.env
	cmd.Stdin = strings.NewReader("Test\nme@quuxcorp.example\n")
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "stdin:2 matches the list, line 4") {
		t.Errorf("exit %d:\n%s", cmd.ProcessState.ExitCode(), out)
	}
}

// export-public, end to end on a synthetic repo.
func TestExportPublic(t *testing.T) {
	script, err := filepath.Abs("../export-public")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n", "docs/b.md": "# b\n"}, "first")
	// The open issues and PRs, through a fake gh: clean here.
	open := "repos/{owner}/{repo}/issues?state=open&per_page=100"
	clean := map[string][]string{open: {`[{"number":1,"title":"fine","body":"ok"}]`}, "repos/{owner}/{repo}/issues/comments?per_page=100": {`[]`}}
	gh := fakeGH(t, clean)
	export := func(extra []string, args ...string) (string, int) {
		t.Helper()
		return w.run(w.repo, append([]string{gh}, extra...), script, args...)
	}
	dest := filepath.Join(w.home, "pub")
	out, code := export(nil, dest, "main")
	want(t, out, code, 0, "export-public: ~/pub has one commit with the tree of main", "--source ~/pub --push")
	if n := strings.TrimSpace(w.git(dest, "rev-list", "--count", "HEAD")); n != "1" {
		t.Errorf("%s commits, want 1", n)
	}
	if r := strings.TrimSpace(w.git(dest, "remote")); r != "" {
		t.Errorf("remotes %q, want none", r)
	}
	if a, b := w.git(dest, "rev-parse", "HEAD^{tree}"), w.git(w.repo, "rev-parse", "main^{tree}"); a != b {
		t.Errorf("tree %s, want %s", a, b)
	}

	out, code = export(nil, dest, "main")
	want(t, out, code, 1, "~/pub already exists and isn't empty")

	// GIT_AUTHOR_*/GIT_COMMITTER_* beat git config: the commit as made is checked.
	envID := filepath.Join(w.home, "pub-env")
	out, code = export([]string{"GIT_AUTHOR_EMAIL=me@quuxcorp.example"}, envID, "main")
	want(t, out, code, 1, "author email matches the list", "the new commit names something private", "its .git is removed")
	if _, err := os.Stat(filepath.Join(envID, ".git")); err == nil {
		t.Error("the commit with the listed identity is still there")
	}

	// A relative LEAK_DENYLIST means the caller's directory.
	rel, _ := filepath.Rel(w.repo, w.list)
	out, code = export([]string{"LEAK_DENYLIST=" + rel}, filepath.Join(w.home, "pub2"), "main")
	want(t, out, code, 0, "has one commit")

	out, code = export([]string{"LEAK_DENYLIST=" + filepath.Join(w.home, "nolist")}, filepath.Join(w.home, "pub3"), "main")
	want(t, out, code, 1, "no private name list at ~/nolist")

	out, code = export([]string{"GIT_CONFIG_PARAMETERS='user.email'='me@quuxcorp.example'"}, filepath.Join(w.home, "pub4"), "main")
	want(t, out, code, 1, "your git user.name or user.email matches the private list")
	if _, err := os.Stat(filepath.Join(w.home, "pub4")); err == nil {
		t.Error("export made the directory before refusing the author")
	}

	// An open issue naming something fails it, and so does a gh that can't
	// read them; neither makes the directory.
	clean[open] = []string{`[{"number":1,"title":"fine","body":"ran on zorblax"}]`}
	out, code = export([]string{fakeGH(t, clean)}, filepath.Join(w.home, "pub-gh"), "main")
	want(t, out, code, 1, "issue 1 body:1 matches the list", "open issues or PRs name something private")
	out, code = export([]string{fakeGH(t, nil)}, filepath.Join(w.home, "pub-gh"), "main")
	want(t, out, code, 1, "couldn't read the open issues and PRs through gh")
	if _, err := os.Stat(filepath.Join(w.home, "pub-gh")); err == nil {
		t.Error("export made the directory before the GitHub check passed")
	}

	w.commit(map[string]string{"c.txt": "see zorblax\n"}, "planted")
	out, code = export(nil, filepath.Join(w.home, "pub5"), "main")
	want(t, out, code, 1, "c.txt:1 matches the list", "~/pub5 holds the files but no commit")

	// git archive must not change the tree it exports.
	w.commit(map[string]string{"c.txt": "fine\n", ".gitattributes": "docs/b.md export-ignore\n"}, "attrs")
	out, code = export(nil, filepath.Join(w.home, "pub6"), "main")
	want(t, out, code, 1, "isn't main's", "export-ignore or export-subst")
}

// just install-hooks writes a pre-push hook with the list required, keeps
// its own on a rerun and refuses someone else's.
func TestInstallHooks(t *testing.T) {
	if _, err := exec.LookPath("just"); err != nil {
		t.Skip("just isn't installed")
	}
	justfile, err := filepath.Abs("../../justfile")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	inst := func() (string, int) {
		return w.run(w.repo, nil, "just", "--justfile", justfile, "--working-directory", w.repo, "install-hooks")
	}
	out, code := inst()
	want(t, out, code, 0, "pre-push scans what each push publishes, with the list required")
	hook, err := os.ReadFile(filepath.Join(w.repo, ".git", "hooks", "pre-push"))
	if err != nil || !strings.Contains(string(hook), "LEAK_REQUIRE=1 exec go run -C") {
		t.Fatalf("hook %q, %v", hook, err)
	}
	out, code = inst()
	want(t, out, code, 0)
	write(t, filepath.Join(w.repo, ".git", "hooks", "pre-push"), "#!/bin/sh\nexit 0\n")
	out, code = inst()
	want(t, out, code, 1, "a pre-push hook is already there")
	os.Remove(filepath.Join(w.repo, ".git", "hooks", "pre-push"))
	w.git(w.repo, "config", "core.hooksPath", filepath.Join(w.home, "shared-hooks"))
	out, code = inst()
	want(t, out, code, 1, "git's hooks folder is outside this repo's git dir (core.hooksPath)")
	if _, err := os.Stat(filepath.Join(w.home, "shared-hooks", "pre-push")); err == nil {
		t.Error("wrote a hook into the shared hooks folder")
	}
}

// The installed hook, run by a real git push to a local bare remote: it
// scans what the push publishes, not the checked-out branch.
func TestPrePushHook(t *testing.T) {
	if _, err := exec.LookPath("just"); err != nil {
		t.Skip("just isn't installed")
	}
	justfile, _ := filepath.Abs("../../justfile")
	gomod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	goLine := regexp.MustCompile(`(?m)^go .*$`).Find(gomod)
	tool := map[string]string{"go.mod": "module hooktest\n\n" + string(goLine) + "\n", "a.txt": "fine\n"}
	srcs, _ := filepath.Glob("*.go")
	for _, f := range srcs {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		tool["deploy/leak-scan/"+f] = string(src)
	}
	w.commit(tool, "the tool")
	w.git(w.home, "init", "-q", "--bare", filepath.Join(w.home, "up.git"))
	w.git(w.repo, "remote", "add", "origin", filepath.Join(w.home, "up.git"))
	out, code := w.run(w.repo, nil, "just", "--justfile", justfile, "--working-directory", w.repo, "install-hooks")
	want(t, out, code, 0, "pre-push scans what each push publishes")
	push := func(args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"push", "-q", "origin"}, args...)...)
		cmd.Dir, cmd.Env = w.repo, append(append([]string{}, w.env...), "GOTOOLCHAIN=local")
		b, err := cmd.CombinedOutput()
		code := 0
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			code = e.ExitCode()
		}
		for l := range strings.SplitSeq(string(b), "\n") {
			if strings.HasPrefix(l, "leak-scan:") && (strings.Contains(strings.ToLower(l), "zorblax") || strings.Contains(strings.ToLower(l), "quuxcorp")) {
				t.Errorf("the hook printed a private name: %s", l)
			}
		}
		return string(b), code
	}
	out, code = push("main")
	want(t, out, code, 0)

	w.git(w.repo, "checkout", "-q", "-b", "side")
	w.commit(map[string]string{"b.txt": "zorblax\n"}, "side work")
	w.git(w.repo, "checkout", "-q", "main") // the checked-out branch is clean
	out, code = push("side")
	if code == 0 || !strings.Contains(out, "diff:") || !strings.Contains(out, "matches the list, line 3") {
		t.Errorf("push of a branch with a listed name: exit %d\n%s", code, out)
	}
	out, code = push("main:refs/heads/quuxcorp-x")
	if code == 0 || !strings.Contains(out, "push line 1's remote ref name matches the list, line 4") {
		t.Errorf("push to a listed ref name: exit %d\n%s", code, out)
	}
	w.commit(map[string]string{"c.txt": "fine\n"}, "more")
	out, code = push("main")
	want(t, out, code, 0)

	// No list, no push: the hook requires one.
	out, code = func() (string, int) {
		w.env = append(w.env, "LEAK_DENYLIST="+filepath.Join(w.home, "nolist"))
		w.commit(map[string]string{"d.txt": "fine\n"}, "more")
		return push("main")
	}()
	if code == 0 || !strings.Contains(out, "so nothing was checked") {
		t.Errorf("push without a list: exit %d\n%s", code, out)
	}
}

// A force-push of a rebased branch publishes only the branch's own
// commits: the ones the rebase brought in from main are on the remote
// already, so they aren't this push's business, even though remote_oid
// isn't their ancestor.
func TestPushedRebasedBranch(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "start")
	up := filepath.Join(w.home, "up.git")
	w.git(w.home, "clone", "-q", "--bare", w.repo, up)
	clone := filepath.Join(w.home, "clone")
	w.git(w.home, "clone", "-q", up, clone)
	w.repo = clone
	w.git(clone, "checkout", "-q", "-b", "side")
	w.commit(map[string]string{"s.txt": "fine\n"}, "side work")
	w.git(clone, "push", "-q", "origin", "side")
	old := strings.TrimSpace(w.git(clone, "rev-parse", "side"))
	w.git(clone, "checkout", "-q", "main")
	w.commit(map[string]string{"m.txt": "zorblax\n"}, "already on main") // published before this rule
	w.git(clone, "push", "-q", "origin", "main")
	w.git(clone, "checkout", "-q", "side")
	w.git(clone, "rebase", "-q", "main")
	pushed := func() (string, int) {
		t.Helper()
		line := "refs/heads/side " + strings.TrimSpace(w.git(clone, "rev-parse", "side")) + " refs/heads/side " + old + "\n"
		cmd := exec.Command(bin, "-pushed")
		cmd.Dir, cmd.Env, cmd.Stdin = clone, w.env, strings.NewReader(line)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	out, code := pushed()
	want(t, out, code, 0)
	// The branch's own commits are still scanned.
	w.commit(map[string]string{"t.txt": "zorblax\n"}, "new side work")
	out, code = pushed()
	if code != 1 || !strings.Contains(out, "diff:") {
		t.Errorf("a listed name in the branch's own commit: exit %d\n%s", code, out)
	}
}

// Taking out a name that is already published must not be refused, nor an
// edit beside one; adding it back is.
func TestPushedRemovalOfPublishedName(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "zorblax\nb\nc\nzorblax\ne\n"}, "published before the guard")
	up := filepath.Join(w.home, "up.git")
	w.git(w.home, "clone", "-q", "--bare", w.repo, up)
	w.git(w.repo, "remote", "add", "origin", up)
	w.git(w.repo, "fetch", "-q", "origin")
	old := strings.TrimSpace(w.git(w.repo, "rev-parse", "HEAD"))
	pushed := func() (string, int) {
		t.Helper()
		line := "refs/heads/main " + strings.TrimSpace(w.git(w.repo, "rev-parse", "HEAD")) + " refs/heads/main " + old + "\n"
		cmd := exec.Command(bin, "-pushed")
		cmd.Dir, cmd.Env, cmd.Stdin = w.repo, w.env, strings.NewReader(line)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	w.commit(map[string]string{"a.txt": "fine\nb\nc\nzorblax\nedited\n"}, "one name out, one beside the edit")
	out, code := pushed()
	want(t, out, code, 0)
	w.commit(map[string]string{"a.txt": "fine\nb\nc\nzorblax\nand zorblax\n"}, "a name back in")
	out, code = pushed()
	if code != 1 || !strings.Contains(out, "diff:") {
		t.Errorf("a listed name added again: exit %d\n%s", code, out)
	}
}

// A release pushes an annotated tag: its name, tagger and message publish
// too, also when its commit is already on the remote or it tags another tag.
func TestPushedAnnotatedTag(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "start")
	w.git(w.repo, "update-ref", "refs/remotes/origin/main", "HEAD") // published: only the tag is new
	pushed := func(tag string) (string, int) {
		t.Helper()
		line := "refs/tags/v1 " + strings.TrimSpace(w.git(w.repo, "rev-parse", tag)) + " refs/tags/v1 " + strings.Repeat("0", 40) + "\n"
		cmd := exec.Command(bin, "-pushed")
		cmd.Dir, cmd.Env, cmd.Stdin = w.repo, w.env, strings.NewReader(line)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	w.git(w.repo, "tag", "light")
	w.git(w.repo, "tag", "-a", "clean", "-m", "first release")
	w.git(w.repo, "tag", "-a", "message", "-m", "first release", "-m", "thanks to zorblax")
	w.git(w.repo, "-c", "user.name=zorblax", "tag", "-a", "tagger", "-m", "first release")
	w.git(w.repo, "tag", "-a", "outer", "-m", "fine", "message")
	w.git(w.repo, "tag", "-a", "zorblax", "-m", "fine")
	w.git(w.repo, "tag", "renamed", "zorblax") // pushed under a clean ref, the object keeps its name
	// What a push sends is the object itself, not its local replacement.
	w.git(w.repo, "tag", "-a", "replaced", "-m", "zorblax again")
	w.git(w.repo, "replace", "-f", "replaced", "clean")
	for _, tag := range []string{"light", "clean"} {
		out, code := pushed(tag)
		want(t, out, code, 0)
	}
	refused := func(tag string) {
		t.Helper()
		out, code := pushed(tag)
		if code != 1 || !strings.Contains(out, "leak-scan: tag object ") || strings.Contains(strings.ToLower(out), "zorblax") {
			t.Errorf("%s: exit %d\n%s", tag, code, out)
		}
	}
	for _, tag := range []string{"message", "tagger", "outer", "renamed", "replaced"} {
		refused(tag)
	}
	// Anchored patterns see each name alone, as they do a commit's author.
	write(t, w.list, "^zorblax$\n")
	refused("tagger")
	refused("renamed")
}

// A removed or context line is skipped because the commit that added it is
// read: so that commit's diff must show it whatever the file or config.
func TestPushedAddedLineAlwaysRead(t *testing.T) {
	first := func(w *world) (string, int) {
		line := "refs/heads/main " + strings.TrimSpace(w.git(w.repo, "rev-parse", "HEAD")) + " refs/heads/main " + strings.Repeat("0", 40) + "\n"
		cmd := exec.Command(bin, "-pushed")
		cmd.Dir, cmd.Env, cmd.Stdin = w.repo, w.env, strings.NewReader(line)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	t.Run("in a file that was binary", func(t *testing.T) {
		w := newWorld(t)
		w.commit(map[string]string{"a": "x\x00y\nzorblax\nc\n"}, "binary")
		w.commit(map[string]string{"a": "xy\nzorblax\nc\n"}, "text now")
		if out, code := first(w); code != 1 {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("in a root commit log.showRoot hides", func(t *testing.T) {
		w := newWorld(t)
		w.git(w.repo, "config", "log.showRoot", "false")
		w.commit(map[string]string{"a": "zorblax\nb\n"}, "root")
		w.commit(map[string]string{"a": "zorblax\nc\n"}, "beside it")
		if out, code := first(w); code != 1 {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
	t.Run("a submodule's path after a hunk", func(t *testing.T) {
		w := newWorld(t)
		w.git(w.repo, "config", "diff.submodule", "log")
		w.commit(map[string]string{"a": "b\n"}, "root")
		head := strings.TrimSpace(w.git(w.repo, "rev-parse", "HEAD"))
		write(t, filepath.Join(w.repo, "a"), "c\n")
		w.git(w.repo, "add", "a")
		w.git(w.repo, "update-index", "--add", "--cacheinfo", "160000,"+head+",zorblax")
		w.git(w.repo, "commit", "-q", "-m", "both")
		if out, code := first(w); code != 1 {
			t.Errorf("exit %d\n%s", code, out)
		}
	})
}

// The last guard: a line that would still name something (here git's own
// error, quoting a path) is withheld rather than printed.
func TestOutputLineNamingSomethingIsWithheld(t *testing.T) {
	w := newWorld(t)
	out, code := w.scan(nil, "-dir", filepath.Join(w.home, "zorblax-gone"))
	want(t, out, code, 2, "leak-scan: (an output line withheld: it would name something private)")
	// Before a list loads there is no guard, so nothing names a path.
	out, code = w.scan([]string{"LEAK_DENYLIST="}, "-dir", filepath.Join(w.home, "zorblax-gone"))
	want(t, out, code, 2, "the directory to scan (here, or -dir) isn't a git checkout")
}

// The guard covers ordinary lines too, not just errors.
func TestGuardOnOrdinaryLines(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	write(t, w.list, list+"private patterns\n")
	out, code := w.scan(nil)
	want(t, out, code, 0, "leak-scan: (an output line withheld")
	if strings.Contains(out, "clean (") {
		t.Errorf("the clean line printed:\n%s", out)
	}
}

// A file removed from the index but still in HEAD still publishes.
func TestCommittedButRemovedFromIndex(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n", "b.txt": "zorblax\n"}, "first")
	w.git(w.repo, "rm", "-q", "--cached", "b.txt")
	out, code := w.scan(nil)
	want(t, out, code, 1, "b.txt (committed):1 matches the list, line 3")
}

// A submodule entry is a name only: no content to read, and a listed name
// in its path is a hit by position.
func TestSubmoduleEntries(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	head := strings.TrimSpace(w.git(w.repo, "rev-parse", "HEAD"))
	w.git(w.repo, "update-index", "--add", "--cacheinfo", "160000,"+head+",vendor/lib")
	w.git(w.repo, "commit", "-q", "-m", "submodule")
	out, code := w.scan(nil)
	want(t, out, code, 0, "clean")
	w.git(w.repo, "update-index", "--add", "--cacheinfo", "160000,"+head+",vendor/zorblax")
	out, code = w.scan(nil)
	want(t, out, code, 1, "tracked file 3's name matches the list, line 3")
}

// CRLF files: a $-anchored pattern still matches before the \r.
func TestCRLF(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\r\nhost quuxcorp\r\n"}, "first")
	write(t, w.list, "quuxcorp$\n")
	out, code := w.scan(nil)
	want(t, out, code, 1, "a.txt:2 matches the list, line 1")
}

// A downloaded archive (GitHub's "Download ZIP") has no .git, so no list
// to find: just check skips the scan there as it does in any clone without
// a list, unless the list is required. A directory that doesn't exist is
// still an error.
func TestNotACheckoutWithoutList(t *testing.T) {
	w := newWorld(t)
	plain := filepath.Join(w.home, "download")
	write(t, filepath.Join(plain, "a.txt"), "zorblax\n")
	noList := []string{"LEAK_DENYLIST="}
	out, code := w.scan(noList, "-dir", plain)
	want(t, out, code, 0, "leak-scan: SKIPPED: not a git checkout (a downloaded archive?), so no private name list")
	out, code = w.scan(noList, "-dir", plain, "-remind")
	want(t, out, code, 0, "reminder: SKIPPED above")
	out, code = w.scan(noList, "-dir", plain, "-require")
	want(t, out, code, 2, "isn't a git checkout")
	out, code = w.scan(noList, "-dir", filepath.Join(w.home, "gone"))
	want(t, out, code, 2, "isn't a git checkout")
	// A .git git can't read (a worktree whose main checkout moved) is a
	// broken checkout, not an archive.
	broken := filepath.Join(w.home, "broken")
	write(t, filepath.Join(broken, ".git"), "gitdir: "+filepath.Join(w.home, "moved", ".git", "worktrees", "x")+"\n")
	out, code = w.scan(noList, "-dir", broken)
	want(t, out, code, 2, "isn't a git checkout")
	// A symlink into a checkout is that checkout, whatever its own path: git
	// failing there (here, a ceiling it can't cross) is an error, not a download.
	w.commit(map[string]string{"sub/b.txt": "fine\n"}, "sub")
	link := filepath.Join(w.home, "elsewhere", "link")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.repo, "sub"), link); err != nil {
		t.Fatal(err)
	}
	out, code = w.scan(append(noList, "GIT_CEILING_DIRECTORIES="+w.repo), "-dir", link)
	want(t, out, code, 2, "isn't a git checkout")
	// With a list set, a tree that isn't a checkout can't be scanned: an error.
	out, code = w.scan(nil, "-dir", plain)
	if code != 2 || strings.Contains(out, "SKIPPED") {
		t.Errorf("list set, no .git: exit %d, want 2 without SKIPPED:\n%s", code, out)
	}
}

// From a subdirectory, or -dir naming one, the scan still covers the whole
// checkout: a name in a root file is found.
func TestScanFromSubdirectoryCoversTheRepo(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"root.txt": "zorblax\n", "sub/ok.txt": "fine\n"}, "first")
	out, code := w.scan(nil, "-dir", filepath.Join(w.repo, "sub"))
	want(t, out, code, 1, "root.txt:1 matches the list, line 3")
	out, code = w.run(filepath.Join(w.repo, "sub"), nil, bin)
	want(t, out, code, 1, "root.txt:1 matches the list, line 3")
}
