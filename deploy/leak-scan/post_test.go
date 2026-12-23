package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// postGH puts a gh on PATH that records each call's arguments (one per
// line) and standard input in dir, and exits with FAKE_GH_EXIT (default
// 0). Asked which repo it's in, it says o/r and records nothing, or fails
// with FAKE_GH_NO_REPO set. It returns the env entries that put it first on PATH.
func postGH(t *testing.T, dir string) []string {
	t.Helper()
	bindir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$*\" = 'api --paginate repos/{owner}/{repo}' ]; then\n  [ -z \"$FAKE_GH_NO_REPO\" ] || exit 1\n  echo '{\"full_name\":\"o/r\"}'; exit 0\nfi\nprintf '%s\\n' \"$@\" > \"$FAKE_GH_LOG/args\"\ncat > \"$FAKE_GH_LOG/stdin\"\necho https://github.com/o/r/issues/12\n[ -z \"$FAKE_GH_SAY\" ] || echo \"$FAKE_GH_SAY\" >&2\nexit ${FAKE_GH_EXIT:-0}\n"
	write(t, filepath.Join(bindir, "gh"), script)
	if err := os.Chmod(filepath.Join(bindir, "gh"), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + bindir + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_GH_LOG=" + dir}
}

// post runs leak-scan -post with args and stdin, and returns its output,
// exit status, and what gh got (args and stdin; "" each when gh never ran).
func (w *world) post(extra []string, stdin string, args ...string) (out string, code int, ghArgs, ghStdin string) {
	w.t.Helper()
	log := w.t.TempDir()
	env := append(postGH(w.t, log), extra...)
	cmd := exec.Command(bin, append([]string{"-post"}, args...)...)
	cmd.Dir, cmd.Env = w.repo, append(append([]string{}, w.env...), env...)
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.CombinedOutput()
	if _, ok := errors.AsType[*exec.ExitError](err); err != nil && !ok {
		w.t.Fatal(err)
	}
	out, code = string(b), cmd.ProcessState.ExitCode()
	if low := strings.ToLower(out); strings.Contains(low, "zorblax") || strings.Contains(low, "quuxcorp") {
		w.t.Errorf("output names a private name:\n%s", out)
	}
	if strings.Contains(out, w.home) {
		w.t.Errorf("output prints $HOME instead of ~:\n%s", out)
	}
	if a, err := os.ReadFile(filepath.Join(log, "args")); err == nil {
		ghArgs = string(a)
		s, _ := os.ReadFile(filepath.Join(log, "stdin"))
		ghStdin = string(s)
	}
	return out, code, ghArgs, ghStdin
}

func lines(s ...string) string { return strings.Join(s, "\n") + "\n" }

// A clean scan posts exactly what was scanned, once, through gh's
// standard input.
func TestPostClean(t *testing.T) {
	w := newWorld(t)
	body := "fine\nalso fine\n"

	out, code, args, stdin := w.post(nil, body, "issue", "comment", "12")
	want(t, out, code, 0, "https://github.com/o/r/issues/12")
	if args != lines("issue", "comment", "12", "--body-file", "-") || stdin != body {
		t.Errorf("gh got args %q stdin %q", args, stdin)
	}

	f := filepath.Join(t.TempDir(), "body.md")
	write(t, f, body)
	out, code, args, stdin = w.post(nil, "", "pr", "create", "-title", "A title", "-body", f, "--", "--base", "main", "--draft")
	want(t, out, code, 0)
	if args != lines("pr", "create", "--title", "A title", "--body-file", "-", "--base", "main", "--draft") || stdin != body {
		t.Errorf("gh got args %q stdin %q", args, stdin)
	}

	for _, c := range []struct {
		stdin string
		args  []string
		gh    string
	}{
		{"", []string{"pr", "edit", "7", "-title", "New title"}, lines("pr", "edit", "7", "--title", "New title")},
		{"done\n", []string{"issue", "close", "7", "-body", "-", "--", "--reason", "completed"}, lines("issue", "close", "7", "--comment", "done", "--reason", "completed")},
		{"", []string{"issue", "close", "7"}, lines("issue", "close", "7")},
		{"again\n", []string{"pr", "reopen", "7", "-body", "-"}, lines("pr", "reopen", "7", "--comment", "again")},
		{"new text\n", []string{"issue", "edit-comment", "4712"}, lines("api", "-X", "PATCH", "repos/{owner}/{repo}/issues/comments/4712", "-F", "body=@-", "-q", ".html_url")},
		{"why\n", []string{"pr", "merge", "7", "-title", "t", "-body", "-", "--", "--rebase", "--match-head-commit", "abc123"}, lines("pr", "merge", "7", "--subject", "t", "--body-file", "-", "--rebase", "--match-head-commit", "abc123")},
		{"looks right\n", []string{"pr", "review", "7", "-body", "-", "--", "--approve"}, lines("pr", "review", "7", "--body-file", "-", "--approve")},
		{"", []string{"pr", "review", "7", "--", "--approve"}, lines("pr", "review", "7", "--approve")},
		{"why\n", []string{"pr", "merge", "7", "-title", "a fix (#7)", "-body", "-", "--", "--squash", "--delete-branch"}, lines("pr", "merge", "7", "--subject", "a fix (#7)", "--body-file", "-", "--squash", "--delete-branch", "--repo", "o/r")},
		{"", []string{"pr", "close", "7", "--", "--delete-branch"}, lines("pr", "close", "7", "--delete-branch", "--repo", "o/r")},
		{"why\n", []string{"pr", "merge", "7", "-title", "t", "-body", "-", "--", "--squash", "--delete-branch", "--repo=a/b"}, lines("pr", "merge", "7", "--subject", "t", "--body-file", "-", "--squash", "--delete-branch", "--repo=a/b")},
		{"why\n", []string{"pr", "merge", "7", "-title", "t", "-body", "-", "--", "--squash"}, lines("pr", "merge", "7", "--subject", "t", "--body-file", "-", "--squash")},
	} {
		out, code, args, _ := w.post(nil, c.stdin, c.args...)
		want(t, out, code, 0)
		if args != c.gh {
			t.Errorf("%v: gh got args %q, want %q", c.args, args, c.gh)
		}
	}
}

// A merge that deletes the branch and can't name the repo doesn't run: gh
// would take the branch's worktree along.
func TestPostMergeWithoutRepo(t *testing.T) {
	w := newWorld(t)
	out, code, args, _ := w.post([]string{"FAKE_GH_NO_REPO=1"}, "why\n", "pr", "merge", "7", "-title", "t", "-body", "-", "--", "--squash", "--delete-branch")
	want(t, out, code, 2, "--repo OWNER/NAME", "nothing posted")
	if args != "" {
		t.Errorf("gh ran with %q", args)
	}
}

// Anything the scan finds, or can't check, keeps gh from running at all.
func TestPostNeverPostsUnlessClean(t *testing.T) {
	w := newWorld(t)
	hit := filepath.Join(w.home, "hit.md")
	write(t, hit, "fine\nme@quuxcorp.example\n")
	write(t, filepath.Join(w.home, "bad-list"), "ok\n(unclosed\n")
	for _, c := range []struct {
		name  string
		extra []string
		stdin string
		args  []string
		code  int
		says  string
	}{
		{"body hit", nil, "fine\nran on zorblax\n", []string{"issue", "comment", "12"}, 1, "body:2 matches the list, line 3"},
		{"title hit", nil, "fine\n", []string{"issue", "create", "-title", "a quuxcorp idea"}, 1, "title:1 matches the list, line 4"},
		{"argument hit", nil, "fine\n", []string{"issue", "create", "-title", "t", "--", "--label", "zorblax"}, 1, "gh argument 2:1 matches the list, line 3"},
		{"file body hit", nil, "", []string{"issue", "comment", "12", "-body", hit}, 1, "body:2 matches the list, line 4"},
		{"inline argument hit", nil, "fine\n", []string{"issue", "edit", "12", "-title", "t", "--", "--add-label=quuxcorp"}, 1, "gh argument 1:1 matches the list, line 4"},
		{"closing comment hit", nil, "zorblax\n", []string{"issue", "close", "12", "-body", "-"}, 1, "body:1 matches the list, line 3"},
		{"edited comment hit", nil, "zorblax\n", []string{"issue", "edit-comment", "4712"}, 1, "body:1 matches the list, line 3"},
		{"edit-comment with a gh flag", nil, "fine\n", []string{"issue", "edit-comment", "4712", "--", "--repo", "o/r"}, 2, "drop \"--repo\""},
		{"edit-comment without an id", nil, "fine\n", []string{"pr", "edit-comment"}, 2, "the comment's"},
		{"merge subject hit", nil, "why\n", []string{"pr", "merge", "12", "-title", "zorblax fix", "-body", "-"}, 1, "title:1 matches the list, line 3"},
		{"invalid list", []string{"LEAK_DENYLIST=" + filepath.Join(w.home, "bad-list")}, "fine\n", []string{"issue", "comment", "12"}, 2, "isn't a valid Go regexp"},
		{"no list", []string{"LEAK_DENYLIST=" + filepath.Join(w.home, "missing")}, "fine\n", []string{"issue", "comment", "12"}, 2, "no private name list"},
		{"empty list", []string{"LEAK_DENYLIST=" + filepath.Join(w.home, "gitconfig-empty")}, "fine\n", []string{"issue", "comment", "12"}, 2, "nothing posted"},
		{"body flag", nil, "fine\n", []string{"issue", "comment", "12", "--", "--body", "x"}, 2, "--body"},
		{"body-file flag", nil, "fine\n", []string{"issue", "comment", "12", "--", "-F=f"}, 2, "-F=f"},
		{"fill", nil, "", []string{"pr", "create", "-title", "t", "--", "--fill"}, 2, "--fill"},
		{"combined short flags", nil, "", []string{"pr", "create", "-title", "t", "--", "-dw"}, 2, "-dw"},
		{"short flag", nil, "fine\n", []string{"issue", "comment", "12", "--", "-R", "o/r"}, 2, "-R"},
		{"stray positional", nil, "fine\n", []string{"issue", "comment", "12", "note.md"}, 2, "note.md"},
		{"extra numbers", nil, "", []string{"issue", "edit", "3", "-title", "t", "--", "4", "5"}, 2, "\"4\""},
		{"empty body", nil, " \n", []string{"issue", "create", "-title", "t"}, 2, "the body is empty"},
		{"inline body", nil, "", []string{"issue", "comment", "3", "--body", "some words"}, 2, "-body takes a FILE"},
		{"title on comment", nil, "fine\n", []string{"issue", "comment", "3", "-title", "t"}, 2, "has no title"},
		{"review on an issue", nil, "fine\n", []string{"issue", "review", "3"}, 2, "must not bypass the scan"},
		{"merge without a message", nil, "", []string{"pr", "merge", "3", "--", "--squash"}, 2, "-title and -body"},
		{"inline value on a switch", nil, "", []string{"issue", "close", "3", "--", "--comment=words"}, 2, "--comment=words"},
		{"flag as a value", nil, "fine\n", []string{"issue", "comment", "3", "--", "--label", "--body=x"}, 2, "--body=x"},
		{"review comment without body", nil, " ", []string{"pr", "review", "3", "--", "--comment"}, 2, "the body is empty"},
		{"missing number", nil, "fine\n", []string{"issue", "comment"}, 2, "a number"},
		{"bad number", nil, "fine\n", []string{"issue", "comment", "1x"}, 2, "a number"},
		{"number on create", nil, "fine\n", []string{"issue", "create", "3", "-title", "t"}, 2, "no number"},
		{"create without title", nil, "fine\n", []string{"issue", "create"}, 2, "-title"},
		{"edit with nothing", nil, "", []string{"issue", "edit", "3"}, 2, "-title"},
		{"unknown kind", nil, "fine\n", []string{"discussion", "comment", "3"}, 2, "issue or pr"},
		{"unknown action", nil, "fine\n", []string{"issue", "delete", "3"}, 2, "must not bypass the scan"},
		{"unreadable body", nil, "", []string{"issue", "comment", "3", "-body", filepath.Join(w.home, "nope.md")}, 2, "nothing posted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			write(t, filepath.Join(w.home, "gitconfig-empty"), "# nothing\n")
			out, code, args, _ := w.post(c.extra, c.stdin, c.args...)
			want(t, out, code, c.code, c.says)
			if args != "" {
				t.Errorf("gh ran (%q):\n%s", args, out)
			}
		})
	}
}

// gh's failure after a clean scan is exit 3, never 1 (names found); gh
// missing says nothing was posted; and gh's own output goes through the
// guard like every other line.
func TestPostGHFails(t *testing.T) {
	w := newWorld(t)
	out, code, args, _ := w.post([]string{"FAKE_GH_EXIT=1"}, "fine\n", "issue", "comment", "12")
	want(t, out, code, 3, "scanned clean, but gh failed")
	if args == "" {
		t.Error("gh never ran")
	}

	out, code, _, _ = w.post([]string{"FAKE_GH_SAY=error: no repo named quuxcorp/x"}, "fine\n", "issue", "comment", "12")
	want(t, out, code, 0, "https://github.com/o/r/issues/12", "an output line withheld")

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	nogh := t.TempDir() // git but no gh
	if err := os.Symlink(git, filepath.Join(nogh, "git")); err != nil {
		t.Fatal(err)
	}
	out, code, _, _ = w.post([]string{"PATH=" + nogh}, "fine\n", "issue", "comment", "12")
	want(t, out, code, 2, "gh didn't run", "nothing posted")
}
