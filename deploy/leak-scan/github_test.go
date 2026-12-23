package main

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGH puts a gh on PATH that answers `gh api --paginate ENDPOINT` from
// pages, keyed by endpoint (several pages for one endpoint are printed one
// after another, as a gh that doesn't merge them does), and fails like gh
// on any other endpoint. It answers the repo itself too, unless pages
// does. It returns the env entry that puts it first on PATH.
func fakeGH(t *testing.T, pages map[string][]string) string {
	t.Helper()
	dir := t.TempDir()
	if _, ok := pages["repos/{owner}/{repo}"]; !ok && pages != nil {
		pages["repos/{owner}/{repo}"] = []string{`{"full_name":"o/r"}`}
	}
	var sh strings.Builder
	sh.WriteString("#!/bin/sh\n[ \"$1 $2\" = 'api --paginate' ] || { echo \"fake gh: unexpected $*\" >&2; exit 64; }\ncase $3 in\n")
	for ep, ps := range pages {
		sh.WriteString("'" + ep + "') cat <<'EOF'\n" + strings.Join(ps, "\n") + "\nEOF\n;;\n")
	}
	sh.WriteString("*) echo 'gh: Not Found (HTTP 404)' >&2; exit 1;;\nesac\n")
	write(t, filepath.Join(dir, "gh"), sh.String())
	if err := os.Chmod(filepath.Join(dir, "gh"), 0o755); err != nil {
		t.Fatal(err)
	}
	return "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

const api = "https://api.github.com/repos/o/r"

// The repo's GitHub text: two issues and a PR open (over two pages), one
// issue closed, and every kind of comment.
var ghPages = map[string][]string{
	"repos/{owner}/{repo}/issues?state=open&per_page=100": {
		`[{"number":1,"title":"fine","body":"ok"},{"number":2,"title":"PR two","body":"ran on Zorblax\nfine","pull_request":{"url":"x"}}]`,
		`[{"number":3,"title":"a quuxcorp idea","body":null}]`,
	},
	"repos/{owner}/{repo}/issues?state=all&per_page=100": {
		`[{"number":1,"title":"fine","body":"ok"},{"number":2,"title":"PR two","body":"ran on Zorblax\nfine","pull_request":{"url":"x"}}]`,
		`[{"number":3,"title":"a quuxcorp idea","body":null},{"number":4,"title":"closed","body":"fine"}]`,
	},
	"repos/{owner}/{repo}/issues/4": {`{"number":4,"title":"closed","body":"fine"}`},
	"repos/{owner}/{repo}/issues/5": {`{"number":5,"title":"clean","body":"nothing here"}`},
	"repos/{owner}/{repo}/issues/7": {`{"number":8,"title":"moved","body":""}`},
	"repos/{owner}/{repo}/issues/9": {``},
	"repos/{owner}/{repo}/issues/comments?per_page=100": {
		`[{"id":11,"issue_url":"` + api + `/issues/1","body":"first\r\nzorblax here"},{"id":12,"issue_url":"` + api + `/issues/4","body":"zorblax"}]`,
		`[{"id":13,"issue_url":"` + api + `/issues/2","body":"fine"},{"id":14,"issue_url":"` + api + `/issues/3","body":"fine too"}]`,
	},
	"repos/{owner}/{repo}/pulls/comments?per_page=100": {
		`[{"id":21,"pull_request_url":"` + api + `/pulls/2","body":"x\ny\nquuxcorp"}]`,
	},
	"repos/{owner}/{repo}/pulls/2/reviews?per_page=100": {`[{"id":31,"body":"approved from zorblax"},{"id":32,"body":""}]`},
}

// Each hit names the item, the comment or review id and the line, never
// the text; open items by default, every one with -all, or the numbers
// given; and it says what it read, so a scan that read nothing shows.
func TestGitHubText(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")
	gh := []string{fakeGH(t, ghPages)}

	out, code := w.scan(gh, "-github")
	want(t, out, code, 1,
		"leak-scan: PR 2 body:1 matches the list, line 3",
		"leak-scan: issue 3 title:1 matches the list, line 4",
		"leak-scan: issue 1 comment 11:2 matches the list, line 3",
		"leak-scan: PR 2 review comment 21:3 matches the list, line 4",
		"leak-scan: PR 2 review 31:1 matches the list, line 3",
		"leak-scan: read 2 issue(s), 1 PR(s), 3 comment(s), 2 review(s) and 1 review comment(s) on GitHub (o/r)",
		"leak-scan: 5 line(s) on GitHub name something private",
	)
	if strings.Contains(out, "comment 12") || strings.Contains(out, "issue 4") {
		t.Errorf("a closed issue was read without -all:\n%s", out)
	}

	out, code = w.scan(gh, "-github", "-all")
	want(t, out, code, 1, "leak-scan: issue 4 comment 12:1 matches the list, line 3", "read 3 issue(s), 1 PR(s), 4 comment(s)", "6 line(s) on GitHub")

	out, code = w.scan(gh, "-github", "4")
	want(t, out, code, 1, "leak-scan: issue 4 comment 12:1 matches the list, line 3", "read 1 issue(s), 0 PR(s), 1 comment(s)")
	if strings.Contains(out, "issue 1 ") || strings.Contains(out, "PR 2") {
		t.Errorf("-github 4 read other items:\n%s", out)
	}

	out, code = w.scan(gh, "-github", "5")
	want(t, out, code, 0, "read 1 issue(s), 0 PR(s), 0 comment(s), 0 review(s) and 0 review comment(s)", "leak-scan: clean (2 private patterns)")
}

// Whatever it can't read fails the scan: no gh, a gh that errors, a
// number that isn't one. Numbers and -all need -github.
func TestGitHubCantRead(t *testing.T) {
	w := newWorld(t)
	w.commit(map[string]string{"a.txt": "fine\n"}, "first")

	out, code := w.scan([]string{fakeGH(t, ghPages)}, "-github", "6")
	want(t, out, code, 2, "gh api repos/{owner}/{repo}/issues/6: exit status 1: gh: Not Found (HTTP 404)")

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	only := t.TempDir() // git and nothing else
	if err := os.Symlink(git, filepath.Join(only, "git")); err != nil {
		t.Fatal(err)
	}
	out, code = w.scan([]string{"PATH=" + only}, "-github")
	want(t, out, code, 2, "-github reads through gh, GitHub's CLI, which isn't on PATH")

	out, code = w.scan(nil, "-github", "12a")
	want(t, out, code, 2, `-github takes issue and PR numbers; "12a" isn't one`)
	out, code = w.scan(nil, "12")
	want(t, out, code, 2, "issue and PR numbers and -all go with -github")
	out, code = w.scan(nil, "-all")
	want(t, out, code, 2, "issue and PR numbers and -all go with -github")
	out, code = w.scan(nil, "-github", "-all", "3")
	want(t, out, code, 2, "-all or issue and PR numbers, not both")
	for _, other := range []string{"-stdin", "-pushed", "-history", "-remind"} {
		out, code = w.scan(nil, "-github", other)
		want(t, out, code, 2, "each pick what to scan: give one")
	}

	gh := []string{fakeGH(t, ghPages)}
	out, code = w.scan(gh, "-github", "+5")
	want(t, out, code, 2, `"+5" isn't one`)
	out, code = w.scan(gh, "-github", "7")
	want(t, out, code, 2, "issue 7 came back as 8")
	out, code = w.scan(gh, "-github", "9")
	want(t, out, code, 2, "repos/{owner}/{repo}/issues/9: no output")

	// Reading every item, a comment on none of them is a shape this
	// doesn't know: a failure, not text to skip.
	odd := maps.Clone(ghPages)
	odd["repos/{owner}/{repo}/issues/comments?per_page=100"] = []string{`[{"id":15,"issue_url":"` + api + `/discussions/1","body":"zorblax"}]`}
	out, code = w.scan([]string{fakeGH(t, odd)}, "-github", "-all")
	want(t, out, code, 2, "a comment whose URL names no issue or PR read here")
}
