package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// A post is one -post run: text to write on GitHub, scanned in this
// process and handed to gh only when the scan is clean. Scan and post are
// one command so that nothing between them (a pipe into tail, an
// unchecked status) can let a failed scan through.
type post struct {
	kind, action, number string
	title                string
	hasTitle             bool
	bodyFrom             string // a file, or "-" for standard input; "" for none
	extra                []string
}

// exitGHFailed is -post's exit status when the scan was clean but gh
// failed: 1 stays "private names found", 2 "could not check".
const exitGHFailed = 3

// postUsage is what a malformed -post command line gets told.
const postUsage = `usage: just gh-post issue|pr create -title TITLE [-body FILE] [-- GH-FLAGS]
       just gh-post issue|pr comment NUMBER [-body FILE] [-- GH-FLAGS]
       just gh-post issue|pr edit-comment COMMENT-ID [-body FILE]
       just gh-post issue|pr edit NUMBER [-title TITLE] [-body FILE] [-- GH-FLAGS]
       just gh-post issue|pr close|reopen NUMBER [-body FILE (a comment)] [-- GH-FLAGS]
       just gh-post pr review NUMBER [-body FILE] [-- --approve|--request-changes]
       just gh-post pr merge NUMBER -title SUBJECT -body FILE [-- --squash --delete-branch]
-body takes a FILE, relative to the repo's root, or - for standard input:
the default for create, comment, edit-comment and review, which need a body.
COMMENT-ID is the number after #issuecomment- in the comment's URL.
--delete-branch deletes the branch on GitHub only: its worktree and local
branch stay, yours to remove.`

// postActions maps each action to the kinds it applies to, whether it
// takes a number, a title, and needs a body.
var postActions = map[string]struct {
	kinds                     string
	number, title, needsBody  bool
	titleFlag, bodyFlag, verb string
}{
	"create":  {kinds: "issue pr", title: true, needsBody: true, titleFlag: "--title", bodyFlag: "--body-file"},
	"comment": {kinds: "issue pr", number: true, needsBody: true, bodyFlag: "--body-file"},
	"edit":    {kinds: "issue pr", number: true, title: true, titleFlag: "--title", bodyFlag: "--body-file"},
	"close":   {kinds: "issue pr", number: true, bodyFlag: "--comment"},
	"reopen":  {kinds: "issue pr", number: true, bodyFlag: "--comment"},
	// Through gh api: gh's own commands edit only the last comment.
	"edit-comment": {kinds: "issue pr", number: true, needsBody: true},
	"review":       {kinds: "pr", number: true, needsBody: true, bodyFlag: "--body-file"},
	"merge":        {kinds: "pr", number: true, title: true, titleFlag: "--subject", bodyFlag: "--body-file"},
}

// postFlags are the gh flags -post passes through after --, long forms
// only (a short one means different things to different gh commands):
// the ones that carry no text of their own beyond a name, true when the
// flag takes a value (scanned too). Anything else is refused, since it
// could take text from somewhere the scan never read (--body, --fill,
// --editor, --template, --subject, combined short flags).
var postFlags = map[string]bool{
	"--base": true, "--head": true, "--draft": false,
	"--label": true, "--add-label": true, "--remove-label": true,
	"--assignee": true, "--add-assignee": true, "--remove-assignee": true,
	"--reviewer": true, "--add-reviewer": true, "--remove-reviewer": true,
	"--milestone": true, "--repo": true,
	"--edit-last": false, "--create-if-none": false,
	"--reason": true, "--delete-branch": false,
	"--approve": false, "--request-changes": false, "--comment": false,
	"--squash": false, "--merge": false, "--rebase": false, "--auto": false,
	"--match-head-commit": true,
}

// parsePost reads -post's arguments: KIND ACTION [NUMBER] [flags] [-- gh flags].
func parsePost(args []string) (*post, error) {
	if len(args) < 2 {
		return nil, errors.New("-post wants an issue or pr, and what to do")
	}
	p := &post{kind: args[0], action: args[1]}
	args = args[2:]
	if p.kind != "issue" && p.kind != "pr" {
		return nil, fmt.Errorf("-post posts to an issue or pr, not %q", p.kind)
	}
	a, ok := postActions[p.action]
	if !ok || !strings.Contains(a.kinds, p.kind) {
		return nil, fmt.Errorf("-post %s does create, comment, edit, edit-comment, close or reopen (a pr also review and merge), not %q: anything else that writes text on GitHub must not bypass the scan", p.kind, p.action)
	}
	switch {
	case a.number && (len(args) == 0 || !isNumber(args[0])):
		return nil, fmt.Errorf("-post %s wants a number: the %s's, or for edit-comment the comment's", p.action, p.kind)
	case a.number:
		p.number, args = args[0], args[1:]
	case len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		return nil, fmt.Errorf("-post %s takes no number: gh picks the new one", p.action)
	}
	fs := flag.NewFlagSet("-post", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	title := fs.String("title", "", "the title")
	body := fs.String("body", "", "the body's file, or - for standard input")
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("-post: %w (gh's own flags go after --)", err)
	}
	hasBody := false
	fs.Visit(func(f *flag.Flag) {
		p.hasTitle = p.hasTitle || f.Name == "title"
		hasBody = hasBody || f.Name == "body"
	})
	p.title, p.bodyFrom, p.extra = *title, *body, fs.Args()
	switch {
	case hasBody && p.bodyFrom == "":
		return nil, errors.New("-post: -body takes a FILE, or - for standard input")
	case !hasBody && a.needsBody && !(p.action == "review" && slices.Contains(fs.Args(), "--approve")):
		p.bodyFrom = "-" // a bare approve needs none
	}
	switch {
	case p.hasTitle && !a.title:
		return nil, fmt.Errorf("-post %s has no title: drop -title", p.action)
	case p.action == "create" && p.title == "":
		return nil, errors.New("-post create wants -title")
	case p.action == "merge" && (p.title == "" || p.bodyFrom == ""):
		// Without them GitHub writes the squash message from text this run never read.
		return nil, errors.New("-post merge wants -title and -body: the merge commit's subject and message")
	case p.action == "edit" && !p.hasTitle && p.bodyFrom == "":
		return nil, errors.New("-post edit wants -title, -body or both")
	}
	if p.action == "edit-comment" && len(p.extra) > 0 {
		return nil, fmt.Errorf("-post edit-comment passes nothing else to gh: drop %q", p.extra[0])
	}
	return p, p.checkExtra()
}

// checkExtra refuses any gh argument but an allowed flag and the one
// value after a flag that takes one.
func (p *post) checkExtra() error {
	for i := 0; i < len(p.extra); i++ {
		name, _, inline := strings.Cut(p.extra[i], "=")
		takesValue, ok := postFlags[name]
		if inline && !takesValue {
			ok = false // --comment=TEXT: a body the action doesn't expect
		}
		if !ok {
			return fmt.Errorf("-post won't pass %q to gh: only these long flags, and a value after one that takes it (title and body go in -title and -body): base, head, draft, label, assignee, reviewer, milestone, repo, edit-last, create-if-none, reason, delete-branch, approve, request-changes, comment, squash, merge, rebase, auto, match-head-commit", p.extra[i])
		}
		if takesValue && !inline {
			i++ // its value: scanned with the rest
			if i < len(p.extra) && strings.HasPrefix(p.extra[i], "-") {
				return fmt.Errorf("-post won't pass %q to gh as %s's value: a value starting with - could be a flag", p.extra[i], name)
			}
		}
	}
	return nil
}

func isNumber(s string) bool {
	return s != "" && strings.TrimLeft(s, "0123456789") == "" && strings.TrimLeft(s, "0") != ""
}

// read takes the body once: the bytes scanned are the bytes posted.
func (p *post) read(in io.Reader) ([]byte, error) {
	var b []byte
	var err error
	switch p.bodyFrom {
	case "":
		return nil, nil
	case "-":
		if b, err = io.ReadAll(in); err != nil {
			return nil, fmt.Errorf("reading the body from standard input: %w", err)
		}
	default:
		if b, err = os.ReadFile(p.bodyFrom); err != nil {
			return nil, fmt.Errorf("reading the body (-body takes a FILE, relative to the repo's root): %w", err)
		}
	}
	if postActions[p.action].needsBody && p.bodyFrom != "" && len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("the body is empty: give it in -body FILE or on standard input")
	}
	return b, nil
}

// scan checks everything gh will be handed: title, body, and the flags
// passed through.
func (p *post) scan(s *scanner, body []byte) {
	if p.hasTitle {
		s.scan("title", []byte(p.title))
	}
	if p.bodyFrom != "" {
		s.scan("body", body)
	}
	for i, a := range p.extra {
		s.scan(fmt.Sprintf("gh argument %d", i+1), []byte(a))
	}
}

// runPost scans what a post would write, the list loaded, and hands it to
// gh only on a clean scan. Every way out but gh running says so.
func runPost(s *scanner, in io.Reader, o options) int {
	code, started := scanAndPost(s, in, o)
	if !started {
		s.sayf("leak-scan: nothing posted")
	}
	return code
}

func scanAndPost(s *scanner, in io.Reader, o options) (code int, started bool) {
	if code, ok := s.load(o); !ok {
		return code, false
	}
	p, err := parsePost(o.args)
	if err != nil {
		s.sayf("leak-scan: %v", err)
		for l := range strings.SplitSeq(postUsage, "\n") {
			s.sayf("%s", l)
		}
		return 2, false
	}
	body, err := p.read(in)
	if err != nil {
		s.sayf("leak-scan: %v", err)
		return 2, false
	}
	p.scan(s, body)
	if s.hits > 0 {
		s.sayf("leak-scan: %d line(s) name something private: replace each with a generic name (example.com, api.acme.example, host-a, ACME_API_KEY) and run it again", s.hits)
		return 1, false
	}
	if err := p.nameRepo(s); err != nil {
		s.sayf("leak-scan: %v", err)
		return 2, false
	}
	s.sayf("leak-scan: clean (%d private patterns); posting", len(s.pats))
	return p.send(s, body)
}

// nameRepo adds --repo to a merge or close that deletes the branch.
// Without it gh also cleans up here: it deletes the local branch, unpushed
// commits and all, and a merge removes the worktree that has it, ignored
// files included.
func (p *post) nameRepo(s *scanner) error {
	if !slices.Contains(p.extra, "--delete-branch") {
		return nil
	}
	for _, a := range p.extra {
		if name, _, _ := strings.Cut(a, "="); name == "--repo" {
			return nil
		}
	}
	var repo ghText
	err := s.ghPages("repos/{owner}/{repo}", func(raw json.RawMessage) error { return json.Unmarshal(raw, &repo) })
	if err == nil && repo.FullName == "" {
		err = errors.New("gh named no repo")
	}
	if err != nil {
		return fmt.Errorf("--delete-branch without --repo would also delete the local branch here, and on a merge its worktree, and the repo's name didn't come: %w: add --repo OWNER/NAME after --", err)
	}
	p.extra = append(p.extra, "--repo", repo.FullName)
	return nil
}

// send runs gh with the body on its standard input (close takes it as
// --comment's value), from the checkout so gh picks its repo. gh's output
// goes through sayf like every other line.
func (p *post) send(s *scanner, body []byte) (code int, started bool) {
	a := postActions[p.action]
	args := []string{p.kind, p.action}
	if p.number != "" {
		args = append(args, p.number)
	}
	if p.hasTitle {
		args = append(args, a.titleFlag, p.title)
	}
	switch {
	case p.bodyFrom == "":
	case a.bodyFlag == "--comment":
		args = append(args, "--comment", strings.TrimRight(string(body), "\r\n"))
	default:
		args = append(args, a.bodyFlag, "-")
	}
	args = append(args, p.extra...)
	if p.action == "edit-comment" { // an issue's or a PR's: one endpoint
		args = []string{"api", "-X", "PATCH", "repos/{owner}/{repo}/issues/comments/" + p.number, "-F", "body=@-", "-q", ".html_url"}
	}
	cmd := exec.Command("gh", args...) //nolint:gosec // G204: gh with scanned arguments, no shell
	cmd.Dir, cmd.Stdin = s.dir, bytes.NewReader(body)
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		s.sayf("leak-scan: scanned clean, but gh didn't run: %v (installed and logged in? gh auth status)", err)
		return 2, false
	}
	done := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			s.sayf("%s", sc.Text())
		}
		_, _ = io.Copy(io.Discard, r) // a line past the scanner's limit: drain so gh can exit
		close(done)
	}()
	err := cmd.Wait()
	_ = w.Close() // the reader sees EOF; a pipe's Close returns no error
	<-done
	if err != nil {
		s.sayf("leak-scan: scanned clean, but gh failed (%v): see its message above", err)
		return exitGHFailed, true
	}
	return 0, true
}
