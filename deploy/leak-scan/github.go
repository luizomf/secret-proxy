package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ghText is what the GitHub API hands back for an issue or pull request
// (number, title, body), a comment or a review (id, body, and the URL
// naming its issue or pull request).
type ghText struct {
	ID          int64           `json:"id"`
	Number      int             `json:"number"`
	Title       string          `json:"title"`
	Body        string          `json:"body"`
	PullRequest json.RawMessage `json:"pull_request"` // set on an issue that is a PR
	IssueURL    string          `json:"issue_url"`
	PRURL       string          `json:"pull_request_url"`
	FullName    string          `json:"full_name"` // the repo
}

func (t *ghText) kind() string {
	if len(t.PullRequest) > 0 && string(t.PullRequest) != "null" {
		return "PR"
	}
	return "issue"
}

// ghScan is one -github run: the items it reads, by number, in order.
type ghScan struct {
	s     *scanner
	all   bool // every item: a comment on none of them is unexpected
	items map[int]*ghText
	order []int
}

// github scans the text people and agents write on GitHub for the repo gh
// picks for this checkout (GH_REPO, gh repo set-default, else its remote;
// the summary line names it): each issue's and pull request's title and
// body, their comments, and a pull request's reviews and review comments.
// Only the current text: GitHub also keeps each edit's earlier revision,
// which this doesn't read. nums picks items by number, in any state;
// without them it reads the open ones, or every one with all. It reads
// through gh, as the account gh is logged in as; anything it can't read
// is a failure, never a pass.
func (s *scanner) github(all bool, nums []string) error {
	for _, n := range nums {
		if v, err := strconv.Atoi(n); err != nil || v < 1 || strings.TrimLeft(n, "0123456789") != "" {
			return fmt.Errorf("-github takes issue and PR numbers; %q isn't one", n)
		}
	}
	var repo ghText
	if err := s.ghPages("repos/{owner}/{repo}", func(raw json.RawMessage) error { return json.Unmarshal(raw, &repo) }); err != nil {
		return err
	}
	g := &ghScan{s: s, all: all && len(nums) == 0, items: map[int]*ghText{}}
	if err := g.list(all, nums); err != nil {
		return err
	}
	var issues, prs []int
	for _, n := range g.order {
		t := g.items[n]
		s.scan(fmt.Sprintf("%s %d title", t.kind(), n), []byte(t.Title))
		s.scan(fmt.Sprintf("%s %d body", t.kind(), n), []byte(t.Body))
		if t.kind() == "PR" {
			prs = append(prs, n)
		} else {
			issues = append(issues, n)
		}
	}
	comments, reviewComments, err := g.comments(len(prs) > 0)
	if err != nil {
		return err
	}
	reviews, err := g.reviews(prs)
	if err != nil {
		return err
	}
	s.sayf("leak-scan: read %d issue(s), %d PR(s), %d comment(s), %d review(s) and %d review comment(s) on GitHub (%s)", len(issues), len(prs), comments, reviews, reviewComments, repo.FullName)
	return nil
}

// list reads the items: nums, else the open ones, or every one with all.
func (g *ghScan) list(all bool, nums []string) error {
	add := func(t ghText) {
		if g.items[t.Number] == nil {
			g.items[t.Number] = &t
			g.order = append(g.order, t.Number)
		}
	}
	for _, n := range nums {
		v, _ := strconv.Atoi(n) // checked in github
		var t ghText
		if err := g.s.ghPages("repos/{owner}/{repo}/issues/"+n, func(raw json.RawMessage) error { return json.Unmarshal(raw, &t) }); err != nil {
			return err
		}
		if t.Number != v {
			return fmt.Errorf("gh api: issue %d came back as %d (moved to another repo?)", v, t.Number)
		}
		add(t)
	}
	if len(nums) > 0 {
		return nil
	}
	state := "open"
	if all {
		state = "all"
	}
	return g.s.ghEach("repos/{owner}/{repo}/issues?state="+state+"&per_page=100", add)
}

// comments scans the conversation comments and, with prs, the review
// comments of the items read. They come repo-wide, in two paginated reads,
// rather than one read per item: every-state scans stay a handful of
// requests.
func (g *ghScan) comments(prs bool) (comments, reviewComments int, err error) {
	var bad error
	match := func(url, sep string) *ghText {
		n := urlNumber(url, sep)
		t := g.items[n]
		if t == nil && g.all && bad == nil {
			// Reading every item, each comment belongs to one: a URL that
			// names none means a shape this doesn't know, not text to skip.
			bad = fmt.Errorf("gh api: a comment whose URL names no issue or PR read here (comment URL ends %q)", url[strings.LastIndex(url, "/")+1:])
		}
		return t
	}
	err = g.s.ghEach("repos/{owner}/{repo}/issues/comments?per_page=100", func(c ghText) {
		if t := match(c.IssueURL, "/issues/"); t != nil {
			g.s.scan(fmt.Sprintf("%s %d comment %d", t.kind(), t.Number, c.ID), []byte(c.Body))
			comments++
		}
	})
	if err == nil && prs {
		err = g.s.ghEach("repos/{owner}/{repo}/pulls/comments?per_page=100", func(c ghText) {
			if t := match(c.PRURL, "/pulls/"); t != nil {
				g.s.scan(fmt.Sprintf("PR %d review comment %d", t.Number, c.ID), []byte(c.Body))
				reviewComments++
			}
		})
	}
	return comments, reviewComments, errors.Join(err, bad)
}

// reviews scans each pull request's reviews. They have no repo-wide list:
// one read per pull request, a few at a time, scanned in order afterwards
// so the output is stable.
func (g *ghScan) reviews(prs []int) (int, error) {
	got := make([][]ghText, len(prs))
	errs := make([]error, len(prs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, n := range prs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			errs[i] = g.s.ghEach(fmt.Sprintf("repos/{owner}/{repo}/pulls/%d/reviews?per_page=100", n), func(r ghText) {
				got[i] = append(got[i], r)
			})
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return 0, err
	}
	count := 0
	for i, n := range prs {
		for _, r := range got[i] {
			g.s.scan(fmt.Sprintf("PR %d review %d", n, r.ID), []byte(r.Body))
			count++
		}
	}
	return count, nil
}

// urlNumber is the issue or pull request number an API URL ends in after
// sep (".../issues/12"), or 0.
func urlNumber(url, sep string) int {
	_, after, ok := strings.CutLast(url, sep)
	if !ok {
		return 0
	}
	n, _ := strconv.Atoi(after)
	return n
}

// ghEach calls each for every element of every page of a list endpoint.
func (s *scanner) ghEach(endpoint string, each func(ghText)) error {
	return s.ghPages(endpoint, func(raw json.RawMessage) error {
		var page []ghText
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, t := range page {
			each(t)
		}
		return nil
	})
}

// ghTimeout bounds one gh api run, all its pages included.
const ghTimeout = 3 * time.Minute

// ghPages runs gh api --paginate for endpoint in the checkout (gh fills in
// {owner} and {repo}) and hands each JSON document it prints to page:
// one, or one per page from a gh that doesn't merge them. No document at
// all is an error, not an empty list.
func (s *scanner) ghPages(endpoint string, page func(json.RawMessage) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), ghTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "api", "--paginate", endpoint) //nolint:gosec // G204: gh with our own fixed endpoints, no shell
	cmd.Dir = s.dir
	for _, kv := range os.Environ() { // colour codes would break the JSON
		if k, _, _ := strings.Cut(kv, "="); k != "GH_FORCE_TTY" && k != "CLICOLOR_FORCE" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("-github reads through gh, GitHub's CLI, which isn't on PATH: install it and log in (gh auth login)")
	}
	if err != nil {
		return fmt.Errorf("gh api %s: %w: %s (logged in? gh auth status)", endpoint, err, strings.TrimSpace(stderr.String()))
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	for docs := 0; ; docs++ {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) && docs > 0 {
			return nil
		}
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("gh api %s: no output", endpoint)
		}
		if err == nil {
			err = page(raw)
		}
		if err != nil {
			return fmt.Errorf("gh api %s: unexpected output: %w", endpoint, err)
		}
	}
}
