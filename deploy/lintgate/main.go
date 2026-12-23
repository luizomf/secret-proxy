// Command lintgate runs golangci-lint (pinned in tools/go.mod) for every
// build this repo ships, macOS, Linux and the capturemac build, and fails
// on any issue its baseline doesn't list.
//
// The baseline (deploy/lintgate/baseline.txt) is the lint debt the code had
// when the gate came in: one "path<TAB>linter<TAB>message" line per issue.
// Matching goes by file, linter and message, not by line, so editing a file
// doesn't shift its entries. The trade-off: an issue passes while its file
// has no more of that kind than the baseline lists, so a new one can stand
// in for a fixed one of the same kind; one more, and the gate shows every
// one of that kind in the file, since which is new can't be told. A line
// number in a message is ignored. A function's complexity is a ceiling: a
// listed function may get simpler, never more complex.
//
// Fixed debt fails the gate until -write drops it. -write only shrinks the
// baseline (fewer issues, lower ceilings); -add also takes in what's new,
// and a commit that uses it says why.
//
// Exit status: 0 clean, 1 new issues or a stale baseline, 2 could not run.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const baselinePath = "deploy/lintgate/baseline.txt"

// builds are the configurations golangci-lint type-checks: each sees the
// files its build tags select, and together they see every file shipped.
var builds = []struct {
	env  []string
	tags string
}{
	{[]string{"GOOS=darwin"}, ""},
	{[]string{"GOOS=darwin"}, "capturemac"},
	{[]string{"GOOS=linux"}, ""},
}

type issue struct {
	Path, Linter, Text string
	Line               int
}

// key is what an issue is matched by: file, linter and message, with the
// message's moving numbers taken out (norm).
type key struct{ path, linter, text string }

// entry is how many issues of a key the baseline lists and, for a
// complexity, the highest it may reach (0: none).
type entry struct{ n, ceiling int }

func (i issue) key() key { return key{i.Path, i.Linter, norm(i.Text)} }

func main() {
	write := flag.Bool("write", false, "drop fixed issues from the baseline and lower its ceilings; nothing new comes in")
	add := flag.Bool("add", false, "rewrite the baseline from the issues found now, new ones included (say why in the commit)")
	flag.Parse()
	os.Exit(run(*write, *add))
}

func run(write, add bool) int {
	ctx := context.Background()
	bin, cleanup, err := buildLinter(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lintgate:", err)
		return 2
	}
	defer cleanup()
	var runs [][]issue
	for _, b := range builds {
		is, err := lint(ctx, bin, b.env, b.tags)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lintgate:", err)
			return 2
		}
		runs = append(runs, is)
	}
	cur := merge(runs...)
	if add {
		return save(fromIssues(cur))
	}
	base, err := loadBaseline()
	if err != nil {
		fmt.Fprintln(os.Stderr, "lintgate:", err)
		return 2
	}
	fresh, fixed := compare(base, cur)
	if write {
		if st := save(shrink(base, cur)); st != 0 || len(fresh) == 0 {
			return st
		}
		fmt.Printf("lintgate: %d new issue(s) left out of the baseline: fix them\n", len(fresh))
		return 1
	}
	for _, i := range fresh {
		fmt.Printf("%s:%d: %s: %s\n", i.Path, i.Line, i.Linter, i.Text)
	}
	status := 0
	if len(fresh) > 0 {
		fmt.Printf("lintgate: %d issue(s) the baseline doesn't list: fix them (a //nolint:LINTER // why is for a false positive only)\n", len(fresh))
		status = 1
	}
	if fixed > 0 {
		fmt.Printf("lintgate: %d baseline issue(s) are gone, good: drop them with `just lint-baseline` and commit %s\n", fixed, baselinePath)
		status = 1
	}
	if status == 0 {
		fmt.Printf("lintgate: no new issues (%d known in the baseline)\n", len(cur))
	}
	return status
}

func loadBaseline() (map[key]entry, error) {
	f, err := os.Open(baselinePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseBaseline(f), nil
}

func save(base map[key]entry) int {
	var b bytes.Buffer
	writeBaseline(&b, base)
	if err := os.WriteFile(baselinePath, b.Bytes(), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "lintgate:", err)
		return 2
	}
	n := 0
	for _, e := range base {
		n += e.n
	}
	fmt.Printf("lintgate: %s now lists %d issues\n", baselinePath, n)
	return 0
}

// buildLinter builds the pinned golangci-lint for this machine (go tool
// would build it for GOOS, which here names the code's target instead).
func buildLinter(ctx context.Context) (string, func(), error) {
	dir, err := os.MkdirTemp("", "lintgate")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	bin := filepath.Join(dir, "golangci-lint")
	cmd := exec.CommandContext(ctx, "go", "build", "-modfile=tools/go.mod", "-o", bin, "github.com/golangci/golangci-lint/v2/cmd/golangci-lint") //nolint:gosec // G204: bin is our own temp path
	if out, err := cmd.CombinedOutput(); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("building golangci-lint: %w\n%s", err, out)
	}
	return bin, cleanup, nil
}

// lint runs golangci-lint for one build and returns what it found.
func lint(ctx context.Context, bin string, env []string, tags string) ([]issue, error) {
	// --allow-parallel-runners: other checkouts' checks (worktrees side by
	// side) lint at the same time; without it the second one exits 3.
	args := []string{"run", "--allow-parallel-runners", "--output.json.path=stdout", "--output.text.path=stderr", "--show-stats=false"}
	if tags != "" {
		args = append(args, "--build-tags="+tags)
	}
	cmd := exec.CommandContext(ctx, bin, append(args, "./...")...) //nolint:gosec // G204: the linter just built, with fixed flags
	cmd.Env = append(os.Environ(), env...)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) { // 1: issues found
		return nil, fmt.Errorf("golangci-lint (%s %s): %w\n%s", strings.Join(env, " "), tags, err, errb.String())
	}
	var res struct {
		Issues []struct {
			FromLinter string `json:"FromLinter"`
			Text       string `json:"Text"`
			Pos        struct {
				Filename string `json:"Filename"`
				Line     int    `json:"Line"`
			} `json:"Pos"`
		} `json:"Issues"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("golangci-lint's report: %w", err)
	}
	is := make([]issue, 0, len(res.Issues))
	for _, r := range res.Issues {
		is = append(is, issue{Path: r.Pos.Filename, Line: r.Pos.Line, Linter: r.FromLinter, Text: r.Text})
	}
	return is, nil
}

// merge joins the builds' reports: a file every build sees is reported by
// each, and counts once.
func merge(runs ...[]issue) []issue {
	seen := map[issue]bool{}
	var all []issue
	for _, run := range runs {
		for _, i := range run {
			if !seen[i] {
				seen[i] = true
				all = append(all, i)
			}
		}
	}
	return all
}

// compare returns the issues the baseline doesn't cover (all of a kind in
// a file once that file has more than the baseline lists, and any that
// passed its complexity ceiling) and how many baseline entries no longer
// occur.
func compare(base map[key]entry, cur []issue) (fresh []issue, fixed int) {
	byKey := group(cur)
	for k, is := range byKey {
		e := base[k]
		if len(is) > e.n {
			fresh = append(fresh, is...)
			continue
		}
		for _, i := range is {
			if c := complexity(i.Text); c > e.ceiling {
				fresh = append(fresh, i)
			}
		}
	}
	for k, e := range base {
		if c := len(byKey[k]); c < e.n {
			fixed += e.n - c
		}
	}
	sort.Slice(fresh, func(a, b int) bool {
		if fresh[a].Path != fresh[b].Path {
			return fresh[a].Path < fresh[b].Path
		}
		return fresh[a].Line < fresh[b].Line
	})
	return fresh, fixed
}

func group(cur []issue) map[key][]issue {
	byKey := map[key][]issue{}
	for _, i := range cur {
		byKey[i.key()] = append(byKey[i.key()], i)
	}
	return byKey
}

// fromIssues is a baseline listing exactly the issues found now (-add).
func fromIssues(cur []issue) map[key]entry {
	base := map[key]entry{}
	for k, is := range group(cur) {
		e := entry{n: len(is)}
		for _, i := range is {
			e.ceiling = max(e.ceiling, complexity(i.Text))
		}
		base[k] = e
	}
	return base
}

// shrink is base with what's fixed now taken out (-write): per entry the
// smaller count and the lower ceiling of base and now, and nothing base
// doesn't list.
func shrink(base map[key]entry, cur []issue) map[key]entry {
	now := fromIssues(cur)
	out := map[key]entry{}
	for k, e := range base {
		c, ok := now[k]
		if !ok {
			continue
		}
		out[k] = entry{n: min(e.n, c.n), ceiling: min(e.ceiling, c.ceiling)}
	}
	return out
}

func parseBaseline(r io.Reader) map[key]entry {
	base := map[key]entry{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, "\t", 3)
		if len(f) != 3 {
			continue
		}
		k := key{f[0], f[1], norm(f[2])}
		e := base[k]
		e.n++
		e.ceiling = max(e.ceiling, complexity(f[2]))
		base[k] = e
	}
	return base
}

func writeBaseline(w io.Writer, base map[key]entry) {
	var lines []string
	for k, e := range base {
		text := k.text
		if e.ceiling > 0 {
			text = strings.Replace(text, "complexity N", "complexity "+strconv.Itoa(e.ceiling), 1)
		}
		for range e.n {
			lines = append(lines, k.path+"\t"+k.linter+"\t"+text)
		}
	}
	sort.Strings(lines)
	fmt.Fprintln(w, "# Lint debt from before the gate (deploy/lintgate): it only shrinks.")
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}

// movingNumbers are the parts of a message that change while the issue
// stays the same: a function's complexity, a line number.
var movingNumbers = regexp.MustCompile(`\b(complexity|line) [0-9]+\b`)

// norm keeps a message on its baseline line (tabs and newlines become
// spaces) without the numbers that move.
func norm(s string) string {
	return movingNumbers.ReplaceAllString(strings.Join(strings.Fields(s), " "), "$1 N")
}

var complexityNumber = regexp.MustCompile(`\bcomplexity ([0-9]+)\b`)

// complexity is the complexity a message reports, 0 when it reports none.
func complexity(s string) int {
	m := complexityNumber.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}
