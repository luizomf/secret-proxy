package main

import (
	"strings"
	"testing"
)

func iss(path string, line int, linter, text string) issue {
	return issue{Path: path, Line: line, Linter: linter, Text: text}
}

func read(s string) map[key]entry { return parseBaseline(strings.NewReader(s)) }

// An issue the baseline lists passes wherever its line moved; one more of
// the same kind in the same file fails, and so does any other.
func TestCompare(t *testing.T) {
	base := read("# known\na.go\terrcheck\tx not checked\na.go\terrcheck\tx not checked\nb.go\tgosec\tG301\n")
	cur := []issue{
		iss("a.go", 90, "errcheck", "x not checked"),
		iss("a.go", 7, "errcheck", "x not checked"),
		iss("b.go", 3, "gosec", "G301"),
	}
	if fresh, fixed := compare(base, cur); len(fresh) != 0 || fixed != 0 {
		t.Fatalf("baseline issues: fresh %v, fixed %d", fresh, fixed)
	}
	cur = append(cur, iss("a.go", 12, "errcheck", "x not checked"), iss("c.go", 1, "revive", "exported"))
	fresh, _ := compare(base, cur)
	if len(fresh) != 4 { // every a.go one (which is new can't be told) and c.go's
		t.Fatalf("fresh = %v, want a.go's three and c.go's", fresh)
	}
	// A fixed issue is counted, so the baseline can shrink.
	if _, fixed := compare(base, cur[:1]); fixed != 2 {
		t.Errorf("fixed = %d, want 2", fixed)
	}
}

// The file the gate writes reads back as the same baseline, sorted, so a
// rewrite shows only what changed; a complexity keeps its number.
func TestBaselineRoundTrip(t *testing.T) {
	cur := []issue{
		iss("b.go", 1, "gosec", "G301"),
		iss("a.go", 2, "revive", "tab\there"),
		iss("a.go", 9, "gocognit", "cognitive complexity 41 of func `f` is high (> 30)"),
	}
	var b strings.Builder
	writeBaseline(&b, fromIssues(cur))
	got := read(b.String())
	if len(got) != 3 {
		t.Fatalf("read back %d entries, want 3:\n%s", len(got), b.String())
	}
	if fresh, fixed := compare(got, cur); len(fresh) != 0 || fixed != 0 {
		t.Errorf("round trip lost issues: fresh %v fixed %d\n%s", fresh, fixed, b.String())
	}
	if !strings.Contains(b.String(), "complexity 41 ") {
		t.Errorf("complexity number lost:\n%s", b.String())
	}
	if i, j := strings.Index(b.String(), "a.go"), strings.Index(b.String(), "b.go"); i > j {
		t.Errorf("not sorted:\n%s", b.String())
	}
}

// The same issue reported by two build configurations counts once.
func TestMergeDedupes(t *testing.T) {
	a := []issue{iss("x.go", 3, "errcheck", "e")}
	b := []issue{iss("x.go", 3, "errcheck", "e"), iss("y_linux.go", 1, "errcheck", "e")}
	if got := merge(a, b); len(got) != 2 {
		t.Errorf("merge = %v, want 2 issues", got)
	}
}

// A message naming a line still matches once the line moved.
func TestLineNumbersIgnored(t *testing.T) {
	base := read("a.go\tnilerr\terror is not nil (line 64) but it returns nil\n")
	cur := []issue{iss("a.go", 80, "nilerr", "error is not nil (line 70) but it returns nil")}
	if fresh, fixed := compare(base, cur); len(fresh) != 0 || fixed != 0 {
		t.Errorf("fresh %v fixed %d, want none", fresh, fixed)
	}
}

// A listed function may get simpler, never more complex: its baselined
// complexity is a ceiling.
func TestComplexityCeiling(t *testing.T) {
	base := read("a.go\tgocognit\tcognitive complexity 40 of func `f` is high (> 30)\n")
	simpler := []issue{iss("a.go", 3, "gocognit", "cognitive complexity 35 of func `f` is high (> 30)")}
	if fresh, fixed := compare(base, simpler); len(fresh) != 0 || fixed != 0 {
		t.Errorf("simpler: fresh %v fixed %d, want none", fresh, fixed)
	}
	grown := []issue{iss("a.go", 3, "gocognit", "cognitive complexity 41 of func `f` is high (> 30)")}
	if fresh, _ := compare(base, grown); len(fresh) != 1 {
		t.Errorf("grown: fresh %v, want the function that grew", fresh)
	}
	// -write lowers the ceiling to where the function is now.
	var b strings.Builder
	writeBaseline(&b, shrink(base, simpler))
	if !strings.Contains(b.String(), "complexity 35 ") {
		t.Errorf("ceiling not lowered:\n%s", b.String())
	}
}

// -write only shrinks: fixed issues go, and nothing new comes in, not a
// new issue, not one more of a listed kind, not a higher complexity.
func TestShrinkOnly(t *testing.T) {
	base := read("a.go\terrcheck\tx\na.go\terrcheck\tx\nb.go\tgosec\tG301\n" +
		"c.go\tgocognit\tcognitive complexity 40 of func `f` is high (> 30)\n")
	cur := []issue{
		iss("a.go", 1, "errcheck", "x"),                                  // one of two fixed
		iss("b.go", 1, "gosec", "G301"), iss("b.go", 2, "gosec", "G301"), // grew
		iss("c.go", 1, "gocognit", "cognitive complexity 45 of func `f` is high (> 30)"), // grew
		iss("d.go", 1, "revive", "new"), // new
	}
	var b strings.Builder
	writeBaseline(&b, shrink(base, cur))
	want := "# Lint debt from before the gate (deploy/lintgate): it only shrinks.\n" +
		"a.go\terrcheck\tx\nb.go\tgosec\tG301\nc.go\tgocognit\tcognitive complexity 40 of func `f` is high (> 30)\n"
	if b.String() != want {
		t.Errorf("shrink wrote\n%s\nwant\n%s", b.String(), want)
	}
	// -add takes in everything found now, by an explicit choice.
	if got := fromIssues(cur); got[key{"d.go", "revive", "new"}].n != 1 || got[key{"b.go", "gosec", "G301"}].n != 2 {
		t.Errorf("fromIssues = %v", got)
	}
}
