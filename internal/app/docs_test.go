package app

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// No comment in a shell block a reader may paste: zsh, the macOS default,
// takes # as a word on an interactive line, so the comment becomes
// arguments, an apostrophe in it opens a quote, and one after && breaks the
// chain that would stop at a failed step.
func TestDocShellBlocksPasteIntoZsh(t *testing.T) {
	t.Chdir("../..")
	pages, _ := filepath.Glob("*.md")
	more, _ := filepath.Glob("docs/*.md")
	fence := regexp.MustCompile("^\\s*```(\\w*)")
	comment := regexp.MustCompile(`(^|\s)#(\s|$)`)
	blocks := 0
	for _, page := range append(pages, more...) {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		in, shell := false, false
		for n, line := range strings.Split(string(b), "\n") {
			if m := fence.FindStringSubmatch(line); m != nil {
				in = !in
				shell = in && slices.Contains([]string{"sh", "bash", "zsh", "shell", "console"}, m[1])
				if shell {
					blocks++
				}
				continue
			}
			if shell && comment.MatchString(line) {
				t.Errorf("%s:%d: a comment in a shell block: say it in the text around it", page, n+1)
			}
		}
	}
	if blocks < 20 {
		t.Errorf("read %d shell blocks: the pages or the fence pattern moved", blocks)
	}
}

// Every relative link in the Markdown docs reaches a file, and every
// #anchor a heading there (GitHub's slugs); every docs/*.md page the
// binary's messages name exists. Pages move; links shouldn't break.
func TestDocLinks(t *testing.T) {
	t.Chdir("../..") // the repo root: pages and paths read from there
	pages, _ := filepath.Glob("*.md")
	more, _ := filepath.Glob("docs/*.md")
	pages = append(pages, more...)
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	for _, page := range pages {
		for n, line := range mdLines(t, page) {
			for _, m := range link.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if regexp.MustCompile(`^[a-z]+:`).MatchString(target) {
					continue
				}
				path, frag, _ := strings.Cut(target, "#")
				file := page
				if path != "" {
					file = filepath.Join(filepath.Dir(page), path)
				}
				if _, err := os.Stat(file); err != nil {
					t.Errorf("%s:%d: %s: no such file", page, n+1, target)
					continue
				}
				if frag != "" && strings.HasSuffix(file, ".md") && !mdAnchors(t, file)[frag] {
					t.Errorf("%s:%d: %s: no such heading", page, n+1, target)
				}
			}
		}
	}
	src, _ := filepath.Glob("cmd/*/*.go")
	more, _ = filepath.Glob("internal/*/*.go")
	src = append(src, more...)
	named := regexp.MustCompile(`docs/[A-Za-z-]+\.md`)
	for _, f := range src {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range named.FindAllString(string(b), -1) {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s names %s: no such page", f, p)
			}
		}
	}
}

// mdLines is a page's lines with fenced code blocks blanked out.
func mdLines(t *testing.T, page string) []string {
	t.Helper()
	b, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	fence := false
	for i, l := range lines {
		if strings.HasPrefix(l, "```") {
			fence = !fence
			lines[i] = ""
		} else if fence {
			lines[i] = ""
		}
	}
	return lines
}

// mdAnchors is the set of anchors GitHub gives a page's headings.
func mdAnchors(t *testing.T, page string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	seen := map[string]int{}
	drop := regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
	for _, l := range mdLines(t, page) {
		h := strings.TrimLeft(l, "#")
		if h == l || !strings.HasPrefix(h, " ") {
			continue
		}
		s := strings.ReplaceAll(drop.ReplaceAllString(strings.ToLower(strings.TrimSpace(h)), ""), " ", "-")
		if n, ok := seen[s]; ok {
			seen[s] = n + 1
			s += "-" + strconv.Itoa(n+1)
		} else {
			seen[s] = 0
		}
		out[s] = true
	}
	return out
}
