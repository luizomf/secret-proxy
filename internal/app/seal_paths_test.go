package app

import (
	"strings"
	"testing"
)

// TestSealGitHubPaths: every secret store `gh secret set` writes to
// (cli/cli pkg/cmd/secret/set/http.go) shares GitHub's sealed-box API, so
// one seal URL shape covers each: repository Actions, Dependabot and
// Codespaces secrets, an environment's, an organization's, a user's
// Codespaces secrets, and GitHub Enterprise Server's /api/v3.
func TestSealGitHubPaths(t *testing.T) {
	for _, u := range []string{
		"https://api.github.com/repos/o/r/actions/secrets/*",
		"https://api.github.com/repos/o/r/dependabot/secrets/*",
		"https://api.github.com/repos/o/r/codespaces/secrets/*",
		"https://api.github.com/repos/o/r/environments/prod/secrets/*",
		"https://api.github.com/orgs/o/actions/secrets/*",
		"https://api.github.com/orgs/o/dependabot/secrets/*",
		"https://api.github.com/user/codespaces/secrets/*",
		"https://ghe.example.com/api/v3/repos/o/r/actions/secrets/*",
	} {
		s := Secret{Name: "NPM_TOKEN", Placeholder: phNPM, Seal: []string{u}}
		if err := s.validateSeal(); err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		hp, tmpl, _ := tokenURL(u, true)
		host, port, _ := strings.Cut(hp, ":")
		dir := strings.TrimSuffix(tmpl, "*")
		if exact, _ := s.sealMatch(host, port, dir+"NPM_TOKEN", false); !exact {
			t.Errorf("%s: the PUT of NPM_TOKEN doesn't match", u)
		}
		if exact, _ := s.sealMatch(host, port, strings.TrimSuffix(dir, "/"), true); !exact {
			t.Errorf("%s: its public-key doesn't match", u)
		}
	}
}
