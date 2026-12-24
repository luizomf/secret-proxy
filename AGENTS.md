# secret-proxy

**Write everything here for the public:** code, docs, commit messages, issues
and PRs name no private host, user, home or tailnet domain or local path
(`just leak-scan`'s list is the arbiter). The public history starts at one
commit made by `just export-public`; what came before stays private, so
explain in the text instead of citing an older issue or commit.

Swaps real API keys into requests (headers, query, path, body and cookies) so
agents and sandboxes only ever hold placeholders. A bug here leaks a key or
breaks every host's egress, so: work on a branch, run `just check`, get a
strong-model review (Fable or Opus), then squash-merge the PR and delete the
branch. Install and setup: [docs/GUIDE.md](docs/GUIDE.md); every test layer:
[docs/testing.md](docs/testing.md).

## Layout

| Path | What it holds |
|---|---|
| `cmd/secret-proxy` | `main`: global flags, usage, one line per command naming the package that runs it |
| `internal/app` | the proxy, its database and mail relays, its token engine, its config and its commands: one package, since they share session, token and lock state (splitting them would export those internals) and one test harness (`helpers_test.go`, a real proxy in front of a fake upstream); `doc.go` says why and maps its files by name prefix |
| `internal/capture` | host capture: the catcher (its own process, under its own user) and the `capture` command, with the Linux (nftables) and macOS (pf) variants; the wire it speaks with the proxy is `capture_wire.go`. Exported beyond what the proxy uses: `NewCatcher`, `Options`, `Catcher` (`Serve`, `Stats`, `Wants`, `WatchProxy`), `Config.Validate`, `Status`, `FetchHosts`, `ProbeSNI`/`ProbeReply`, `EventProxyDown`/`EventProxyUp`, `WriteTokenAt`. They serve app's catcher tests (`capture_test.go`, `peer_darwin_test.go`), which drive a real proxy, so they live in app: capture can't import it |
| `internal/store` | where real values live (Keychain, keychain-acl, systemd-creds, a dir) behind `store.Store` |
| `internal/ca`, `internal/files` | the local CA and its leaf certificates; atomic writes, `~` expansion, file owner |
| `internal/hostname`, `internal/tunnel` | the config's host-name rules; a raw TCP tunnel and its ClientHello peek, shared by the proxy and the catcher |
| `internal/relay` | agent-relay and gpg-relay: commands of their own that never run the proxy; also the relay log and private-socket setup every relay shares, the mail relays included |
| `internal/cli` | what every command's command line shares: flag parsing, comma lists, the usage error main exits 2 for, the sandbox-name rule |
| `deploy/` | rigs against real servers, the Keychain helper, `leak-scan`, `lintgate`, `test-race` and the `side-by-side` it runs on |
| `demo/` | the README's gif and what records it: a throwaway proxy, two fake sites and a thief, in a container with no network |

Imports: cmd → app, capture, relay, cli; app → capture, relay, store, ca,
files, hostname, tunnel, cli; capture → files, hostname, tunnel, cli; relay →
cli; store, ca → files. Nothing imports back up.

## Commands

| Task | Command |
|---|---|
| Before every commit | `just check`: leak-scan, format, vet for every build, lint, `go test -race`, the Linux tests and the rig in Docker (needs Docker; `SKIP_LINUX_TESTS=1`, `SKIP_RIG=1` skip those knowingly) |
| One test | `go test -run TestName ./internal/app` |
| Format | `just fmt` |
| Lint alone | `go run ./deploy/lintgate` |
| README gif, recorded again | `just demo` (needs Docker) |
| Slow rigs (real servers) | `just db-rig`, `just token-rig` |
| Build | `just build` (macOS and Linux, arm64 and amd64, into `dist/`) |

## Working rules

- A package, layer or interface names the difficulty it removes; none that only forwards calls. Interfaces sit at real boundaries, like `store.Store`.
- Test first when the behaviour can be stated before the code (bug fixes, parsers, decisions, protocols), and watch each test fail once. Wiring and spikes get a smoke test. Never test the wording of docs, README, comments or config text; checking their format and links (`TestDocLinks`) is fine.
- Checks are there to help: fix what they report. A suppression is narrow and says why (`//nolint:gosec // G204: our own temp path`); the gate fails one that doesn't.
- Lint debt from before the gate is listed in `deploy/lintgate/baseline.txt`. New code is clean and the list only shrinks: `just lint-baseline` drops what you fixed and never takes in a new issue.
- `README.md` stays short: what it is, the gif, install, the everyday commands, links. The less a reader has to know, the better: a new feature goes in `docs/what-it-covers.md` and its own page.
- No command, test or log prints a real value.
- Text for GitHub (an issue or PR title, body, comment, review, closing comment or squash-merge message) goes out through `just gh-post`, never `gh` directly: it scans and posts only on a clean scan (`just gh-post issue comment 12 -body note.md`; the justfile shows the rest). `just leak-scan-github NUMBER` checks text already posted: GitHub keeps every edit's old text, so a name posted stays readable after a fix.
