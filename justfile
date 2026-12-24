# secret-proxy tasks. Run `just check` before every commit.

# Recipe arguments reach the shell as "$@", never pasted into its text.
set positional-arguments

state := env_var('HOME') / "Library/Application Support/secret-proxy"
plist := env_var('HOME') / "Library/LaunchAgents/local.secret-proxy.plist"
log := env_var('HOME') / "Library/Logs/secret-proxy.log"
signing := state / "signing"
helper := env_var('HOME') / ".local/bin/secret-proxy-keychain"

# format, vet, lint, and every test (unit + real-client end-to-end)
check:
    go run ./deploy/leak-scan  # private names (list outside the repo; SKIPPED without one, a failure with LEAK_REQUIRE=1)
    go tool -modfile=tools/go.mod golangci-lint fmt --diff ./...  # gofumpt + goimports, every file whatever its build tags (just fmt fixes)
    go vet ./...
    GOOS=linux go vet ./...  # the Linux-only files (capture) compile and vet from a Mac too
    for a in amd64 arm64; do GOOS=linux GOARCH=$a go vet ./... || exit 1; GOOS=darwin GOARCH=$a go vet ./... || exit 1; GOOS=darwin GOARCH=$a go vet -tags capturemac ./... || exit 1; done  # every arch `build` and `build-capture-mac` ship (a change once broke linux/amd64 alone)
    GOOS=darwin go vet -tags capturemac ./...  # macOS capture's gated build
    go run ./deploy/lintgate  # golangci-lint (.golangci.yml) for macOS, Linux and capturemac: no issue past deploy/lintgate/baseline.txt
    ! printf '%s\n' 'a: false' 'b: true' | deploy/side-by-side >/dev/null || { echo "side-by-side lets a failure pass: no test below would count"; exit 1; }
    just check-tests
    if test "$(uname)" = Darwin; then clang -Wall -Wextra -Werror -Wno-deprecated-declarations -fsyntax-only deploy/keychain-helper/secret-proxy-keychain.c; fi
    bash -n deploy/side-by-side && bash -n deploy/test-race && bash -n deploy/export-public && bash -n deploy/keychain-helper/mac-sign && bash -n deploy/capture-rig/rig.sh && bash -n deploy/capture-rig-macos/rig.sh && bash -n deploy/sigv4-rig/rig.sh && bash -n deploy/db-rig/rig.sh && bash -n deploy/db-rig/ldap-mssql.sh && bash -n deploy/mq-rig/rig.sh
    for f in deploy/token-rig/*.sh; do bash -n "$f" || exit 1; done
    sh -n demo/record.sh
    ! grep -rn 'ec_paramgen_curve' deploy internal/app/testdata | grep -v 'ec_param_enc:named_curve' || { echo "an EC key without -pkeyopt ec_param_enc:named_curve: macOS LibreSSL then writes explicit parameters Go refuses"; exit 1; }
    ! grep -rn 'x509 -req' deploy internal/app/testdata | grep -v -- '-sha256' || { echo "a certificate signed without -sha256: macOS LibreSSL then signs EC certs with SHA-1, which Go won't verify"; exit 1; }
    for f in internal/app/testdata/rig/*/*.sh; do sh -n "$f" || exit 1; done
    ! grep -rnIE '(gh[pousr]_|github_pat_|glpat-|xox[bp]-|sk-proj-|sk-ant-[a-z0-9]+-|hf_|npm_|[sr]k_(live|test)_|SG\.|AKIA|[?&]sig=)[A-Za-z0-9%_-]{14,}' cmd deploy docs examples internal | grep -vi proxymanaged || { echo "a made-up key written whole: GitHub's push protection may refuse the push; write it in two pieces (\"ghp_\" + \"...\")"; exit 1; }
    ! grep -n '^bad()' deploy/*/*.sh | grep -v 'return 0; }$' || { echo "a rig's bad() that doesn't end in return 0: 'cond && bad X || ok Y' then counts a pass along with the failure"; exit 1; }
    cd deploy/token-rig/slowrelay && gofmt -l . | (! grep .) && go vet .  # its own module: ./... skips it
    if command -v shellcheck >/dev/null; then shellcheck -S warning deploy/side-by-side deploy/test-race deploy/export-public deploy/keychain-helper/mac-sign deploy/capture-rig/rig.sh deploy/capture-rig-macos/rig.sh deploy/sigv4-rig/rig.sh deploy/db-rig/rig.sh deploy/db-rig/ldap-mssql.sh deploy/mq-rig/rig.sh deploy/token-rig/*.sh internal/app/testdata/rig/*/*.sh demo/record.sh; fi
    go run ./deploy/leak-scan -remind  # SKIPPED again at the end, where it's seen

# The rig (real third-party servers behind the proxy, in Docker) goes beside
# the tests where there are cores for both, after them on a small machine; on
# a Mac those are also every test on Linux, in a container, and
# the gated capture's, one after the other: each fills the cores by itself.
# every test (part of check)
check-tests:
    #!/usr/bin/env bash
    set -euo pipefail
    tests=deploy/test-race
    if test "$(uname)" = Darwin; then
      tests="$tests && just check-linux && go test -tags capturemac -count=1 -run 'Capture|PF|PCB|Natlook|Supervisor|TooMany|OriginalDst|CheckRoot' ./internal/capture ./internal/app"
    fi
    printf '%s\n' "tests: $tests" "rig: just rig" | deploy/side-by-side "$(($(getconf _NPROCESSORS_ONLN) < 8 ? 1 : 2))"

# gofumpt and goimports over the tree, as check wants it
fmt:
    go tool -modfile=tools/go.mod golangci-lint fmt ./...

# It only shrinks: a new issue stays out (to take one in on purpose, run
# `go run ./deploy/lintgate -add` and say why in the commit).
# drop fixed issues from the lint baseline
lint-baseline:
    go run ./deploy/lintgate -write

# The list: $LEAK_DENYLIST, else .leak-denylist at the main checkout's root
# (gitignored), one case-insensitive Go regexp per line. -history also scans
# every commit's message and diff on every ref, and tagged objects; -require fails without a list.
# fail on private names (hosts, users, home domains) in tracked files and unpushed commit messages
leak-scan *args:
    go run ./deploy/leak-scan "$@"

# Through gh, as the account it's logged in as; needs the network, so
# check doesn't run it; the list is required. To post, use gh-post: it
# scans first.
# fail on private names in the open issues and PRs on GitHub (-all: every one; or NUMBER...)
leak-scan-github *args:
    go run ./deploy/leak-scan -require -github "$@"

# One process scans the title, body and passed gh flags (list required)
# and runs gh only on a clean scan, with the body it scanned on gh's
# standard input, so no pipe or unchecked status lets a failed scan post.
# Body from -body FILE (relative to this directory) or standard input
# (the default for create, comment, edit-comment and review); gh's long
# flags after -- when they carry no text (base, head, draft, label,
# assignee, reviewer, milestone, repo, reason, squash, delete-branch,
# match-head-commit, approve...). Examples:
#   just gh-post issue comment 12 -body note.md
#   just gh-post issue edit-comment 4712345678 -body note.md
# (that one is a comment's ID, after #issuecomment- in its URL)
#   just gh-post pr create -title "fix: x" -body pr.md -- --base main
#   just gh-post pr merge 34 -title "fix: x (#34)" -body msg.md -- --squash --delete-branch
# (--delete-branch deletes GitHub's copy; the worktree and local branch stay)
# Nothing posted unless it says "posting"; leak-scan exits 1 on a private
# name, 2 when it couldn't check, 3 when gh failed (go run shows that in
# its "exit status N" line and exits 1 itself).
# post to GitHub only if the scan is clean: issue|pr create|comment|edit|edit-comment|close|reopen, pr review|merge
gh-post *args:
    go run ./deploy/leak-scan -post "$@"

# The hook reads what each push publishes (its commits' authors, messages
# and diffs; for a new branch, the commits no remote ref has; an annotated
# tag's name, tagger and message; a tagged file or folder; the ref names)
# and refuses the push on a private name or when it can't check, list
# required. It builds leak-scan from the main checkout, so every worktree
# of this repo gets the same guard; install it once the list is in place.
# It refuses to replace a hook it didn't write, or to write outside this
# repo's git dir (core.hooksPath).
# install a pre-push hook that refuses a push naming something private
install-hooks:
    #!/usr/bin/env bash
    set -euo pipefail
    common=$(git rev-parse --path-format=absolute --git-common-dir)
    hooks=$(git rev-parse --path-format=absolute --git-path hooks)
    case $hooks in "$common"/*) ;; *) echo "install-hooks: git's hooks folder is outside this repo's git dir (core.hooksPath), shared with other repos: unset it (git config --unset core.hooksPath) or add 'LEAK_REQUIRE=1 go run -C <this checkout> ./deploy/leak-scan -pushed -dir \"\$(git rev-parse --show-toplevel)\"' to that pre-push hook yourself"; exit 1 ;; esac
    hook=$hooks/pre-push
    if test -e "$hook" && ! grep -q 'secret-proxy leak-scan hook' "$hook"; then echo "install-hooks: a pre-push hook is already there (its folder: git rev-parse --git-path hooks): add the leak-scan line from this recipe to it, or move it away and run this again"; exit 1; fi
    mkdir -p "$hooks"
    printf '%s\n' '#!/bin/sh' '# secret-proxy leak-scan hook (just install-hooks): no push publishes something private' \
      'common=$(git rev-parse --path-format=absolute --git-common-dir) && top=$(git rev-parse --show-toplevel) || exit 1' \
      'LEAK_REQUIRE=1 exec go run -C "${common%/*}" ./deploy/leak-scan -pushed -dir "$top"' > "$hook"
    chmod +x "$hook"
    echo "install-hooks: pre-push scans what each push publishes, with the list required"

# Leaves the private repo's history, PR refs and issues behind; needs the
# leak-scan list, and gh logged in (it scans the open issues and PRs
# first); sets no remote (publishing is the owner's step).
# the tree of REF (default origin/main) as one first commit in a new repo at DIR
export-public dir *ref:
    deploy/export-public "$@"

# EXPERIMENTAL macOS host capture: a build whose `capture try|on` may load pf
# rules. Throwaway Macs only (deploy/capture-rig-macos); never `install-mac` it.
# macOS: the capture-enabled build, into dist/
build-capture-mac:
    for arch in arm64 amd64; do \
      CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -tags capturemac -trimpath -ldflags='-s -w' -o dist/secret-proxy-capturemac-darwin-$arch ./cmd/secret-proxy || exit 1; \
    done

# Every test, not only *_linux_test.go: the Mac's own run never takes the
# Linux side of a runtime.GOOS check (a CI Linux job and a stranger's clone
# do). Docker (Desktop on a Mac) runs them as you, not root, so the
# root-refusal test runs too. No Docker: check fails; SKIP_LINUX_TESTS=1
# skips knowingly.
# every test on Linux, in a container (the Linux-only ones included)
check-linux:
    #!/usr/bin/env bash
    set -euo pipefail
    if test "${SKIP_LINUX_TESTS:-}" = 1; then echo "check-linux: SKIPPED (SKIP_LINUX_TESTS=1): the tests did not run on Linux"; exit 0; fi
    test "$(id -u)" != 0 || { echo "check-linux: run it as a user, not root (a root-refusal test would skip)"; exit 1; }
    docker info >/dev/null 2>&1 || { echo "check-linux: Docker isn't answering: start it (Docker Desktop), or run on Linux; SKIP_LINUX_TESTS=1 skips these tests knowingly"; exit 1; }
    # The Go caches live in named volumes, not host folders: Docker Desktop
    # keeps a host file handle open for every cached file it serves through
    # a bind mount, and a day of runs exhausted a Mac's file table.
    img="golang:$(awk '/^go /{print $2}' go.mod)"
    caches=(-v secret-proxy-linux-gocache:/cache/build -v secret-proxy-linux-gomod:/cache/mod)
    docker run --rm "${caches[@]}" "$img" chown "$(id -u):$(id -g)" /cache/build /cache/mod  # new volumes are root's
    out=$(docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOTOOLCHAIN=local \
      -v "$PWD:/src:ro" "${caches[@]}" -w /src "$img" \
      deploy/test-race 2>&1) || { echo "$out"; exit 1; }
    echo "$out"
    # As root, once: another user's connection, for real (peer.go)
    out=$(docker run --rm -e HOME=/tmp -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOTOOLCHAIN=local \
      -v "$PWD:/src:ro" "${caches[@]}" -w /src "$img" \
      sh -c 'useradd --system secret-proxy-capture && go test -count=1 -v -run "^TestPeerUID(Foreign|Catcher)\$" ./internal/app ; s=$?; chown -R '"$(id -u):$(id -g)"' /cache; exit $s' 2>&1) || { echo "$out"; exit 1; }
    for t in Foreign Catcher; do grep -q -- "--- PASS: TestPeerUID$t" <<<"$out" || { echo "$out"; echo "check-linux: the root pass of TestPeerUID$t didn't pass"; exit 1; }; done
    echo "ok  TestPeerUIDForeign, TestPeerUIDCatcher (as root)"

# Docker runs internal/app/testdata/rig's servers (nginx, Tomcat, Flask...) on loopback
# ports for the TestRig tests, then removes them. No Docker: rig fails;
# SKIP_RIG=1 skips knowingly.
# the rig: real third-party servers behind the proxy (internal/app/testdata/rig)
rig:
    #!/usr/bin/env bash
    set -euo pipefail
    if test "${SKIP_RIG:-}" = 1; then echo "rig: SKIPPED (SKIP_RIG=1): the third-party servers did not run"; exit 0; fi
    docker info >/dev/null 2>&1 || { echo "rig: Docker isn't answering: start it; SKIP_RIG=1 skips the rig knowingly"; exit 1; }
    echo "rig: running (a first run pulls and builds images for minutes)"
    # TestRigTOTPGitea waits a minute for codes to change, so it goes beside
    # the others, with a rig of its own; under another name it joins them.
    rig='SECRET_PROXY_RIG=1 go test -count=1 -timeout 20m -v'
    totp='^TestRigTOTPGitea$'
    out=$(printf '%s\n' "rig: $rig -run '^TestRig' -skip '$totp' ./internal/app" "rig-totp: $rig -run '$totp' ./internal/app" | deploy/side-by-side 2>&1) || { echo "$out"; exit 1; }
    if grep -q -- '--- SKIP' <<<"$out"; then echo "$out" | grep -A2 -- '--- SKIP'; echo "rig: a test skipped"; exit 1; fi
    if ! grep -q -- '--- PASS: TestRig' <<<"$out"; then echo "$out"; echo "rig: no rig test ran"; exit 1; fi
    echo "$out" | grep -E '^(--- |ok|PASS)' || true

# Keycloak, Ory Hydra, docker_auth and registry:2 in Docker; a few minutes, so not in check
# oauth, issued_by and rotate end to end against real servers
token-rig:
    deploy/token-rig/rig.sh

# Postgres, MySQL, MariaDB, Redis, MongoDB, OpenLDAP and SQL Server in Docker with real clients in --network none containers; minutes, so not in check
# database relays end to end against real servers
db-rig:
    deploy/db-rig/rig.sh && deploy/db-rig/ldap-mssql.sh

# RabbitMQ, Mosquitto and a two-broker Kafka in Docker with real clients in --network none containers; a few minutes, so not in check
# broker relays (AMQP, MQTT, Kafka) end to end against real servers
mq-rig:
    deploy/mq-rig/rig.sh

# A throwaway proxy, a made-up key and two fake sites in a container with no
# network; the tape's Waits fail the recording when the demo stops working.
# record the README's gif (demo/demo.gif) again, in Docker
demo:
    mkdir -p dist
    img=$(docker build -q -f demo/Dockerfile .) && docker run --rm --network none --add-host api.acme.example:127.0.0.1 --add-host evil.example:127.0.0.1 "$img" > dist/demo.gif
    chmod 644 dist/demo.gif && mv dist/demo.gif demo/demo.gif

# the proxy's own throughput on loopback
bench:
    go test -run '^$' -bench Throughput -benchtime 20x ./internal/app

# On a Mac with a signing identity, the macOS ones are signed with it.
# static binaries for macOS and Linux, arm64 and amd64, into dist/
build:
    for os in darwin linux; do for arch in arm64 amd64; do \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o dist/secret-proxy-$os-$arch ./cmd/secret-proxy || exit 1; \
    done; done
    if test "$(uname)" = Darwin && test -f "{{signing}}/signing.keychain-db"; then \
      for arch in arm64 amd64; do deploy/keychain-helper/mac-sign sign dist/secret-proxy-darwin-$arch local.secret-proxy || exit 1; done; \
    fi

# macOS: binary, CA, LaunchAgent (needs STATE/config.json; see examples/).
# The new binary runs setup, which copies itself to ~/.local/bin and reloads
# the LaunchAgent the way setup always does (waits for launchd, retries).
# With a signing identity on this Mac (`just sign-identity`) build signs the
# binary, so the keychain-acl store's helper answers it; setup's copy keeps
# the signature.
# macOS: test, build (signed when there is an identity), install, reload
install-mac: check build
    test -f "{{state}}/config.json" || { echo "write {{state}}/config.json first (see examples/config.json)"; exit 1; }
    test -f "{{signing}}/signing.keychain-db" || echo "no signing identity: binary left ad-hoc signed (fine for every store but keychain-acl)"
    : | dist/secret-proxy-darwin-$(uname -m | sed 's/x86_64/amd64/') setup
    sleep 1 && tail -n 2 "{{log}}"

# macOS: stop now and at login (start again with install-mac)
uninstall-mac:
    launchctl bootout gui/$(id -u)/local.secret-proxy || true
    rm -f "{{plist}}"

# macOS, keychain-acl store: mint this Mac's own code-signing identity (once)
sign-identity:
    deploy/keychain-helper/mac-sign identity

# It is meant to be installed once: FORCE=1 replaces it, and the new build
# can't read the old one's items (the Keychain ties them to its exact
# build). Move the values out first: docs/install.md, "Rebuilding the helper".
# macOS, keychain-acl store: build, sign and install the Keychain helper, unless one is there
helper-install: sign-identity
    deploy/keychain-helper/mac-sign helper "{{helper}}"

# Uses a throwaway Keychain item and raises no dialog (DIALOG=1 adds the
# `security -w` probe, which does).
# macOS, GUI session: prove the installed helper answers only a signed caller
helper-selftest:
    deploy/keychain-helper/mac-sign selftest "{{helper}}"
