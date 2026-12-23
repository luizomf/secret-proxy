# secret-proxy, step by step

Copy-and-paste guide for macOS and Linux. No prior knowledge needed. For what
else it handles, see [What it covers](what-it-covers.md); for the security
details, [How it works](how-it-works.md) and [Limits](limits.md).

**Why:** AI coding agents run shell commands, and shells carry keys. One
`env`, `cat .env` or verbose test run puts a real key into a transcript, which
may sit on disk and at the model provider, and then the only fix is rotating
the key. With secret-proxy, `echo $TAVILY_API_KEY` prints something like
`tvly-dev-proxymanagedTAVILYAPIKEY…`: nothing worth rotating, and the tools
still work. It's one static Go binary: no account, no cloud service.

> **The idea in one line:** your terminal only ever sees a fake key (the
> _placeholder_). The proxy swaps in the real key when the request leaves for
> the right website, and only then.

Three pieces, each in its own place:

| Piece                | Where it lives                                      | What it holds                                  |
| -------------------- | --------------------------------------------------- | ---------------------------------------------- |
| The real key         | macOS Keychain; on Linux, encrypted files (systemd 256+) or plain files, mode 600 | The secret itself |
| The config           | `config.json` in the state folder (below)           | Name, placeholder, allowed hosts, header       |
| Your shell           | `~/.zshrc` or `~/.bashrc`                           | Only the placeholder, via `secret-proxy env`   |

State folder:

- **macOS:** `~/Library/Application Support/secret-proxy/`
- **Linux:** `~/.local/state/secret-proxy/` (or `$XDG_STATE_HOME/secret-proxy/`)

Commands below use `$STATE` for it. Set it once per terminal:

macOS:

```sh
STATE="$HOME/Library/Application Support/secret-proxy"
```

Linux:

```sh
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/secret-proxy"
```

---

## 1. Install

You need [Go](https://go.dev/dl/) to build it: any 1.21+, your distro's
`golang` package included (apt's from Debian 13 or Ubuntu 24.04), since
`GOTOOLCHAIN=auto` fetches Go 1.27 when yours is older. Nothing else: it uses Go's standard library, plus
`golang.org/x/crypto`, `filippo.io/edwards25519` (MariaDB's ed25519
login) and two pure-Go decoders for compressed answers,
`klauspost/compress` (zstd) and `andybalholm/brotli`, which `go build`
fetches.

```sh
git clone https://github.com/luizomf/secret-proxy && cd secret-proxy
GOTOOLCHAIN=auto CGO_ENABLED=0 go build -o secret-proxy ./cmd/secret-proxy
./secret-proxy setup --dry-run
./secret-proxy setup
```

`--dry-run` only shows what `setup` would do. The binary is static
(`CGO_ENABLED=0`), so it also runs in a sandbox's container.

`setup` creates the state folder and an empty config, the proxy's
certificate, copies the binary to `~/.local/bin`, and starts the proxy in the
background at every login (a LaunchAgent on macOS, a systemd user unit on
Linux). Run it again any time: it skips what's already done.

**Linux:** the store defaults to `systemd-creds`, which needs systemd 256+
(tested on 259; `systemctl --version` tells). Each key is a file in
`~/.config/secret-proxy/creds`, encrypted for your user; the proxy decrypts
it when a request needs it. On older systems (Ubuntu 24.04 has 255) setup
picks the plain-file store below by itself and says so. For something
simpler and weaker on a newer one:

```sh
./secret-proxy setup -store dir:~/.config/secret-proxy/secrets
```

That keeps each key as a plain file (mode 600), unencrypted on disk.

**No systemd at all** (a container, WSL without systemd)? Use that `dir:`
store too; setup then says there's no background service, and you start
the proxy yourself: `~/.local/bin/secret-proxy serve &`, then run setup again
([Install](install.md#install), "Without systemd").

At the end `setup` asks to add this line to the **end** of `~/.zshrc` (or
`~/.bashrc`), plus a `PATH` line if `~/.local/bin` isn't on your `PATH` yet:

```sh
eval "$(secret-proxy env)"
```

Answer `y` (the default is no), then **delete** the old lines that export your real keys (for
example `export EXAMPLE_API_KEY=...` or a `security find-generic-password`
call). Otherwise the real key comes right back; `secret-proxy doctor` spots
it. Open a new terminal.

No terminal (an agent, a script)? `setup -rc` appends the lines without
asking, once the proxy answers.

**Developers on macOS:** `just install-mac` does the same from a checkout
with [just](https://github.com/casey/just) installed. It runs the tests,
builds, installs and loads the same LaunchAgent; it wants
`$STATE/config.json` written first (`{"secrets": []}` is enough).

### Try it with a made-up key

httpbin.org accepts any `Bearer` token and echoes it back. (With a real key,
let `add` ask for the value: a key typed in a command stays in your shell's
history.)

```sh
printf '%s' 'not-a-real-key-1234567890' | secret-proxy add -host httpbin.org -check https://httpbin.org/bearer DEMO_KEY
eval "$(secret-proxy env)"
echo $DEMO_KEY
secret-proxy check DEMO_KEY
curl -s -H "Authorization: Bearer $DEMO_KEY" https://httpbin.org/bearer
```

They print, in short:

```text
Added DEMO_KEY.
  placeholder: proxymanageddemokey000000
proxymanageddemokey000000
DEMO_KEY: 200 OK, the proxy swapped the real value in on the way out (access log: swapped DEMO_KEY)
{
  "authenticated": true,
  "token": "proxymanageddemokey000000"
}
```

Opening a new terminal does the same as the `eval` line. httpbin received
the real key; the echo came back with the placeholder, because responses
are scrubbed on the way back. `secret-proxy log -n 5` shows each request's
verdict (`swapped DEMO_KEY`). `secret-proxy remove -delete-value DEMO_KEY`
cleans up.

---

## 2. Add a new key

Example: an API at `api.example.com` that takes the key in the `Authorization`
header (`Bearer <key>`). The API's docs tell you the host and the header.

**Step 1: add it.** One command asks what it needs; the key itself is never
shown:

```console
$ secret-proxy add EXAMPLE_API_KEY
Adding EXAMPLE_API_KEY. The API's docs say where the key goes.
Host(s) it may be sent to, comma-separated (like api.example.com): api.example.com
Header that carries it [Authorization]:
Check URL, a cheap GET that needs the key (Enter to skip): https://api.example.com/v1/me
EXAMPLE_API_KEY value (not shown):
The key starts with what looks like a vendor tag (the part up to its first - or _). If every key from this provider starts with the same tag, keeping it in the placeholder helps tools that check the format. Keep it? [y/N]
Added EXAMPLE_API_KEY.
  value:       stored (keychain)
  placeholder: proxymanagedEXAMPLEAPIKEY00000000000
  ...
```

- **Hosts:** the only places the real key may go. Host names only
  (`api.example.com`, `*.example.com`, `api.example.com:8443`), not URLs.
- **Header:** where the key travels (`Authorization`, `X-Api-Key`, ...).
- **Check URL:** optional; lets `secret-proxy check` test the whole chain.
- **Placeholder:** made for you, as long as the key. A known vendor tag
  (`hf_`, `ghp_`, `sk-proj-`, ...) stays at its start, after a yes, so tools
  that check the format accept it. Any other start is only offered (default
  no), described but not shown: it could be part of the random key. Nothing
  else of the key goes in it.

It stores the key, adds the entry to `$STATE/config.json` (the others stay as
they were) and prints what's left to do. The proxy reloads the config by
itself within 2 seconds.

In a script, give the answers as flags and the key on stdin, straight from
the clipboard (macOS `pbpaste`; Linux `wl-paste` or `xclip -o`), so it never
sits in a file:

```sh
pbpaste | secret-proxy add -host api.example.com -header X-Api-Key EXAMPLE_API_KEY
```

`secret-proxy add -h` lists the flags. If the store already holds a value
under that name, `add` stops and asks (or wants `-replace`).

**Step 2: open a new terminal and test.**

```sh
echo $EXAMPLE_API_KEY
secret-proxy check EXAMPLE_API_KEY
secret-proxy doctor
```

The first shows the placeholder, `check` answers 200 when the whole chain
works, and `doctor` looks at everything at once: no ❌ means ready.

A new host changes the proxy's certificate, so programs that were already
running need a restart to reach it, even those that never use the new key:
`secret-proxy doctor` lists them.

**By hand instead:** store the key with `secret-proxy set EXAMPLE_API_KEY`
_after_ adding a block like this to `"secrets"` in `$STATE/config.json`:

```json
{
  "name": "EXAMPLE_API_KEY",
  "placeholder": "ex-proxymanaged-00000000000000000000",
  "hosts": ["api.example.com"],
  "headers": ["Authorization"],
  "check_url": "https://api.example.com/v1/me"
}
```

The placeholder can be any fake value of 16+ characters; the same prefix and
length as the real key helps tools that check the format.

**More than API keys.** AWS-style signing keys (S3, R2, MinIO, Bedrock)
fit too: `secret-proxy add -sigv4` ([AWS SigV4](sigv4.md)), and so do the
private keys of a GitHub App, APNs or App Store Connect, which sign JWTs
([Self-signed JWTs](tokens.md#self-signed-jwts-github-apps-apns-app-store-connect)),
a key you set as a GitHub Actions secret (`gh secret set`,
[GitHub secrets](tokens.md#github-secrets-sealed-boxes)), an HTTP Digest
password (`secret-proxy add -digest USER`, [HTTP Digest](config.md#http-digest)),
and a key an API creates and shows once
([`issued_by` with `store`](tokens.md#tokens-oauth-token-exchange-rotation)).
Database passwords (Postgres, MySQL and MariaDB, Redis, MongoDB, LDAP
bind DNs, SQL Server logins) get a
[database relay](databases.md); SSH keys, GPG keys and mail accounts get
[relays for sandboxes](relays.md). What fits no proxy (a Wi-Fi password, a
key for local crypto): keep it in the OS store and have your script read
it from there (macOS: `security add-generic-password -a "$USER" -s NAME
-U -w` asks for the value).

---

## 3. Change (rotate) a key

Got a new value from the provider? Store it over the old one:

```sh
secret-proxy set EXAMPLE_API_KEY
secret-proxy check EXAMPLE_API_KEY
```

Values are cached for 60 seconds, so give it up to a minute.

`check` answering `401` means the stored value is wrong or already revoked:
run `set` again with the right one.

Nothing else changes: same placeholder, same shells.

## 4. Remove a key

```sh
secret-proxy remove EXAMPLE_API_KEY
```

It takes the key out of the config (the others stay as they were), then asks
whether to delete the stored value too (default no; `-delete-value` says yes
in a script). Then:

- **Revoke it at the provider** if it's no longer needed. Removing it here
  doesn't make the key invalid.

---

## 5. Everyday commands

| I want to...                  | macOS                                                          | Linux                                      |
| ----------------------------- | -------------------------------------------------------------- | ------------------------------------------ |
| Is everything OK?             | `secret-proxy doctor`                                          | same                                       |
| Which keys do I have?         | `secret-proxy list` (never shows values)                       | same                                       |
| Is it running?                | `launchctl list \| grep secret-proxy` (a number = running)     | `systemctl --user status secret-proxy`     |
| Test a key                    | `secret-proxy check NAME`                                      | same                                       |
| Restart it                    | `launchctl kickstart -k gui/$(id -u)/local.secret-proxy`       | `systemctl --user restart secret-proxy`    |
| Stop it (until next login)    | `launchctl bootout gui/$(id -u)/local.secret-proxy`            | `systemctl --user stop secret-proxy`       |
| Start it again                | `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.secret-proxy.plist` | `systemctl --user start secret-proxy` |
| See what it did               | `tail -F ~/Library/Logs/secret-proxy.log`                      | `journalctl --user -u secret-proxy -f`     |
| Every connection, with verdicts | `secret-proxy log` (`-verdict blocked`, `-sandbox NAME`, `-since 6h`) | same                            |
| Watch connections live        | `secret-proxy log -f` (Ctrl+C stops it)                        | same                                       |
| What did a sandbox do today?  | `secret-proxy log -summary -sandbox NAME`                      | same                                       |
| Run one command without it    | `env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy CMD` | same                                  |
| Run one command with it       | `secret-proxy run CMD`                                         | same                                       |
| Update after `git pull`       | `GOTOOLCHAIN=auto CGO_ENABLED=0 go build -o secret-proxy ./cmd/secret-proxy && ./secret-proxy setup` | same                                       |

The log shows one line per use (`inject`) or refusal (`refuse`), never a value,
at most 30 a minute of each per client (then a count of the rest).

## 6. Something's wrong

**Start with `secret-proxy doctor`.** It checks the proxy, your shell and
every key, one line each, and every ❌ line ends with the command that fixes
it. Fix the first ❌, run it again. It never prints a key, so an AI agent can
run it on its own. It does name your keys and hosts: read it over before you
post it in public. Storing or
replacing a key (`secret-proxy set`) is for its owner: an agent stops there
and asks its human. `secret-proxy help` carries the same steps.

Every answer the proxy makes itself has a `Proxy-Status` header
([RFC 9209](https://www.rfc-editor.org/rfc/rfc9209)) naming what failed, and
a body that says why. None of them ever contains a real value.

| Symptom                                    | Likely cause and fix                                                                                     |
| ------------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| Every site fails at once ("connection refused") | The proxy is down. `doctor` shows the restart command. The proxy itself has no network needs, so it comes up fast. |
| `401` from the API                         | Run `secret-proxy check NAME`. `401` there too = the stored value is wrong or revoked: `secret-proxy set NAME`. `200` there = the tool sends the key somewhere the binding doesn't declare (a JSON body: add it with `add -json`, see [Where a secret goes](config.md#where-a-secret-goes)) or ignores `HTTPS_PROXY`. **Don't print the real key to debug.** |
| `403` from the proxy (body starts `secret-proxy: refused`) | The placeholder went somewhere it's not allowed: the URL outside a declared `query` or `path` (a key in the URL lands here, not as a `401`), another header or cookie, plain `http://`, or a host bound only to a different key. The body and `secret-proxy log -n 5` say which. |
| `503` from the proxy                       | It couldn't read the real key: not stored yet (`secret-proxy set NAME`), the macOS Keychain is locked, the `keychain-acl` helper refused an unsigned proxy (`just install-mac`), (Linux) the key's file can't be decrypted, or a token renewal failed: the body and `doctor` say which. |
| `502` or `504` with `Proxy-Status`         | The proxy couldn't reach the host: `dns_error`, `connection_refused`, `tls_certificate_error`... In a sandbox, an internal address reads as a name that doesn't resolve; `secret-proxy log -sandbox NAME`, on the host, says which. |
| Certificate error on a newly added host (Node: `permitted subtree violation`) | Restart that program: it still has the old certificate. `doctor` lists every program that started before the last one was issued. |
| `set` says "that name is not in ..."       | The proxy doesn't know that key yet: `secret-proxy add NAME`. An AWS SigV4 key: `secret-proxy add -sigv4` ([AWS SigV4](sigv4.md)). A database or broker password: a `database` binding, then `set` ([Databases](databases.md), [Message brokers](brokers.md)). SSH, GPG and mail: a relay ([Relays](relays.md)). Anything else outside HTTP: section 2, last paragraph. |
| `echo $NAME` shows the real key            | Something in your shell startup still exports it. `doctor` names the variables; find them with `grep -Hn NAME ~/.zshrc ~/.bashrc ~/.profile \| cut -d: -f1,2` (file and line number only, so the key stays off your screen) |

## 7. Show it to someone

[demo.sh](demo.sh) types and runs three commands, about 30 seconds in all:
`echo $NAME` (the placeholder), a real request with `curl`, and
`secret-proxy doctor`. Record it with asciinema (or any screen recorder):

```sh
asciinema rec -c 'docs/demo.sh EXAMPLE_API_KEY https://api.example.com/v1/me' demo.cast
```

It refuses to start unless `$EXAMPLE_API_KEY` holds the placeholder, so a
recording can't show the real key.

## 8. Run an agent in a container (Linux)

Give the container no network and one socket of its own (details and the
security notes: [Sandboxes](sandbox.md)). Add to `$STATE/config.json`:

```json
"sandboxes": [
  { "name": "site-bot", "allow": ["api.anthropic.com", "registry.npmjs.org"], "secrets": ["GH_TOKEN"] }
]
```

Within 2 seconds the proxy opens
`$STATE/sandboxes/site-bot/proxy.sock`. Then:

```sh
secret-proxy env -sandbox site-bot > site-bot.env
docker run --rm -it --network none \
  -v "$STATE/sandboxes/site-bot:/run/secret-proxy:ro" \
  -v "$HOME/.local/bin/secret-proxy:/usr/local/bin/secret-proxy:ro" \
  --env-file site-bot.env --entrypoint secret-proxy IMAGE bridge bash
```

Inside, `curl https://registry.npmjs.org/-/ping` works and
`curl https://example.com` gets `403` (not on the allowlist); a host it
may not reach for another reason (an internal address, a name that
doesn't resolve) gets `502`, and a `Proxy-Status` header saying what
failed (`curl -v` shows it). On the host,
`secret-proxy log -sandbox site-bot` shows both, and
`secret-proxy log -verdict blocked` is where to look when a tool inside
fails: add what it needs to `allow`, and nothing more.
`secret-proxy log -hints -sandbox site-bot` lists each refusal with the
entry that would have let it through: `allow` for a host not on the
allowlist, `internal` for one that resolved to an internal address,
`raw` for a protocol that isn't TLS off port 443 (an SNI problem gets
`-`).
It changes nothing: read each one, and paste only what the tool really
needs.

Rather than listing every host, start from a profile and subtract:
`"profile": "open"` (any public host on 443 and 80) with
`"deny": ["@blocklist.txt"]`, a file of one host per line next to
`config.json` (replace it with `mv`, not by writing over it); or `"profile": "closed"` (only the hosts of the secrets it
was granted) plus what it needs in `allow`. A deny wins over everything,
and `secret-proxy doctor` prints what each sandbox may reach
([Egress policy](sandbox.md#egress-policy)).

A key only the container needs (a token scoped to one repo, say): add it
with `secret-proxy add -sandbox-only -host github.com,api.github.com
SITE_GH_TOKEN` and grant it as `"GH_TOKEN=SITE_GH_TOKEN"`. Host shells
don't get it, and the host's own `gh` and `git` reach GitHub untouched
(the proxy doesn't decrypt them on its account).

## 9. Uninstall

With host capture on, turn it off first: `sudo secret-proxy capture off`
([Host capture](capture.md)). Then stop the proxy:

macOS (or `just uninstall-mac`):

```sh
launchctl bootout gui/$(id -u)/local.secret-proxy
rm ~/Library/LaunchAgents/local.secret-proxy.plist
```

Linux:

```sh
systemctl --user disable --now secret-proxy
rm ~/.config/systemd/user/secret-proxy.service && systemctl --user daemon-reload
```

At the end of `~/.zshrc` or `~/.bashrc`, remove what `setup` added: a comment
that starts with `# secret-proxy`, the `eval` line that ends in `env)"`, and
the `PATH` line for `~/.local/bin` if you don't want it (erasing everything?
Remove that one last: the steps below run `secret-proxy`). Put your old key
exports back and open a new terminal: the open ones, and a running tmux, still
send everything to the stopped proxy ("connection refused"). Nothing was
added to the system's trust store, so that's the whole undo. The stored
values and the state stay, so a new `setup` picks up where you left off.

**To erase everything.** This deletes the only copy of each key on this
machine: keep or reissue any key you still use first. On macOS, the
`keychain` store's item for a key is the very item an old
`security find-generic-password -s NAME -w` export reads, so deleting it
breaks that export too.

1. Values the config still names: `secret-proxy list`, then
   `secret-proxy remove -delete-value NAME` for each.
2. Values left behind with no config entry (a key removed earlier without
   `-delete-value`; `secret-proxy log -since 30d` shows the names used in
   the last 30 days, as far back as the size-capped access log goes):
   - macOS, `keychain` store: `security delete-generic-password -a "$USER" -s NAME`
   - macOS, `keychain-acl` store: `security delete-generic-password -a "$USER" -s secret-proxy:NAME`
   - Linux: delete the store's folder itself. See which one first:
     `grep '"store"' ~/.local/state/secret-proxy/config.json`.
     `systemd-creds` keeps keys in `~/.config/secret-proxy/creds`; a
     `dir:PATH` store keeps them in that PATH, wherever it is. Inside
     `~/.config/secret-proxy`, step 3 deletes it for you.
3. Delete the state, the config folder, the binary and the log:

macOS:

```sh
rm -rf ~/Library/Application\ Support/secret-proxy ~/.config/secret-proxy ~/.local/bin/secret-proxy ~/Library/Logs/secret-proxy.log
```

Linux (state under `$XDG_STATE_HOME` instead, if you set it):

```sh
rm -rf ~/.local/state/secret-proxy ~/.config/secret-proxy ~/.local/bin/secret-proxy
```
