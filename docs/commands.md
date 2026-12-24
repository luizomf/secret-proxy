# Commands and everyday use

Part of the [secret-proxy docs](README.md).

## Commands

| Command                   | Does                                                                                         |
| ------------------------- | -------------------------------------------------------------------------------------------- |
| `secret-proxy setup`      | First run ([Install](install.md#install)). `--dry-run` shows the plan; `-rc` appends the shell lines without asking, once the proxy answers (no terminal: an agent, a script); `-service` for a non-default state            |
| `secret-proxy doctor`     | One line per check: config, CA, service, proxy, this shell, each secret (stored, placeholder in the shell, `check_url`), no real value anywhere in the environment, and none in git's credential helpers for a bound host (`git credential fill`, never prompting). Each ❌ ends with its fix; exit 1 if any. A ⚠️ (programs holding an older CA, a sandbox-only secret no sandbox lists, a service unit whose stop timeout is too short, a `python3` on LibreSSL first on `PATH`, a shell that holds none of `env`'s exports, no proxy variable naming the proxy, placeholder or CA bundle, as a CI job that skips it on purpose: doctor then ends "No failures; this shell skips the proxy", not "All good.") doesn't fail it. Any spelling of a loopback or unspecified host on the proxy's port (`127.1`, `0`, `[::1]`, `*.localhost`) names the proxy, and so do this machine's addresses and host name when it listens on every interface, and a placeholder counts inside a Basic header's base64 too |
| `secret-proxy list`       | Names, hosts, where each goes, whether a value is stored, last swap from the access logs, and who may use it (`host`, sandbox names) |
| `secret-proxy remove NAME`| Takes NAME out of the config (atomically), offers to delete its value (default no; `-delete-value` in scripts), reminds you to revoke the key |
| `secret-proxy serve`      | Runs the proxy (launchd or systemd runs this; [without systemd](install.md#install), you do)           |
| `secret-proxy init`       | Creates the state dir, CA and `bundle.pem`, and prints their paths                           |
| `secret-proxy add NAME`   | Adds a secret: asks for its hosts, header and optional `check_url` (or takes `-host`, `-header`, `-check` flags; `-host-literal` for a host `-host` takes for a pasted key, like R2's account-id host or a dotless LAN name like `gitea`: taken as given, whatever its shape (sandboxes can read bound hosts, in the CA's name constraints, so one that still looks like a key gets a loud warning); `-query`, `-path`, `-json`, `-form`, `-cookie` put it [elsewhere](config.md#where-a-secret-goes), with no default header; `-sigv4` adds an AWS key pair; `-totp` a [TOTP seed](tokens.md#totp-codes-2fa-logins); `-azure`, `-oci`, `-hmac-*` and `-ntlm` a [signing secret](signers.md#adding-one-and-checking-it)), reads the value like `set`, stores it, generates the placeholder and writes the config (atomically, mode 600). Prints the next steps. `add -h` for flags |
| `secret-proxy set NAME`   | Reads the value without echo (or from stdin) and stores it. Never takes it as an argument. For a NAME already in the config; a new one goes through `add`. The running proxy uses it within a minute (values are cached 60 s). On macOS with a Keychain store, `set` and `add` hand the value to the running proxy, which stores it ([over SSH too](install.md#storing-over-ssh-on-a-mac)) and uses it at once |
| `secret-proxy migrate-store NEW` | Copies every value to another store, reads each back and switches the config to it (live within 2 seconds); deletes nothing. `-drop OLD` then deletes an old copy only when the config's store hands back the same value ([keychain-acl](install.md#a-keychain-that-doesnt-print-keychain-acl)) |
| `secret-proxy check NAME` | One request to `check_url` through the running proxy (a sandbox-only secret: through a sandbox's socket). Prints the status (and a gRPC answer's `grpc-status`), whether the proxy swapped the value in, the proxy's reason when it answered itself, and a warning when `check_url` answers 2xx without any key. A SigV4 pair's probe is signed with its placeholders; either name checks the pair. `check_method`, `check_body` and `check_content_type` ([config](config.md#config)) shape the request. A `totp` secret without `check_url`: checks the stored seed and, on a terminal, compares it with your authenticator app's code. A signing secret's request is signed, or logged in, with the placeholder as its client would |
| `secret-proxy env`        | Prints the `export` lines that opt a shell in: `eval "$(secret-proxy env)"`                  |
| `secret-proxy run CMD…`   | Runs `CMD` opted in                                                                          |
| `secret-proxy env -sandbox NAME` | A docker `--env-file` for a sandbox's container, with comments saying what to mount   |
| `secret-proxy log`        | The access log's last lines; `-verdict`, `-sandbox`, `-since`, `-n`, `-json`; `-f` follows it, `-summary` sums it up per sandbox, `-hints` suggests `allow`, `internal` and `raw` entries ([Logs](logs.md#logs)) |
| `sudo secret-proxy capture try\|confirm\|on\|off` | Linux: [host capture](capture.md#host-capture-linux), every program of your user through the proxy with no `HTTPS_PROXY`; `capture status` needs no sudo. macOS: [experimental](capture.md#host-capture-on-macos-experimental-off-in-the-default-build), off in the default build |
| `secret-proxy bridge`     | Inside a sandbox: serves its mounted socket on `127.0.0.1:3128`                              |
| `secret-proxy watch`      | A live screen of the access log, to leave open: program, host, key name, outcome, timing; `-sandbox`, `-verdict`, `-since` ([Watch](logs.md#watch)) |
| `secret-proxy agent-relay` | For a sandbox: a filtered ssh-agent socket (list keys, sign logins) in front of a dedicated agent; one log line per signature ([SSH](relays.md#ssh-from-a-sandbox)) |
| `secret-proxy gpg-relay` | For a sandbox: a filtered gpg-agent socket (sign and decrypt with granted keys only) in front of a dedicated agent; one log line per use ([GPG](relays.md#gpg-from-a-sandbox)) |
| `secret-proxy smtp-relay` | For a sandbox: an SMTP socket that sends as its granted mail accounts, signing in for it; one log line per message ([Mail](relays.md#mail-from-a-sandbox)) |
| `secret-proxy imap-relay`, `pop3-relay` | For a sandbox: an IMAP or POP3 socket that reads its granted mailboxes, signing in for it; one log line per login ([Reading mail](relays.md#reading-mail-from-a-sandbox)) |
| `secret-proxy help`       | Commands, what to do on a 401/403, and what doesn't fit the proxy                            |

There is deliberately no command that prints a value. `doctor` compares the
stored values with the environment inside the process and prints variable
names only. Errors never quote an argument that could be a key.

## Opting a process in

`secret-proxy env` sets these variables:

| Variable                              | For                                                                   |
| ------------------------------------- | --------------------------------------------------------------------- |
| `HTTPS_PROXY`, `HTTP_PROXY` (and lowercase) | All of them. curl reads only lowercase `http_proxy`             |
| `NO_PROXY`, `no_proxy`                | Hosts reached directly                                                |
| `SSL_CERT_FILE`                       | OpenSSL, Python `ssl` (not on macOS's own `/usr/bin/python3`: [limits](limits.md#limits)), httpx, uv, Go 1.27+ (`gh`, also on macOS) |
| `REQUESTS_CA_BUNDLE`                  | Python requests                                                       |
| `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`    | curl, git                                                             |
| `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1` | Node: adds `bundle.pem` to its own roots; `fetch` honors `HTTPS_PROXY` (22.21+ and 24+) |
| `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`    | grpcio, the gRPC of Python (the Google Cloud client libraries), Ruby, PHP and C++: it trusts its own roots, not `SSL_CERT_FILE` |
| each `name`                           | Its placeholder                                                       |
| `PATH`                                | Only when run as `~/.local/bin/secret-proxy` and no `secret-proxy` is on `PATH`: adds `~/.local/bin`, for a shell that never read the rc file (an agent's) |

Every CA variable points at `bundle.pem`: the OS's public roots,
`extra_roots` and the proxy CA. Several of them _replace_ a client's roots
instead of adding to them, which is why it needs all three. Nothing goes into the system trust
store: trust is per process.

Opting in only helps if nothing re-exports the real value afterwards. If your
shell startup files export real keys, change them to export the placeholder.

Containers: use [sandbox mode](sandbox.md#sandbox-mode) on Linux. It gives the
container no network but its own proxy socket, instead of opening the proxy
to a bridge address.

## When the proxy is down

- A process with `HTTPS_PROXY` set can't reach any HTTPS host except those in
  `NO_PROXY` (connection refused). The secrets fail closed: a placeholder
  reaches nobody, and nothing falls back to a real value. An AI agent
  started from such a shell loses its own API too: list that host in the
  config's [`no_proxy`](config.md) if it should keep working.
- A tool that ignores `HTTPS_PROXY` sends the placeholder straight to the
  provider and gets `401`.
- launchd's `KeepAlive` and systemd's `Restart=always` bring the proxy back
  within seconds. It has no dependencies (no network or database at start).
  After a reboot it starts at login. While the Keychain is locked, bound
  requests should get `503`: the lookup gives up after 10 s (untested).
- To bypass it for one command: `env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy CMD`.

**Rollback:** on macOS run
`launchctl bootout gui/$(id -u)/local.secret-proxy` and delete
`~/Library/LaunchAgents/local.secret-proxy.plist` (`just uninstall-mac` does
both); on Linux, `systemctl --user disable --now secret-proxy`. Then delete
the `secret-proxy env` line from your rc file and restore your shell's real
exports. The CA is trusted only by the variables above, so dropping them is
the whole undo. Without systemd, stop your `serve` process instead.
