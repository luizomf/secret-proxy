# Logs

Part of the [secret-proxy docs](README.md).

On macOS: `~/Library/Logs/secret-proxy.log`. On Linux: `journalctl --user -u secret-proxy`.

journald caps its own size. launchd never rotates a log file, so on
macOS the LaunchAgent runs `serve -log FILE`: the proxy writes the file
itself and rotates it at 10 MiB into `FILE.1` (one older file, so at
most about 20 MiB). Its stdout and stderr follow the current file, so a
crash's trace lands there too. Follow it with `tail -F` (capital F
reopens it after a rotation). `secret-proxy list` reads each secret's
last use from both files and the access logs.

```json
{"time":"…","level":"INFO","msg":"inject","secret":"ACME_API_KEY","host":"api.acme.example","method":"GET","path":"/v1/me","status":200}
{"time":"…","level":"WARN","msg":"refuse","host":"api.acme.example","method":"GET","path":"/v1/x","reason":"ACME_API_KEY placeholder in the URL; it goes only in a header: to send it in the URL, name the query parameter in its \"query\" or the path template in its \"path\" in the config"}
```

**Access log:** one JSON line per request the proxy decrypted or
forwarded over `http://`, per refusal, and two per tunnel (`"event":"open"`
when it starts, so one cut short by a restart is on record, and
`"event":"close"` with its bytes). The host's clients write
`STATE/access.log` (`"sandbox":"host"`); each sandbox its own
`STATE/access-NAME.log`, so a busy sandbox can't push other lines out.
Each file (mode 600) becomes `.1` at 10 MiB, replacing the previous one;
`access_log` (`max_mb`, `keep`) changes both, for all logs or one
sandbox's, so one file can take up to `max_mb × (keep + 1)`. A smaller
`keep` removes the older files past it at the next rotation; `keep` 0
starts the file over. Binaries older than this setting refuse a config
that has it: update the binary first.
Every target host, in both modes, must be a host name or address literal
of at most 253 bytes with no placeholder in it; anything else gets `400`
before any policy and is logged as `(invalid)`. A file takes at most 100
`blocked` or `failed` lines per 10 s, then one line saying how many it
left out (a sandbox can still fill its own file with real traffic; never
another's). The proxy's own per-request lines (`refuse`, `upstream
error`, `unavailable`, `response body cut`, and `inject` per
secret) are limited to 30 a minute per client (each sandbox, the host),
then a count, so one client's flood never hides another's lines and a
looping client grows the log by a bounded rate; SNIs there are names,
`(invalid)`, or the secret's name in place of a placeholder. No header, body, path or query; methods are the
known ones or `OTHER`;
reasons are fixed text, never anything the client chose or an upstream's
error message. The proxy's own log names paths, cut at 200 bytes and with
any placeholder replaced by its secret's name.

```json
{"time":"…","sandbox":"host","program":"gh","method":"GET","host":"api.github.com:443","verdict":"swapped","secrets":["GH_TOKEN"],"status":200,"up":0,"down":5120,"ms":212}
{"time":"…","sandbox":"site-bot","method":"GET","host":"api.github.com:443","verdict":"swapped","secrets":["GH_TOKEN"],"status":200,"up":0,"down":5120,"ms":212}
{"time":"…","sandbox":"site-bot","method":"CONNECT","host":"wiki.home.arpa:443","verdict":"blocked","reason":"internal address off this machine (…)","status":502,"up":0,"down":0,"ms":0}
```

**Which program called:** a host line's `program` is the file name of the
program that opened the connection, never its arguments or folders (one
installed as `NAME/versions/1.2.3` is `NAME`). A script shows as what
runs it (`python3.14`, `node`), and `git` as its helper `git-remote-http`.
When a client breaks off the TLS handshake on a bound host, that line
alone also has `"pid"`, the program's process as the connection began, so
you know which of several `node`s to restart; `log` shows it as
`host (node, pid 4242)`. It is absent when no process was found, and on an
old line the number may be another process's by now.
Under [host capture](capture.md) it is the captured program, not the
catcher. It says `unknown` when the program left before it was found,
runs as another user (a container's root on the host's network) or on
another machine, when more than 64 connections are waiting to be looked
up, or, on macOS, when its file is gone. **It is a hint, never a guard:** a program picks its own file
name, and nothing in the proxy decides by it. No call waits for the lookup:
the line does, 250 ms at most. A sandbox's line has no
`program`: its socket already says who it is.

A [database](databases.md#databases) or [broker](brokers.md#message-brokers)
relay's open and close lines also name the TLS version it agreed with
the server (`"tls":"1.3"`), none for a plain session.

Verdicts: `passthrough` (tunneled, or decrypted with nothing swapped),
`swapped` (with the secret names), `blocked` (the proxy refused it, with
why), `failed` (it tried and couldn't). A `check` or `doctor` request's line also
has `"check"`, a random id the command sent in a `Secret-Proxy-Check`
header: the proxy takes that header off before forwarding (a request it
decrypts; check_url's host is bound, so it does) and writes the id, so the
command reads its own request's line, never another client's. The id and
the program's file name are all a client chooses that reaches the log: the
id as 32 hex digits or not at all, the name as at most 40 characters of
printable ASCII. After a `2xx`, `check` asks once more without the key, to see
check_url refuse it: that line also has `"check_keyless": true`, and its
`401` is the expected answer, so a watcher looking for failures skips a
passthrough `401` with `"check_keyless"`. Any client can send such an id,
so a `blocked` or `failed` line counts whatever it carries. `log` marks
check lines `(check)` or `(check, no key)`, gives the second its reason (the
key was left out on purpose), and `-summary` counts the ones that went
through apart. `secret-proxy log -verdict blocked
-sandbox site-bot` shows the last ones (all files and their older ones
merged in time order without `-sandbox`); `-since 6h` (or `90m`, `7d`)
only the recent ones; `-json` the raw lines. Lines it can't read are
counted on stderr, never skipped silently.

- **`-f`** shows the last lines, then each new one as it comes, until
  Ctrl+C: every file, sandboxes that start logging later included, across
  rotations (polled twice a second, so a file that rotates twice between
  two looks can skip lines). The verdict is colored on a terminal
  (`NO_COLOR` turns it off); with `-json`, raw lines.
- **`-summary`** (default `-since 24h`): per sandbox, requests by verdict,
  the top 10 hosts by requests and by bytes, every refused or failed host
  with its reason, count and last time, and how many refused lines the
  rate limit left out. A tunnel counts once (its `open` line, so one cut
  short still counts), with the bytes of its `close` line.
- **`-hints`** (default `-since 24h`): each sandbox's refusals by host,
  newest first, with `ADD TO`, the list and entry that would have let it
  through, then those entries ready to paste, one line per sandbox and
  list: `allow` for a host refused as not on the allowlist, `internal`
  for one that resolved to an internal address, `raw` (always with its
  port) for a tunnel that wasn't TLS. Each names exactly the host (or
  address) and port, never a wildcard. A deny, an SNI problem, a
  placeholder, an invalid host or a name a resolver may read as an
  address (`16843009`, `0x7f000001`, `1.1`) gets `-`, and so does `raw`
  on a port TLS usually runs on (443, 8443, 993, 995, 465, 636, 853 and
  a CDN's 2053, 2083, 2087, 2096: raw there would let the sandbox front
  any name on that address), and any entry toward this machine or its
  link (localhost, a loopback, link-local or unspecified address, one
  inside IPv6, the cloud metadata address `fd00:ec2::254`, an address of
  this machine's own interfaces), whether the line names that address or
  a name that resolved to it (logged as `internal address on this
  machine or its link`: whoever runs that DNS picked the address; a
  name logged so once in the window, on any port, gets no entry from
  its other lines either). Other floor refusals are logged as `internal
  address off this machine (…)`. Lines from before that split say
  `internal address (…)` for both, so for those no `internal` entry
  comes for a host that looks public by its name or address (any name
  outside single labels, `.local`, `.lan`, `.home.arpa` and
  `.internal`; a reserved range such as `198.18.0.0/15`): add such an
  entry by hand, after checking where the name resolves. Such a row shows a reason that says no entry was
  suggested, not the logged one. `internal` and `raw` lift a guard, and notes
  before the paste lines say how: an `internal` entry lets the name
  reach whatever address its DNS gives, loopback included, so list only
  a name you control; a `raw` entry passes the connection unread, to any
  name behind that address. It prints only; nothing is changed, so
  default-deny stays a choice you make line by line, not something a
  sandbox can talk its way out of by knocking on hosts.

```text
SANDBOX   LAST            COUNT  HOST                ADD TO                   REASON
site-bot  12-11 20:09:55  3      pypi.org:443        allow pypi.org           not on the sandbox's allowlist
site-bot  12-11 19:59:55  1      wiki.home.arpa:443  internal wiki.home.arpa  internal address off this machine (…)

To let them through, review each and add it to the sandbox's list named (nothing was changed).
An internal entry lets the name reach whatever address its DNS gives, loopback included: whoever runs that DNS picks it, so list only a name you control.
  site-bot allow: "pypi.org"
  site-bot internal: "wiki.home.arpa"
```

Summaries and hints are built from the access log alone, so they hold
nothing it doesn't: no header, body, path, query or value.

## Watch

`secret-proxy watch` is the access log as a live screen, to leave open in
a terminal pane: which program called which host, with which key (its
name), how it went and how long it took. `q` or Ctrl+C leaves.

```text
secret-proxy since 12-22 21:23        ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▁▁▅▂▁▂█▁ peak 32/min
● 91 key  ○ 9 no key  ┄ 15 tunnel  ! 3 failed  ✗ 1 blocked
────────────────────────────────────────────────────────────────────────────────
21:03:02 ○ (curl) example.com          no key                   200   80ms
21:08:02 ○ (curl) example.com          no key                   200   80ms
21:13:02 ○ (curl) example.com          no key                   200   80ms
21:15:32 ● (gh) api.github.com         GH_TOKEN                 200  271ms   ×60
21:18:44 ┄ (node) registry.npmjs.org   tunnel, 2 open                 open   ×15
21:19:37 ✗ site-bot > pypi.org         not on the sandbox's a…  403    0ms
21:21:33 ● (rclone) [id].r2.storage.…  R2_ACCESS_KEY_ID+R2_SE…  200  174ms    ×2
21:22:32 ! (curl) wiki.home.arpa:8443  connection refused       502    9ms    ×3
21:22:55 ● (gh) api.github.com         GH_TOKEN                 200  239ms   ×28
21:22:59 ● site-bot > …i.acme.example  ACME_API_KEY             401  120ms
keys  ACME_API_KEY ×1  GH_TOKEN ×88  R2_ACCESS_KEY_ID ×2  +1
```

| Mark | The call |
|------|----------|
| `●`  | a key went out: a placeholder was swapped for its value |
| `○`  | intercepted, no key in it |
| `┄`  | a tunnel: the proxy never saw inside |
| `!`  | failed: the proxy tried and couldn't |
| `✗`  | the proxy refused it |

- The same call again within a minute stays one row, moved to the end with
  a count. A status in color came from the server (or from the proxy, on
  a `!` or `✗` row). `(check)` is a request with a check id, which
  `secret-proxy check` and `doctor` send (any client can); `check, no key`
  is their second one, without the key, where a `401` is the right answer.
- A tunnel shows `open`, then how long it lasted. One cut short by the
  proxy being killed stays `open`: the log has no end for it. A database
  session a relay cut gets a `!` row of its own, with the reason.
- A `+` after a count (`✗ 100+ blocked`): the proxy left refused or
  failed lines out of the log (its limit is above), so there were more.
- A sandbox's calls read `NAME > host`; the host's own programs'
  `(program) host`. The program's name is a hint (above), `unknown` when
  there was none to tell; a line from before the log had it shows the host
  alone.
- `-since` (default `1h`) is how far back the first screen looks, at most
  the last MiB of each log and of its newest older file. `since` at the top
  is where the counts really start. `-sandbox` and `-verdict` filter as in `log`.
- Piped (or with `TERM=dumb`) it prints the last 50 lines, then each new
  one, plain (a tunnel has two: open, closed);
  `NO_COLOR` keeps the screen and drops the color. Under 72 columns a row
  takes two lines.

It reads the files the proxy already writes, twice a second, and draws
only what changed; the proxy doesn't know it is there. What it shows is
the access log's, so no header, body, path, query or value, and less than
that where a name itself may tell: a part of a host name that looks like
an id or a token (an account's own host, a webhook's) shows as `[id]`.
That is a guess by its shape, so a short or wordy one still shows, and
so do your internal names and addresses, and your programs' names: mind them before you share the
screen.
`secret-proxy log` has every name whole.
