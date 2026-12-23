# Sandboxes

Part of the [secret-proxy docs](README.md).

## Sandbox mode

For agents in a Linux container: the container gets **no network at all**
(`--network none`), and its only way out is a Unix socket of its own, which
the proxy serves. Root in the container has nothing to reroute, the socket
it was given names it (so its identity never comes from what it claims),
and everything it may reach is listed in the config. The host's own mode
(`listen`, opted-in shells) doesn't change.

```json
"sandboxes": [
  {
    "name": "site-bot",
    "allow": ["registry.npmjs.org", "api.anthropic.com"],
    "internal": ["wiki.home.arpa"],
    "raw": ["smtp.example.com:587"],
    "secrets": ["GH_TOKEN"]
  }
]
```

| Field      | Meaning                                                                                       |
| ---------- | --------------------------------------------------------------------------------------------- |
| `name`     | Lowercase letters, digits, `-`, `_`. Names the socket's folder and the access log's lines     |
| `allow`    | Hosts it may reach, like a secret's [`hosts`](config.md#config) (port 443 unless given). `"*"` (or `"*:80"`) is any public host *name* on that port (its last label starting with a letter); an address literal, or a name a resolver could read as one (`16843009`, `0x1010101`), must be listed as itself |
| `secrets`  | The secrets it may use: `NAME`, or `VAR=NAME` to hand NAME's placeholder over as `VAR` (`GH_TOKEN=SITE_GH_TOKEN`: a token for this sandbox only, without exporting it as the host's `GH_TOKEN`). Their hosts are allowed too; another secret's placeholder gets `403` |
| `internal` | Hosts that may resolve to an internal address. Exact names, no wildcards                      |
| `raw`      | `host:port` tunnels without the TLS check, for protocols that don't start with TLS (SSH, SMTP) |
| `access_log` | Optional: this sandbox's own `{"max_mb", "keep"}` (see [Config](config.md#config)); unset fields come from the top-level one |
| `deny`     | Hosts refused whatever allows them ([egress policy](#egress-policy)). Like `allow`, but no port means every port |
| `profile`  | `open`, `closed` or one of the config's `profiles`: its lists come first, the sandbox's add to them |
| `max_conns` | Optional: the most connections it may hold open at once (1-4096; default 256). One more gets `503` |
| `idle_minutes` | Optional: how long a tunnel may carry no byte either way before it is closed (1-1440; default 10). Raise it for long idle SSH sessions over `raw` |

On top of the policy ([egress policy](#egress-policy) below):

- **The proxy resolves every name** (the container has no resolver) and
  dials only the address it checked. Loopback, private, link-local, CGNAT
  (Tailscale), reserved and multicast ranges, IPv4 wrapped in IPv6 (mapped,
  compatible, NAT64, 6to4) and every network this machine is on (its own
  addresses and their neighbours, even public ones: an IPv6 LAN's SLAAC
  addresses are global) are refused, `"*"` or not, unless `internal` names
  the host. A name with public and internal answers is dialed on the
  public ones only. To the sandbox, an internal address (or an answer with
  no address) gets exactly what a name that doesn't resolve gets (`502`,
  `Proxy-Status: …; error=dns_error`, same body), so `"*"` can't map which
  internal names exist; the access log says which it was. Other failures
  keep the same body but say what failed in their status and
  `Proxy-Status` ([errors](how-it-works.md#how-it-works)). An address on
  the floor in `allow` never works, since the floor comes first: list it
  in `internal`, which allows it too (`doctor` warns about one).
- **Every tunnel is TLS naming its CONNECT host:** the proxy reads the
  ClientHello and refuses a different SNI (domain fronting), none toward a
  name, or bytes that aren't TLS, before anything is relayed. `raw` entries
  skip this, fronting included. The access log's refusal names the fix:
  send the CONNECT host as the SNI; a client that sends ECH shows up as a
  different SNI (its outer name), so turn ECH off for it.
- **Only granted secrets swap,** and only toward their hosts. A host bound
  to a secret the sandbox wasn't given is tunneled, never decrypted.
- **A secret only sandboxes need gets `"sandbox_only": true`** (or `add
  -sandbox-only`). Without it the host's clients may use every secret, so
  the proxy decrypts their connections to its hosts too: binding a token
  for a sandbox to `github.com` would put every opted-in host program's
  `github.com` traffic through the proxy's certificate, other credentials
  included, and break programs that hold an older CA or drop the CA
  variables but keep `HTTPS_PROXY`. With it, `env` leaves its placeholder
  out and the host's clients reach its hosts untouched: tunneled, so a
  placeholder sent there goes upstream as-is. Only where another secret
  the host may use is bound to the same host is the connection decrypted;
  its placeholder then gets `403`, whose text names only running the
  program from a sandbox that lists it; taking `sandbox_only` off lets
  the host's clients use it too, with the cost above. A connection
  decrypted before the flag
  was set closes after its next request. The CA still covers its hosts,
  for the sandboxes. `check` and `doctor` test it through the socket of
  the first sandbox that lists it, so the request is logged as that
  sandbox's. It is no wall against the host's own user, who can open that
  socket too.
- **Each sandbox has its own upstream connections,** never shared with the
  host or another sandbox. Every request on an open intercepted connection
  is checked against the current config, so removing a sandbox (or a grant)
  takes effect at its next request. Open plain tunnels run until they close.
- **Limits:** at most 256 open connections per sandbox (one more gets
  `503`), and a tunnel with no byte either way for 10 minutes is closed.
  `max_conns` and `idle_minutes` change them per sandbox; an edit applies
  to the next connection or tunnel. Binaries older than these keys
  refuse a config with them.

The proxy keeps `SANDBOX_DIR/NAME/` in step with the config (within 2 s):
`proxy.sock` (mode 666) and a copy of `bundle.pem`, whose proxy CA names this
machine's host name and the bound hosts. `SANDBOX_DIR` is
`sandbox_dir`, else `STATE/sandboxes` (it follows `-state`, so two proxies
never share sockets); it is mode 700, so no other user on the host reaches
any socket. A socket another process still answers on is never replaced.
Binaries older than sandbox mode refuse a config with `sandboxes` (and
`secret-proxy env` with it, in every opted-in shell): update the binary
first. Mount the sandbox's folder, never the state dir (it holds
`ca.key`) or the whole `SANDBOX_DIR` (other sandboxes' sockets):

```sh
secret-proxy env -sandbox site-bot > site-bot.env
docker run --rm --network none \
  -v "$STATE/sandboxes/site-bot:/run/secret-proxy:ro" \
  -v "$HOME/.local/bin/secret-proxy:/usr/local/bin/secret-proxy:ro" \
  --env-file site-bot.env \
  --entrypoint secret-proxy IMAGE bridge CMD...
```

The first line writes an `--env-file`, whose comments say what to mount.
`secret-proxy bridge` (the same static binary) serves the socket on the
container's `127.0.0.1:3128`, which the env file's `HTTPS_PROXY` names,
then runs `CMD` (the image's own entrypoint, say) and exits with its
status.
`NO_PROXY` is loopback only, and the CA variables point at the mounted
`bundle.pem`. Only granted secrets' placeholders are in it. Put the
agent's own API host in `allow`. SSH, GPG and mail reach the sandbox
through [relays](relays.md#ssh-gpg-and-mail-relays); an `agent refused
operation` or a gpg `Forbidden` in it is a relay's refusal, and its
reason is in that relay's log on the host
([more](relays.md#when-the-sandboxs-agent-says-no)).

A quick check from inside: `curl --noproxy '*' https://1.1.1.1` and
`getent hosts example.com` both fail, and `secret-proxy log -sandbox NAME`
on the host shows each attempt. Tested on Fedora 44 (SELinux enforcing,
rootful Docker 29). Docker Desktop on macOS can't mount a host socket
into its VM: for VMs on the Mac, use a VM tool that confines the VM's
network itself (devvm does).

### Egress policy

A sandbox's egress reads like a firewall's. Pick a profile, add to it,
and subtract with `deny`:

```json
"profiles": [
  { "name": "research", "allow": ["*", "@research-extra.txt"], "deny": ["@blocklist.txt"] }
],
"sandboxes": [
  { "name": "news-bot", "profile": "open", "deny": ["@blocklist.txt", "*:80"],
    "internal": ["wiki.home.arpa"], "secrets": ["GH_TOKEN=NEWS_GH_TOKEN"] },
  { "name": "site-bot", "profile": "closed", "allow": ["registry.npmjs.org"], "secrets": ["GH_TOKEN"] }
]
```

| Profile  | What it allows                                                                                  |
| -------- | ----------------------------------------------------------------------------------------------- |
| `open`   | `*` and `*:80`: any public host name on 443 and 80 (devvm's internet tier, sbx's `allow-all`)   |
| `closed` | Nothing beyond the granted secrets' hosts (devvm's none tier, sbx's `deny-all`). Same as no lists |
| your own | A `profiles` entry: `name`, and any of `allow`, `deny`, `internal`, `raw`. No `secrets`: grants stay per sandbox, since they decide what its environment holds. `open` and `closed` can't be redefined |

**Precedence,** strongest first:

1. **The address floor.** An internal address is never dialed unless
   `internal` names the host, whatever allows it (above).
2. **`deny`.** Refused before anything that allows: `allow`, `internal`,
   `raw`, a profile's lists and a granted secret's hosts. The access log
   says `blocked`, reason `on the sandbox's deny list`, and a denied name
   is never resolved. A denied address is never dialed, whichever name
   resolves to it (as in sbx and devvm), an IPv4 address inside NAT64
   (`64:ff9b::/96`) or 6to4 (`2002::/16`) included. The floor is applied
   first: an internal address gets the `dns_error` answer whether a deny
   names it or not, so a deny list tells a sandbox nothing about internal names.
   `evil.example` denies every port (an `allow` entry without a port is
   443 only), `evil.example:80` one port, `*:80` every host on port 80,
   address literals included; `*.x.example` is its subdomains, not
   `x.example` itself, as in `allow`. An address matches however it's
   written. A bare `*` is refused: use `closed`.
3. **`allow`, `internal`, `raw`.**
4. **The granted secrets' hosts.**
5. Anything else is refused (default deny).

**List files:** any entry of `allow`, `deny`, `internal` or `raw` (in a
sandbox or a profile) may be `@FILE`: one entry per line, `#` starts a
comment, blank lines are skipped. A relative name is relative to the
config's folder; `~` works. Every line is checked as the list's inline
entries are (`internal` and `raw` lines take no wildcards), a file can't
name another, and a bad line breaks the file (below). The proxy
watches each file with the config: an edit applies within 2 s (or at once
on `SIGHUP`). Replace a list file in one step (write a temporary file in
the same folder, then `mv` it over the old one): a file read halfway
through a save is applied as read until the save's last write is seen,
up to one poll later. A broken list file (a bad line, a file that can't
be read or is gone) touches only the sandboxes that name it, directly
or through their profile; the host's clients, the other sandboxes and
`secret-proxy env` go on. A running proxy keeps such a sandbox's last
good lists whole, so a deny never lapses while a file is mid-edit; a
deny added meanwhile through another, valid list file of that sandbox
waits for the fix too. Every other edit (other sandboxes' files, the
rest of `config.json`) applies. Only pure file breakage carries: if the
same load also changes the sandbox's `profile`, its inline lists or its
profile's, or any secret's definition (hosts, a database, a signing or
token setup), the sandbox is closed (below), so old lists never meet
new grants or bindings. While carried, a grant taken away goes at once
and one added waits for the fix.
A sandbox with no last good lists (the proxy started with the file
broken, or the sandbox is new) is closed: it keeps its socket, and all
its traffic is refused (HTTP, tunnels, `raw`, its database and mail
relays), with a `403` that says its policy didn't load. The proxy's
log says which at each load, and `doctor` marks the sandbox ❌, both
naming the file and line, never the line's text. The fix applies within
2 s, no restart. The mail relays read the config themselves, with no
last good lists, so they refuse such a sandbox at once. `env -sandbox
NAME` still prints its env file, with a warning. A broken file of a
profile no sandbox uses is only a `doctor` warning. Keep list files out
of any folder a sandbox can write (its workspace): whoever writes them
sets its egress. `doctor` warns about one others may write.

**What deny is for:** with `*`, a deny list filters noise and known-bad
hosts (trackers, telemetry, a paste site). It isn't an exfiltration
control: any other public name, a new domain or a CDN front end still
reaches out, and a denied name's servers stay reachable through another
name (a CNAME, a shared front end) unless their addresses are denied too. Default deny (`closed` plus the hosts the work
needs) and no real secrets inside are the controls.

`secret-proxy doctor` prints each sandbox's effective policy, one line
after its profile and files are read:

```text
✅ sandbox news-bot: profile open; allow *:443, *:80; deny ads.example:*, *:80; internal wiki.home.arpa:443; raw -; secrets GH_TOKEN=NEWS_GH_TOKEN (github.com:443, api.github.com:443)
```

It also warns about a deny that refuses a granted secret's host (the
grant can't be used there). Binaries older than this refuse a config with
`deny`, `profile` or `profiles`: update the binary first, and take them
out before a downgrade.

### Package installs

An install runs code you didn't write: npm, pnpm and bun run their
dependencies' install scripts, pip and uv run build backends. Run that
step in a sandbox of its own, with no secrets and a profile that reaches
only where installs fetch from, so a hijacked package can't beacon to an
arbitrary host. [examples/config.json](../examples/config.json) has one,
`installs`: PyPI and the PyTorch index, the npm registry (Corepack's npm,
pnpm and Yarn 1 too), Yarn 2+ (`repo.yarnpkg.com`), node-gyp's headers
(`nodejs.org`), ghcr.io, GitHub release downloads (Electron, prebuilt
native modules) and Playwright's browser hosts. A sandbox adds what its
own installs need (a vendor's installer host, apt) in its `allow`;
`secret-proxy log -sandbox NAME -hints` lists what got refused. Go's
`proxy.golang.org` and `sum.golang.org` are left out on purpose: the
proxy fetches an uncached module from its origin on request, so a
request for `attacker.example/...` reaches any host through it. A Go
sandbox adds them knowing that.

- **Grant it no secret.** Then the proxy only tunnels, so the install
  needs no CA, and no placeholder sits in the environment its scripts
  read.
- **Electron** fetches its binary through `@electron/get`, which ignores
  `HTTPS_PROXY` unless `ELECTRON_GET_USE_PROXY=1` is set; without it the
  install quietly ends with no binary.
- **What it doesn't cover:** code that runs later, from the installed
  package (that's the sandbox that runs it); and the allowed hosts
  themselves. They serve anyone's content (a second stage from a GitHub
  repo or an npm tarball) and take uploads to an attacker's own account
  (`github.com`, the npm registry, ghcr.io, `storage.googleapis.com`,
  Docker Hub). It stops a beacon to an arbitrary host, not a package
  that uses an allowed one.

**Docker builds** (`RUN npm install ...`): BuildKit's default builder
can't join a custom network, but a `docker-container` builder can share
the network namespace of a container that serves the socket, so
BuildKit's pulls and every `RUN` step see only loopback and the proxy:

```sh
docker run -d --name build-bridge --network none \
  -v "$STATE/sandboxes/installs:/run/secret-proxy:ro" \
  -v "$HOME/.local/bin/secret-proxy:/usr/local/bin/secret-proxy:ro" \
  --entrypoint /usr/local/bin/secret-proxy debian:trixie-slim bridge
docker buildx create --name confined --driver docker-container \
  --driver-opt network=container:build-bridge \
  --driver-opt env.HTTPS_PROXY=http://127.0.0.1:3128 \
  --driver-opt env.HTTP_PROXY=http://127.0.0.1:3128 \
  --driver-opt default-load=true
docker buildx build --builder confined \
  --build-arg HTTPS_PROXY=http://127.0.0.1:3128 \
  --build-arg HTTP_PROXY=http://127.0.0.1:3128 -t app .
```

The builder's own pulls (`FROM`, `COPY --from`, a `# syntax=` frontend)
go through the proxy too: allow the registry's hosts (Docker Hub:
`registry-1.docker.io`, `auth.docker.io`,
`production.cloudfront.docker.com`). The proxy build args are
predefined, so `RUN` steps get them without an `ARG` line, and they stay
out of the image history. Remove the builder and the bridge afterwards
(`docker buildx rm confined`, `docker rm -f build-bridge`); recreate both
together, since the builder holds the bridge's namespace.
