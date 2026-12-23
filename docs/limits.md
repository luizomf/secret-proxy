# Limits

Part of the [secret-proxy docs](README.md).

What no proxy can carry, by nature:

- Secrets used for crypto inside the agent's own process: JWT signing in
  the app under test, verifying inbound webhook HMACs, file and disk
  encryption keys, WireGuard and other private keys. No request carries
  them, so there is nothing to swap.
- Clients that pin certificates: they refuse the proxy's certificate, so
  they can't reach a bound host through it (no swap, and no leak).
- Values sealed on the client for a machine off the proxy's path, other
  than GitHub's secrets ([`seal`](tokens.md#github-secrets-sealed-boxes)
  covers every store `gh secret set` writes). `travis encrypt`,
  `kubeseal`, SOPS and `ansible-vault` write the ciphertext into a file
  meant for a commit: a push carries it inside the commit, whose hash
  re-sealing would change, so the server would hold another history than
  the agent's (into a cluster directly, send a Secret's `stringData`
  through the proxy). End-to-end-encrypted vaults (1Password, Bitwarden
  and its `bws`) decrypt in the client, so the vault key sits in the
  agent's process. Where the value is opened behind the proxy, seal the
  placeholder: what uses it is swapped. Every other CI and secret store
  checked (GitLab, Bitbucket, Vercel, Netlify, CircleCI, Gitea, Doppler,
  Vault, AWS Secrets Manager, Azure Key Vault) takes the value in clear
  over TLS, an ordinary body swap.
- A new key an API returns at an endpoint no
  [`issued_by`](tokens.md#tokens-oauth-token-exchange-rotation) binding
  names: a fresh random string is data until a binding says where a key
  comes back. Name each endpoint that returns one (create, rotate,
  regenerate) in its `issued_by` and `also`.
- Clients that read no CA variable. macOS's own `/usr/bin/python3` (the
  Command Line Tools' Python, on LibreSSL) ignores `SSL_CERT_FILE` and
  `SSL_CERT_DIR`, so its `urllib` and `http.client` trust only the system
  roots and refuse the proxy's certificate. `requests` and `httpx` work
  on it (they hand `REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE` over
  themselves); for `urllib`, pass
  `ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])`, or put
  a `python3` built on OpenSSL (Homebrew, uv, python.org) first on `PATH`.
  `doctor` warns when that Python comes first. That Python reads only
  LibreSSL's built-in `/etc/ssl/cert.pem` and `/etc/ssl/certs` (not the
  Keychain), and the proxy puts nothing there.
- Signed URLs handed to someone who never touches the proxy: an Azure
  SAS (or any URL signed) given to a browser or another service is used
  without the proxy, so it has to be signed with the real key, outside
  it. A signed URL the agent sends through the proxy itself is signed
  again with the real key ([SAS](signers.md#azure-storage-shared-key),
  [SigV4](sigv4.md) presigned URLs).
- Node's built-in `fetch` before Node 22.21, and on 23.x (Ubuntu 24.04
  ships Node 18), ignores `HTTPS_PROXY`, even with the
  `NODE_USE_ENV_PROXY=1` that `env` sets, so its requests go straight out
  with the placeholder (a `401`, no leak). Use Node 22.21 or a later 22.x,
  24 and up, or host capture on Linux. `doctor` warns when that Node
  comes first.
- UDP protocols, QUIC included: the proxy and its relays speak TCP. A
  sandbox has no UDP at all, so clients there fall back to TCP; host
  capture leaves UDP alone, so an HTTP/3 request to a bound host carries
  the placeholder (a `401`); elsewhere, block UDP 443 so clients fall
  back.

HTTPS only, by design, not a gap: a key on plain `http://` would cross
the network readable, so a placeholder there is refused (`403`); give the
service TLS instead (a private CA will do). A device that can't do TLS:
[a secret can opt in](config.md#plain-text-dangerously_allow_plaintext),
warned. Loopback stays direct (`no_proxy` keeps it unless your own list leaves it
out, and host capture skips it).

Not built yet, though each could go through the proxy:

- SigV4a (`AWS4-ECDSA-P256-SHA256`), which S3 multi-region access points
  require: refused (`403`), since the proxy verifies and signs SigV4
  only. Address a bucket's regional endpoint, signed with SigV4; the
  access point itself stays out of reach through the proxy.

Non-HTTP secrets have relays: SSH [`agent-relay`](relays.md#ssh-from-a-sandbox),
GPG [`gpg-relay`](relays.md#gpg-from-a-sandbox), mail [`smtp-relay`](relays.md#mail-from-a-sandbox),
[`imap-relay` and `pop3-relay`](relays.md#reading-mail-from-a-sandbox),
Postgres, MySQL, Redis, MongoDB, LDAP and SQL Server [database relays](databases.md#databases),
RabbitMQ, MQTT and Kafka [broker relays](brokers.md#message-brokers).

## What it can't stop

- **Code running as you, on purpose.** It can read the store (`security
  ... -w` with `keychain`; with [`keychain-acl`](install.md#a-keychain-that-doesnt-print-keychain-acl)
  a program signed with its identity; the files of `dir:`; `systemd-creds
  --user decrypt`), edit the config to bind a secret to a host of its
  choice, replace the binary, or use the CA key. The proxy is built for
  accidents. For a boundary, run the agent in a [sandbox](sandbox.md#sandbox-mode)
  or a VM whose only exit is the proxy.
- **Root** reads every store, the CA key and the proxy's memory, whatever
  user the proxy runs as.
- **An agent using what it was given.** A swap, a signature or a relayed
  login is the key at work. Keep token scopes small, database users away
  from credentials, SSH keys under `ssh-add -h`, GPG grants to subkeys,
  mail accounts dedicated and `seal` URLs to your own repositories. The
  access log records every use.

## Accepted risks

- **`"tls": "off"` on a database binding** trusts the network to the
  server. The session goes in clear, and anyone on the path reads (or
  whatever answers in the server's place gets), from Redis, the password
  itself (`AUTH`); from MySQL and MariaDB, a SHA-1 or SHA-256 scramble
  that can be cracked offline, a passive listener being enough (also for
  `ed25519` and `parsec` accounts, unless the binding sets
  [`auth_plugin`](databases.md#databases)); from Postgres with
  `allow_md5`, an md5 answer that can be cracked offline. SCRAM (Postgres,
  MongoDB) checks the server's proof and costs an impersonator at least
  4096 iterations per guess. AMQP, MQTT and Kafka's PLAIN send the
  password itself too, so their bindings take `off` only to a loopback
  address ([Message brokers](brokers.md#message-brokers)), unless the
  secret [opts in](config.md#plain-text-dangerously_allow_plaintext);
  Kafka's SCRAM is like Postgres's. Keep `off` for loopback or a network
  you trust; `doctor` warns about every binding that crosses one.
- **MySQL and MariaDB lockout.** A login the relay declines counts as a
  wrong password for the binding's user (on a MariaDB `parsec` account,
  as an uncounted plugin error), so account lockout can lock it out
  ([Databases](databases.md#databases) says which settings). A server whose
  `connect_timeout` is under about 6 s, a login plugin the relay doesn't
  know, or TLS that fails before it's finished can still count an
  unfinished handshake against the proxy's host (`max_connect_errors`
  then blocks every client there), and so does every failed login of a
  MariaDB `parsec` user, a wrong stored password included: the relay
  holds a binding after 2 such refusals in a row until the next `set`
  of it or a restart, but several bindings can still add up.
- **A rotated refresh token** is lost if the proxy is killed outright
  (`kill -9`, power loss) after the server rotated it and before the
  answer was stored: sign in again and `set` it
  ([rotation](tokens.md#tokens-oauth-token-exchange-rotation)).
- **Host capture fails open.** With the proxy down, a captured connection
  to a bound host goes out untouched after up to 3 s (`-on-proxy-down
  refuse` resets it instead, except after a reboot with the proxy down):
  the placeholder gets a `401`, no leak. QUIC (UDP 443) is never
  captured.

## Experimental

- **Host capture on macOS** is off in the default build: `capture
  try|confirm|on` refuse, `off` and `status` always work. `just
  build-capture-mac` builds one that can turn it on, for a throwaway Mac
  first. `deploy/capture-rig-macos/rig.sh` proves it in a VM; sleep and
  wake, Wi-Fi roaming, a second logged-in user and Safari are untested.

## Fine print

- The intercepting side offers clients HTTP/1.1 first and HTTP/2 after
  it: a client that speaks both keeps HTTP/1.1, an h2-only one (gRPC)
  gets h2, at most 16 requests at a time per connection; in a sandbox
  each request also counts against its connection cap. No CONNECT
  inside an intercepted connection (`405`), and no WebSocket over h2 (a
  client falls back to HTTP/1.1). A gRPC response is scrubbed message by
  message, each length prefix rewritten; a protobuf field that echoes the
  value only decodes when the placeholder has the value's length. The
  proxy drops `grpc-accept-encoding`, so replies come back uncompressed;
  a server answering a compressed request in kind has its messages
  decoded (`gzip`, `deflate`, `zstd`) and passed on uncompressed, and
  one in another coding ends the response. A message over 16 MiB ends
  the response with an error.
- A request body the proxy inspects is held whole before it goes
  upstream (a later byte can void an earlier swap, so no real value
  leaves first): a client's response timeout then also covers the upload
  to the server. Past 32 MiB it waits on disk (placeholders only, up to
  `bodies.max_mb`, 1 GiB by default) and holds its slot until its
  response ends. One slower than the pace it must keep, past the cap or
  the disk budget, or in two codings goes out unswapped (see [How it
  works](how-it-works.md#how-it-works)), and the answer's `Proxy-Status`
  says why. A gRPC call is held a message at a time instead (16 MiB each,
  [gRPC messages](config.md#grpc-messages)), never whole. What the proxy
  reads for itself stays in memory's bound: a
  sealed PUT (1 MiB), a refresh grant, a SigV4 body it hashes and a body
  another signer covers (HMAC's `{body}`) (32 MiB, `bodies.sign_mb`, per
  request: requests at once hold up to their number times it, a sandbox
  up to `max_conns` × 16 HTTP/2 streams × it). A `-state` dir on tmpfs puts up to
  `bodies.disk_mb` of spooled bodies in RAM, and the free-space floor
  then reads the tmpfs size.
  A placeholder in a multipart file part goes out as it came, by design:
  servers hand files back.
- Scrubbing is best effort. It covers the raw value, its percent-encoded
  forms (query and path rules, either hex case, `+` or `%20`), its JSON
  string forms (HTML-escaped or not, `\/`, and the `\u` escapes of Gson
  and .NET's System.Text.Json: `+`, `=`, `<>&'`, a backtick and `"`,
  either hex case; non-ASCII as .NET writes it, in uppercase hex, or in
  lowercase as Python's `json.dumps`, PHP's `json_encode` and
  Newtonsoft's `EscapeNonAscii` do), the `Basic` token sent, and the
  base64 of a [`json_base64`](config.md#base64-values) secret's value
  (whole, either alphabet, percent- or JSON-escaped). It misses other
  encodings (`\u` escapes of other characters or in other combinations,
  a value inside a longer base64 run, base64 wrapped over lines) and a
  value cut in two by a `Range` request. A CRC32C the proxy recomputed
  for a value can come back (Secret Manager's access answers it; a
  [`grpc`](config.md#grpc-messages) one sits in whichever field the
  client chose): 32 bits of a checksum, not the value. Don't bind a
  secret to a host that echoes requests.
- A compressed answer to a swapped request comes decoded (`gzip`,
  `deflate`, `br`, `zstd`). Two codings stacked on one answer, or a coded
  `206` slice, get `502`. An answer is cut where a decoder stops: a `zstd`
  window over 8 MiB (RFC 9659's cap, which browsers hold to as well) or a
  `zstd` dictionary, large-window `br`, a broken stream. An S3 object
  stored compressed comes decoded (its `ETag` and checksums still those
  of the stored bytes), so a client checking it (`rclone`, the AWS CLI)
  fails. An answer in gRPC-Web text (its frames in base64) gets `502`
  too: a gRPC-Web client asks for the binary form.
- On the host's listener, unbound traffic is tunneled anywhere, plain
  `http://` included. On loopback that gives a local process nothing new;
  listening on another address also lends its clients the host's loopback
  services. Sandboxes get the allowlist and address floor instead.
- A sandbox can still send data to any host it may reach (with `"*"`, any
  public one), including through a provider's own fetch or search tools.
  Keep allowlists narrow where the work allows, knowing what narrow buys:
  - **Fronting:** the SNI check sees only the TLS handshake. Inside a
    tunnel it doesn't decrypt, the HTTP `Host` can name another site on the
    same front end, so allowing one name on a shared CDN (or cloud load
    balancer) reaches whatever else that front end serves. Only decrypted
    hosts (bound to a granted secret) have their `Host` checked.
  - **ECH:** Encrypted ClientHello puts the real name inside and a
    provider's public name outside. Allowing such a public name
    (`cloudflare-ech.com`) would allow every site behind it; leave those
    names off. Without it, ECH connections are refused and clients fall
    back when the server offers none.
  - The shared `dns_error` answer still leaks timing: a lookup that fails can take
    longer than one that finds an internal address.
- The CA key (mode 600) can sign for the bound hosts and the names under them
  only (binding `github.com` covers `x.github.com`), for 10 years.
  With it, someone in the network path could read the placeholders and
  bodies an opted-in client sends to those hosts, never the real values.
- `SSL_CERT_FILE` and friends make a client verify against `bundle.pem`, a
  copy of the OS root file taken when the proxy last started, instead of
  the platform's own verifier.
