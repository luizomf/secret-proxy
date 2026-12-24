# Tests, benchmarks and status

Part of the [secret-proxy docs](README.md).

## Tests and benchmarks

`just check` runs gofumpt, vet, the lint gate, `go test -race` and `just
rig` (below), the rig beside the tests on 8 cores or more (`just check-tests`;
each one's output prints whole when it ends). `deploy/test-race` splits
`internal/app` by test name into processes of its own, so tests share no
fixed port or file; the last part takes every name the others don't. It
needs Go 1.27 (an older Go fetches it, unless
`GOTOOLCHAIN=local` is set), [just](https://github.com/casey/just), a C
compiler for `-race`, and Docker; test clients that aren't installed
(python3, node, gh...) are skipped, except in the rig, which needs
[uv](https://docs.astral.sh/uv/), kubectl and curl 8.7 or newer (older ones
lack Digest's SHA-512/256: Ubuntu 24.04's fails there) and fails without
them. With `CI` set, the node cases need Node 22.21+ or 24+ (an older node
fails them instead of skipping).
The containers keep their Go, pip and npm caches in named Docker volumes
(`secret-proxy-linux-*`, `secret-proxy-rigcache-*`), not host folders: Docker
Desktop holds a host file handle for each file a bind mount serves.
`docker volume rm` one to start it cold.
The lint gate (`go run ./deploy/lintgate`) runs
golangci-lint, pinned in `tools/go.mod` and set up in `.golangci.yml`,
for the macOS, Linux and capturemac builds, and fails on any issue
`deploy/lintgate/baseline.txt` (the debt from before the gate) doesn't
list. It matches by file, linter and message, not line, and a listed
function's complexity is a ceiling. `just lint-baseline` only drops what
was fixed; `-add` takes in new issues, with a why in the commit. On a Mac it also runs every test on Linux, the Linux-only ones
(`*_linux_test.go`, capture) included, in a `golang` container as your
user (`just check-linux`), so the Linux side of each OS check runs before
CI's does; it fails if Docker isn't answering, and `SKIP_LINUX_TESTS=1`
skips them knowingly.

It starts with `just leak-scan`: tracked paths and content (committed,
staged and in the work tree) and unpushed commits' authors and messages
against a list of the maintainers' private names (hosts, users, home
domains) kept outside the repo, at `$LEAK_DENYLIST` or `.leak-denylist` in
the main checkout (gitignored). Without a list it says SKIPPED, again at
the end, and passes; `LEAK_REQUIRE=1` makes that a failure, and
`just install-hooks` adds a pre-push hook that scans what each push
publishes, list required. `just leak-scan-github` scans the text on
GitHub through `gh` (open issues and PRs: titles, bodies, comments and
reviews; `-all` for every one, or the numbers given), and `just gh-post`
scans a title, body or comment and posts it through `gh` only when the
scan is clean; neither is part of check, since they need the network.

- **Unit/integration tests** cover:
  - host patterns and config validation
  - swap forms (`Basic` password or username included), and refusals of
    loose forms, URL placeholders and the wrong header or host
  - the `Host`-header spoof in both directions; SNI mismatch; an absolute-form
    URL inside the tunnel
  - no rewriting of bodies outside a declared field; response scrub,
    including gzip, br and zstd and values split across reads, and a
    value echoed as Gson, .NET's System.Text.Json, Python's
    `json.dumps`, PHP's `json_encode` or Newtonsoft's `EscapeNonAscii`
    write it (`\u` escapes of `+`, `=`, `<>&'`, `"`, non-ASCII with a
    surrogate pair)
  - locations: each kind swapped at its declared spot against the real
    upstream (and to an HTTP/2 one), with a value that needs escaping
    everywhere; refused or left untouched everywhere else (undeclared
    parameter, path, cookie or field; a name given twice; nested or
    escaped JSON; a multipart body read loosely, a file part); gzip,
    deflate, br and zstd bodies, chunked bodies, a body past 1 MiB (its
    slots, pace and ceiling), a body past 32 MiB spooled (an unlinked 0600
    file holding no real value, its cap, disk budget, free-space floor,
    pace and memory), an encoding it can't decode; the logs holding the
    pre-swap path and no value in any encoding; the injection gate (no
    SNI, a `Host` spoof, an upstream certificate for another name or from
    an untrusted CA) for every kind
  - `json_base64`: alphabets, padding and an echo's newline kept, a CRC32C
    beside the value recomputed (string or number), refused when the
    placeholder is part of a value, split over lines, escaped, given
    twice or under a wrong checksum; Kubernetes protobuf Secrets (data and
    stringData, which must be UTF-8) written again with their lengths,
    protobuf dropped from `Accept` in any case; base64 forms, escaped
    (`%2F`, `\/`, `\u002b`, `\u003d`) at every padding, scrubbed from
    answers, on later reads too, whatever location the value went in (a
    `stringData` create's answer, a header); a store that can't be read
    sends nothing; a spooled body's base64 placeholder sent as it came
  - `grpc`: a field found whole at its path, every length around it
    written again (one crossing 127 bytes), a CRC32C beside it (a varint
    or a wrapper) recomputed, fields kept in order; a duplicate on the
    way, a group or a cut message sent as it came and noted, the
    placeholder beside something else refused with nothing of that
    message sent; per message over a stream, each answered while the
    request is open, over HTTP/2 and HTTP/1.1 upstreams; compressed
    messages decoded and sent plain, an unknown coding, an odd flag or a
    message over the cap passed through with the rest of the call, a cut
    one failing the call; a message of a million tiny fields walked
    without allocating, the body closed while a message decodes (race);
    the location rules (protobuf names, overlapping paths), and what
    a grpc secret can't be (a token, TOTP, a SigV4 key, a client
    certificate, Digest); out of scope or for a sandbox not granted it,
    refused with the fix; an SNI or explicit_only deny, a signed
    request refused; the access line naming a secret only once a
    message took it, a refusal mid-stream logged blocked, an API's 403
    hinting at it, a gRPC-Web text answer refused; the
    value read before the dial (`UNAVAILABLE` when it can't be), the echo
    scrubbed, no `Content-Length` left on a message that grew; Google's
    own Secret Manager client (Python, grpcio, set up only by what `env`
    prints) adds a version with the real value and its CRC32C, and reads
    a refusal's reason; a refused unary call reaches the server cut, so
    it never runs
  - token answers in form and XML: values found as written only (no
    entities, CDATA, comments or DOCTYPE); IAM's answers at `POST /` held
    to the root their binding names, another API's JSON there passed,
    but not to a request naming the binding's action (in the query or
    body, `action=` in any case, `X-Amz-Target` on a form body, past
    1 MiB, or unread: every slot busy, or spooled); a SigV4 pair stored
    whole or not at all (one half unstorable or missing: `502`, the
    working pair kept); an XML answer where no binding reads XML refused
    as before
  - the first WebSocket message: swapped at its pointer only as one
    masked text frame after any pings, never later or binary, fragmented
    or compressed ones; within scope, for a client that may use it, with
    SNI; the value read before the upgrade (`503` without it); server
    frames scrubbed whole with their lengths rewritten (7-, 16- and 64-bit
    forms), a first message split into single bytes; an extension the
    server agrees to unasked gets `502`; a secret removed after the
    upgrade isn't swapped; server frames over the cap, masked, or control
    frames too long once scrubbed close the connection
  - HTTP/2 clients: offered only after HTTP/1.1 (a client with both keeps
    it); an h2-only client's header swapped, its response streamed while
    the request body is still open, trailers scrubbed; a cookie split
    into fields joined again before the swap; a config edit ends the
    connection (GOAWAY), so the next request is a new CONNECT; a CONNECT
    inside the connection refused, over HTTP/1.1 and h2; a sandbox's
    streams past its connection cap get `503`; a gRPC reply scrubbed per
    message, never held back; the proxy's stop ends an intercepted
    WebSocket
  - client certificates: presented to a bound host (HTTP/1 and HTTP/2)
    only for a client that may use it, within its scope, never on a
    captured connection or for another sandbox, on pools of their own (a
    kept-alive client's requests outside the scope go without it); two
    that apply, no SNI, a missing key or another certificate's key
    refused; a renewed certificate and key applied at once; keys in each
    PEM kind and a kubeconfig's `client-key-data`; config refusals (a
    placeholder, another location, a key in the certificate file); after
    every test, a client certificate reached only its bound hosts
  - SigV4: AWS's published signatures (the S3 docs' header, presigned and
    chunked examples, the SigV4 test suite) verify, and signed again with
    the same key come out the same; through the proxy to a fake S3 that
    checks with the real secret: header and presigned, session token,
    unsigned and chunk-signed payloads, trailers in both line styles, a
    body hashed when no hash is declared, a body swap signed again
    (declared, undeclared and unsigned hashes, a signed `Content-Length`,
    past 1 MiB, gzip/br/zstd sent on decoded, a signed `content-encoding`
    or a spooled body refused);
    refusals (another secret, a
    scope outside the binding, SigV2, SigV4a, unsigned hop-by-hop headers,
    broken chunk framing); the injection gate
  - `gpg-relay`, against a fake agent: the agent gets only lines the
    relay writes (case, spacing and hex normalized); a key not granted
    looks absent and can't be selected; a signing grant doesn't decrypt
    nor the reverse; a refused or reset selection forgets the key;
    inquiries pass only for a granted decryption, any other is cancelled
    unseen; export, import, passphrase, smartcard and environment
    commands never reach the agent; `HAVEKEY --list` filtered; no log
    line, no signature; the rate limit; overlong and malformed lines
  - STS (`assume_role`): a fake STS that checks the long-term key's
    signature, and a fake S3 that takes only the sessions it issued: the
    token added and signed (header, presigned, chunked), the echo mapped
    back, one AssumeRole for parallel cold requests, renewal when due and
    after a dead-session error (a denial only for an old session), error
    codes parsed by format (not found in echoed text), STS refusing (503,
    no upstream request, no retry storm), a client's own token refused,
    the store never written, an STS error code that holds a value never
    shown
  - `smtp-relay`, against a fake submission server (STARTTLS, implicit
    TLS, PLAIN and LOGIN) with `net/smtp` as the client: messages from
    allowed senders arrive whole (dot-stuffed lines, any charset in a
    display name), one sign-in per account reused; refused: senders and
    header `From`/`Sender` outside the account (several `From`s, `From :`,
    a folded list, names, comments or groups showing another address),
    ungranted accounts, the null sender, quoted or routed addresses,
    client `AUTH`/`STARTTLS`, unknown parameters, overlong lines, bare
    CR/LF or NUL smuggling (connection closed, nothing delivered), 8-bit
    mail to a 7-bit server, a session past its errors; no sign-in to a
    server without STARTTLS or with an untrusted certificate; a server's
    refusal quoting the password comes back without it; a grant taken
    away, or a server changed, applies to the next message; no log line,
    no message; config validation of `smtp` secrets
  - `imap-relay` and `pop3-relay`, against fake IMAP and POP3 servers
    (STARTTLS/STLS, implicit TLS, SASL PLAIN, IMAP `LOGIN` literals, POP3
    `USER`/`PASS`, `XOAUTH2`) that quote the password in their refusals:
    a client logs in by the account's name or login with a password of
    its own, which never reaches the server, and the session (a literal
    included) passes through; refused: an ungranted or unknown account,
    `STARTTLS` and commands before a login, bare LF, a session past its
    errors, a server without STARTTLS or greeting `PREAUTH`, a
    certificate for another name; a refused token is dropped and renewed;
    a grant taken away ends the session; no password or token in what the
    client hears or the log; config validation of mail secrets (`smtp`,
    `imap` and `pop3` on one)
  - fail-closed (missing, empty or CR/LF-tainted values)
  - unbound hosts tunneled with the upstream's own certificate; early data
    after `CONNECT`; TCP half-close
  - CA creation, file modes and name constraints; config reload
  - `add`: placeholder prefix and shape (no part of the key past its prefix,
    same placeholder for same-shaped keys), atomic mode-600 config write that
    keeps other entries as written, refusal of duplicates and bad
    hosts/headers, and the value absent from output, errors and config; a
    store that can't say "not found" (locked Keychain) stops it
  - the `systemd-creds` store: decrypting under the embedded name, a
    missing file as "not stored", and on Linux with systemd 256+ a real
    `systemd-creds` round trip
  - the `keychain-acl` helper's `set` (C, against an in-memory Keychain, on
    macOS with clang): a read the Keychain refuses (another build's item, or
    no answer outside the GUI session) never leads to a delete or a write;
    its own item changes by one in-place update, a missing one by one add.
    `just helper-selftest` covers the real Keychain, in the GUI session
  - one CA per config: setup and init refuse a state dir that serves
    another config; `add`/`remove` refresh `ca.pem` at once, and a leaf the
    running proxy signs verifies against that copy
  - `doctor`, `list`, `remove`, `setup`: no value in their output, even with
    real values exported under their own or another name, or handed out by
    git's credential helpers (doctor's verdicts on a fake helper; the
    reading itself against git's real `store` helper, which answers without
    a prompt); doctor's green path
    against a running proxy; `setup` on a fake home with a recording service
    manager, and `--dry-run` of the real binary with launchctl/systemctl
    stubbed, writing and calling nothing
  - the CLI: help on stdout with exit 0; bad flags and commands get a fixed
    message, never the argument back
  - sandboxes, over real Unix sockets: deny by default (nothing dialed for
    a refused target), `"*"` (names only) and plain `http://`; the address
    floor (loopback spellings, CGNAT, mapped, compatible and NAT64 IPv6,
    every network this host is on, a name with mixed answers), one answer
    for internal and unresolvable names, and its `internal` exception;
    SNI that differs, is missing or isn't TLS, and an address literal;
    `raw` tunnels for a server-first protocol; grants (another secret's
    placeholder refused, its host tunneled, Basic only toward bound hosts);
    sockets, folders and modes following config edits, an open connection
    of a removed sandbox refused, a socket another proxy serves left alone;
    the 256-connection cap and the idle timeout; the bridge; the env file;
    `remove` taking a secret out of grants; a sandbox-only secret: its
    hosts tunneled untouched for the host's clients (a client trusting
    only the upstream's CA gets through), still swapped for the sandbox,
    its placeholder refused from the host on a shared host, left out of
    `env`, tested by `check` and `doctor` through a sandbox's socket, no
    restart warning for its new hosts
  - the access logs: open and close lines per tunnel, one per request and
    refusal with the right verdict, fixed failure reasons, known methods
    only, a file and rotation per sandbox, mode 600, `log` merging and
    filtering and failing loudly on an unreadable line, non-JSON lines
    counted, refused lines rate-limited per file; 60 KB, ~1 MiB and
    placeholder-shaped target hosts refused with bounded lines in both
    logs; the fixed body for a sandbox's failed dial and the rate-limited
    `upstream error` line; after every test
    they hold no value, placeholder or query string, and the proxy's log
    no placeholder
  - each failure's status and `Proxy-Status` (DNS error and timeout,
    refused, no route, dial, TLS-handshake and response timeouts, an
    untrusted upstream certificate, a TLS alert, a hang-up, refusals),
    from the host, a sandbox, an intercepted request and plain `http://`;
    a sandbox's internal-address answer byte-identical to NXDOMAIN's; no
    real value in a failed swapped request's answer
  - upstream certificates the proxy can't verify; an HTTP/2 upstream; a
    pooled HTTP/2 connection gone silent (a GET resent, a POST a prompt
    502, a later request on a fresh connection, a quiet stream kept), and
    no resend for a fresh connection, a timeout or a POST; each
    request on a kept-alive connection; smuggling attempts; CONNECT target
    spellings (case, dots, ports, look-alike names)
  - after each test: the real value never reached an unbound host, a bound
    host under another `Host`, or the log
- **End to end:** real clients, configured only by the variables `secret-proxy env` sets, reach a
  local fake HTTPS service through the proxy, with exactly what `env`
  prints. They are the system curl (and Homebrew's, when installed), Python
  urllib, Python requests (via uv), Node `fetch`, git (`Basic` after `401`), a
  Go client, and `gh api` (the `token` scheme). On macOS, the stock
  `/usr/bin/python3` (LibreSSL) too: `urllib` with the bundle as `cafile`
  and `requests` get through, plain `urllib` must still refuse (it ignores
  `SSL_CERT_FILE`; the day it stops, the test says to drop `doctor`'s
  warning), and the `python3` cases that rely on `SSL_CERT_FILE` skip when
  that Python is first on `PATH` (`go test -v` shows the skip). git also clones and pushes
  through the real `git http-backend`, with the placeholder from a
  credential helper (as `gh auth git-credential` gives it) and as the URL's
  username. Python's `grpcio` (via uv) makes a gRPC call with its
  metadata swapped, and refuses the proxy's certificate without
  `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`. curl, Python, Node and Go
  also refuse a certificate the proxy CA signed for an unbound host, and
  for its name constraints, not for some other reason.
  curl, Python and Node also carry a placeholder in a query, a path, a
  JSON or form body and a cookie, and the server reads the real value
  there.
- **Third-party servers (`just rig`, part of `just check`):** nginx and
  Tomcat (over HTTP/2), Flask (with the standard library's
  `SimpleCookie`), Envoy and k3s in Docker, pinned, from `internal/app/testdata/rig`. Odd
  requests (path parameters, `..;`, escaped names, quoted and repeated
  cookies, repeated or listed `Content-Type`s, charsets, a field in both
  the query and the body, multipart forms written loosely or with the
  field in a file) go through the proxy to each, with a plain value
  and one full of characters to escape; each server logs what its parsers
  read. Held to the proxy's own verdict: a swap lands whole in every
  parsed field for its location (path segments as a router splits them)
  and in no other parsed field; an unswapped request carries the value in
  none; a refused one never arrives. Bodies coded `gzip`, `br` and `zstd`
  (JSON, form, multipart) reach Flask through a real Envoy, swapped
  and sent on decoded, with the real value parsed, each coding first
  sent to Envoy's decompressor straight as a control; a 3 MiB multipart upload reaches Flask
  with its file whole and the field after it swapped, and a 300 MiB
  one, spooled, with its SHA-256 intact. Client certificates: curl, holding
  none, reaches nginx with `ssl_verify_client` over TLS 1.3 and 1.2 (and
  picks one of two certificates by `Secret-Proxy-Cert`), and
  `kubectl` with a credential-less kubeconfig is a k3s cluster's admin
  (its key stored straight from `client-key-data`, the cluster's CA as
  `server_ca`). gRPC: a `grpcio` server, HTTP/2 only, reads the real
  value in an h2-only client's metadata, answers a stream message by
  message while the request is open, and its trailers come back
  scrubbed; grpcurl (pinned in `testdata/rig/grpcurl`) calls Secret
  Manager's `AddSecretVersion` by its real names and field numbers, and
  the server reads the real value and its recomputed CRC32C, while a
  placeholder beside something else comes back to grpcurl as
  `PermissionDenied` with the proxy's reason; `check` with `check_method` `POST` passes on its
  token-checking method, and fails on `UNAUTHENTICATED` in an HTTP 200
  and on a plain `GET`. Header names: Werkzeug's over HTTP/1.1 reach an
  HTTP/1.1 client byte for byte, nginx's over HTTP/2 in lowercase.
  WebSocket: a `websockets` server reads the real value in
  a plain first message and the placeholder otherwise, agrees to no
  extension, and its echoes past 64 KiB come back scrubbed in whole
  frames. JWT: PyJWT verifies the `RS256`, `PS256`, `ES256`, `ES384`,
  `ES512` and `EdDSA` tokens `jwt` signs, as a Bearer token and as a
  form's `client_assertion` with its `aud`. TOTP: Gitea, its 2FA enrolled
  through its own web page, takes the codes `totp` makes in
  `X-Gitea-OTP` (with a Basic placeholder password) and in its web
  login's passcode form, each code once, and refuses the code `reuse`
  sends again; pyotp checks SHA-1, SHA-256 at 8 digits and 60 s, and
  SHA-512 at 7 digits and 15 s, from a JSON body and a form. Digest: curl and Python
  requests, given the placeholder as the password, log in to Tomcat's
  `DigestAuthenticator` (MD5, SHA-256, SHA-512-256) and to httpd's
  `mod_auth_digest`, whose `rspauth` reaches curl as the placeholder's.
  [Other signers](signers.md#signatures-and-logins-past-sigv4-azure-oci-hmac-ntlm):
  Microsoft's `azure-storage-blob` and `azure-data-tables`, given the
  placeholder as the account key, work against Azurite (a 5 MiB upload in
  blocks, its download, a table entity), and hand-made `SharedKeyLite`
  requests for Queue and Table verify. OCI's Python SDK, holding a
  placeholder key, gets a namespace and puts a 3 MiB object at a verifier
  written from OCI's signing spec (`testdata/rig/pyapi`; OCI has no
  emulator), which checks the real key's signature. Clients signing as
  Binance's, OKX's and GitHub's webhook docs say reach verifiers written
  from the same docs. NTLM: curl `--ntlm` and Python's `requests-ntlm`,
  given the placeholder as the password, log in to a server whose acceptor
  is pyspnego's (NTLMv2, MIC, and on `/epa` the channel binding to its own
  certificate); the connection stays logged in, and neither another
  client's connection nor a stray `AUTHENTICATE` on the logged-in one
  rides it (the server logs each request's client port). Of two secrets
  for one account, the login takes the one whose placeholder made it.
  SAS: `azure-storage-blob` and `azure-data-tables`, given the
  placeholder, make an account SAS, a blob SAS and a table SAS that
  Azurite takes through the proxy; an owner's SAS made with the real key
  passes untouched. `check` signs (or logs in) for each of the four
  kinds against the same servers, and reports a rotated secret's
  refusal.
  Seal: PyNaCl (libsodium),
  holding a repository key as GitHub does, opens what `seal` sealed, the
  placeholder sealed by the client or sent in clear, as the real value
  (and the real `gh secret set` does the same against the fake GitHub in
  `go test`). Created keys: Gitea makes an access token through the
  proxy (the admin's password a Basic placeholder), the answer comes
  back with `issued_by` `store`'s placeholder, and that placeholder
  reaches Gitea's API as the stored token; an OAuth2 application's client
  secret, created and then regenerated (`also`), is stored each time, and
  the placeholder passes Gitea's client check at its token endpoint while
  the secret regenerated away fails it. Base64 values: `kubectl create
  secret generic --from-literal` (sent as protobuf) and `create -f` with
  `stringData` store the real value in k3s, which `kubectl get` reads back
  as the placeholder; a placeholder inside a value is refused. A Secret
  Manager `addVersion` (`payload.data` with an echo's newline, its CRC32C
  as a string) passes `google-crc32c`'s check with the recomputed
  checksum. moto, checking every SigV4 signature against the keys its IAM
  issued: KMS `Encrypt` with a `Plaintext` placeholder (AWS's JSON
  protocol, the body signed again) encrypts the real value (a `Decrypt`
  straight to moto says so, one through the proxy gives the placeholder),
  and IAM `CreateAccessKey`'s XML answer stores both halves of a new key,
  whose placeholders then sign a request moto accepts as that key. A
  GitHub-style form token answer comes back a form with a minted token
  that works toward the API. GPG: real gpg 2.5 and 2.4 and git, in `--network none`
  containers holding public keys only, sign commits, tags and files and
  decrypt through `gpg-relay` (the Linux build) in front of a dedicated
  gpg-agent, on its standard and its extra socket; the signatures verify,
  and keys not granted, certifying, exporting, passphrase and smartcard
  commands are refused, each use logged with its keygrip.
  Mail: Python's `smtplib`, `curl` and `git send-email` in a `--network
  none` container send through `smtp-relay` (over `bridge`) to Mailpit,
  which requires a sign-in over STARTTLS or implicit TLS; each message
  arrives from the right account and envelope sender, dots intact. An
  `oauth` account signs in to Dovecot's submission server with `AUTH
  XOAUTH2` (Dovecot checks the token with the identity provider's
  introspection): two messages on one renewed token, the rotated refresh
  token stored, none sent twice.
  Refused, with nothing delivered: another sandbox's account, a sender or
  header `From` outside the grants, the null sender, client `AUTH`, a
  server offering no STARTTLS (that would take the password in plain
  text), a certificate for another name, and three SMTP smuggling forms.
  The passwords appear in no output or log.
  Reading: Python's `imaplib` and `poplib` and `curl` in a `--network
  none` container read a Dovecot mailbox through `imap-relay` and
  `pop3-relay` (over nested `bridge`s), logging in as account names with
  passwords of their own: STARTTLS and implicit TLS on both, `APPEND`,
  `SEARCH`, `FETCH`, `IDLE` woken by another session's `APPEND`, `RETR`;
  an `oauth` account signs in with `XOAUTH2` on both relays, which renew
  its rotating refresh token in turn (two renewals, none refused).
  Refused: a certificate for another name, a wrong stored password, an
  account the sandbox doesn't list, a Dovecot with no TLS at all (which
  sees no sign-in). The relay's IMAP `LOGIN` (literals) and POP3
  `USER`/`PASS`, which Dovecot's SASL PLAIN keeps the relays from
  choosing, run against it directly. The password and the refresh token
  appear in no output or log.
  Also: a sandbox's `--network none` container has no UDP path (QUIC can't leave it). Fails
  if Docker isn't answering; `SKIP_RIG=1` skips it knowingly. Adding a
  server: `internal/app/testdata/rig/compose.yaml` says how.
- **Outside `just check`** (Docker, minutes each): `just token-rig`
  (Keycloak, Ory Hydra, docker_auth and registry:2 for `oauth`,
  `issued_by` and `rotate`), `just db-rig` (the [database
  relays](databases.md#databases), the upstream TLS version each
  binding agreed and a MARS client among them; SQL Server runs under
  emulation on an arm64 Docker), `just mq-rig` (the [broker
  relays](brokers.md#message-brokers): RabbitMQ, Mosquitto, two Kafka
  brokers) and `deploy/sigv4-rig/rig.sh` (MinIO). The capture
  rigs, `deploy/capture-rig/rig.sh` and `deploy/capture-rig-macos/rig.sh`,
  run only in a throwaway VM.
- **`just bench`:** the proxy's own throughput on loopback (Apple M-series, 32
  MiB per new connection): tunnel about 1.1 GB/s, intercept about 0.9 GB/s,
  intercept with swap and scrub about 0.7 GB/s.
- **Over a real link:**
  - A 283 MB download ran at link speed (37–39 MB/s) direct, tunneled or
    intercepted.
  - A small HTTPS request through the tunnel took about 5 ms more than direct
    (median 56 vs 51 ms).
  - Intercepted requests can beat direct (median 85 vs 198 ms), because the
    proxy keeps its upstream connection alive across clients.

## Status

- **macOS arm64:** runs behind a LaunchAgent. Real calls work through
  curl, Python and Node. The stop, restart and bypass behavior in
  [When the proxy is down](commands.md#when-the-proxy-is-down) has
  been checked.
- **Linux arm64:** Fedora 44, systemd 259. `just check` passes,
  including a real `systemd-creds` round trip. The user unit that `setup`
  writes ran under the real systemd (under another unit name, with a fake
  home) with fake secrets and a fake API behind a private CA: `check`
  right after `add` got `200`; a new value was used within a minute with no
  restart; a missing or misnamed file gave `503` for that secret only; a
  stray file, a subfolder or no folder at all didn't stop the unit; 20
  parallel requests right after a restart all got through; curl, Python
  and Node went through with only `env`'s variables.
- **Host capture (Linux):** proven in a Fedora 44 VM (kernel 7.2,
  nftables 1.1.6, systemd 259, SELinux enforcing) by
  `deploy/capture-rig/rig.sh`, against a fake internet in a network
  namespace: try/confirm/on/off, the automatic revert, both IP families,
  byte-identical passthrough, interception, fail-open on every kind of
  catcher and proxy death, the alerts, an `-include` range.
- **Host capture (macOS, `capturemac` builds only):** proven in a macOS 27
  VM by `deploy/capture-rig-macos/rig.sh`, over the VM's own internet: the
  same, plus a network change, IPv6 falling back to direct, and pf turned
  off, back on, back with rules that don't load, and under another main
  ruleset. Not covered there: sleep and wake.
- **`setup`:** tested against a fake home with a recording service manager,
  and as `--dry-run` of the real binary. On Linux, its unit text ran under
  real systemd as above. `doctor` tells whether it worked.
- **Sandbox mode:** on Fedora 44 (SELinux enforcing, rootful Docker 29), a
  `--network none` container with only the env file and the mounted
  folder: an allowed host 200, another 403, a direct connection and DNS
  fail, `gh api` swapped, `git ls-remote` through the intercepted
  `github.com`, Node `fetch` through the bridge; with `"*"`, the host's own
  and Tailscale addresses 403, a host named in `internal` 200. Under a
  systemd user unit, git's credential helper `gh auth git-credential`
  (`x-access-token` and the placeholder) got its `Basic` retry swapped, and
  `bridge` wrapped the image's own entrypoint (Claude Code reached its API).
- **GPG, mail, database and broker relays, tokens, SigV4, client certificates:**
  proven against real servers in Docker by their rigs (`just rig`, `just
  token-rig`, `just db-rig`, `just mq-rig`, `deploy/sigv4-rig/rig.sh`; see
  [Tests](#tests-and-benchmarks)). The SSH `agent-relay` runs against
  OpenSSH's own `ssh-agent` and `ssh-add` in `just check`, and the real
  `ssh` client logs in through it, with a plain key and a certificate,
  to an `sshd` started as the user (OpenSSH's hostbound logins) and to
  an in-process server (plain `publickey`); without `sshd` or a passwd
  entry (the Linux container) that test skips.
- **Cloud services:** the rigs run open-source servers (Keycloak, Ory
  Hydra, MinIO, Dovecot, Gitea, k3s and the others above) and AWS's
  published signing examples. Services named elsewhere in these docs
  (Google, Apple, Entra, GitHub, R2, Bedrock, Gmail, Microsoft 365) follow
  their documented formats; live runs against them aren't recorded here.
- AI agents wrote the code and the docs. Security reviews so far are
  adversarial passes by AI agents too; what they found is fixed with a test
  (`security_test.go` and beside each feature). No human has reviewed the
  code or its security.
