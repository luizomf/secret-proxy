# How secret-proxy works

Part of the [secret-proxy docs](README.md).

## In short

- **Unbound hosts:** a plain TCP tunnel. The proxy never decrypts them.
- **Bound hosts:** decrypted with the proxy's own CA, which only signs for
  those names and the names under them. The proxy checks the real server's certificate, swaps the
  placeholder at its declared spot, and sends the request on.
- **Responses:** the real value is rewritten back to the placeholder in
  headers, bodies, trailers and streams (best effort:
  [what it misses](limits.md#fine-print)).
- **Everything else:** a placeholder anywhere unexpected in a header or URL
  is refused; in a body it goes out as the placeholder, since servers echo
  bodies.
- **Logs:** one JSON line per use or refusal, with the secret's name, the
  host and the status; never a value.

## Threat model

It's built for **accidents**: a `cat`, `printenv`, verbose log or crash dump.
It's not built for an agent hunting for secrets on purpose.

| Case                                              | Covered?                                                       |
| ------------------------------------------------- | -------------------------------------------------------------- |
| `env`, `.env` files, debug dumps, saved terminals | Yes: they hold placeholders                                    |
| A package that grabs the environment and `.env`   | Yes: it gets placeholders. One that searches the key store: no |
| Placeholder sent to the wrong host                | Yes: worthless there; the real value only goes to bound hosts (or sealed, at `seal` URLs) |
| A bound host echoes the key back                  | Mostly: responses are rewritten back to the placeholder        |
| An agent reading the secret store on purpose      | No. Same user, same access. Put the agent in a sandbox or a VM |
| An agent _using_ the key on its bound host        | No. Keep token scopes small; the access log records every use  |
| Another user on a shared machine using your secrets | Yes: the proxy serves only your user's processes and, on Linux, root's, a root container on the host's network included (a `403` for anyone else) |
| Root                                              | No. See [what it can't stop](limits.md#what-it-cant-stop)               |
| An agent in a container reaching the LAN, the host or a host it wasn't given | Yes, in [sandbox mode](sandbox.md#sandbox-mode): no network but the proxy, default deny |

## How it works

- **Only you.** The loopback port and the host's database relay ports serve
  connections from your own user's processes, host capture's catcher (which
  carries your traffic) and, on Linux, root. The proxy asks the kernel who
  holds the other end (Linux: `sock_diag`; macOS: your own processes'
  sockets). Anyone else gets `403` with the reason, and the log names the
  UID (macOS hides other users' sockets, so there it says "unknown"). They
  can still read the list of bound host names, which host capture's catcher
  asks for: names only.
  Placeholders follow from secret names, so this is what keeps another
  user from spending yours. A forwarder you run (`ssh -L`, a container
  runtime's port forward) connects as you. Sandboxes keep their own
  sockets. On macOS, `STATE/store.sock` takes values from `add` and `set`
  (your user only, by the kernel's peer credentials) and hands none back
  ([storing over SSH](install.md#storing-over-ssh-on-a-mac)).
- Every `CONNECT` to a host **not** bound to a secret is a plain TCP tunnel. The
  proxy never decrypts it, and its CA plays no part.
- A `CONNECT` to a bound host is decrypted with the proxy's own CA, using a
  7-day leaf certificate for that name only. The CA certificate is
  **name-constrained to the bound hosts and the names under them**: clients reject anything else it
  signs, so a leaked CA key can't impersonate the rest of the internet. The
  proxy checks the real server's certificate against the system roots (plus
  `extra_roots`) before any header leaves. Then, for each request:
  - **Destination = the CONNECT target.** The TLS SNI must match it, and the
    `Host` header (or an absolute-form URL) must name it too, or the request
    gets `403`. The upstream connection always goes to the CONNECT target.
    A spoofed `Host` header can't redirect the key, even on a shared CDN.
  - **Strict swap, only where the binding says.** Each secret declares its
    [locations](config.md#where-a-secret-goes): headers (the default), query
    parameters, path templates, JSON pointers, form fields, cookies. The
    placeholder is swapped only as the whole value there. In a header: the
    whole value; `Bearer <p>` or `token <p>`; in `Authorization`, after
    any scheme that carries a token (`SSWS <p>`, `ApiKey <p>`,
    `DeepL-Auth-Key <p>`...) as its whole credential or one parameter
    (`Token token=<p>`, quoted or not), but never for a challenge-response
    or signing scheme (NTLM, Negotiate, OAuth 1; Digest has its own
    [binding](config.md#http-digest)); or the whole password or whole
    username of `Basic` credentials (git over HTTPS: `x-access-token:<p>`
    from a credential helper, or `https://<p>@host/`), with no placeholder
    in the other half. A real value with a colon can't be a username, nor
    one with a space, quote, comma, semicolon or backslash a cookie or an
    `Authorization` parameter: those requests get `403`. The real value is written encoded for its spot
    (percent-encoded in a URL or form, escaped in a JSON string).
  - **Anywhere else: refused in a header or URL, untouched in a body.** A
    placeholder in the URL outside a declared parameter or path, in
    another header or cookie, in a loose form, toward a host bound only to another secret, or
    over plain `http://` (unless its secret
    [opts in](config.md#plain-text-dangerously_allow_plaintext)) gets
    `403` (a bug or an injection attempt). A
    declared name given twice (`?key=<p>&key=x`, in any case) gets `403`
    too: the server and the proxy might read different ones. So does a
    path a server might resolve elsewhere (a `.` or `..` segment, an empty
    one, an escaped `/` or `\`, a dot segment behind `;` parameters or spaces
    like `..;`, a control byte), and a
    cookie inside a quoted value (on any `Cookie` line). In a body, a
    placeholder of a secret the client may not use goes out as it came. In a body, a placeholder
    anywhere but a declared field goes out as the placeholder: servers echo
    bodies (an issue, a gist, a search index), so swapping there would
    publish the real value. A body is read only when a secret bound to the
    host declares a field for its media type (`application/json` or
    `*+json`, `application/x-www-form-urlencoded`, `multipart/form-data`,
    given once), or, for a gRPC method a `grpc` location names, its
    messages one at a time ([gRPC messages](config.md#grpc-messages));
    every other body streams through unread. A form body must
    be strictly form-encoded (a JSON document sent as a form is not), and a
    duplicate on the way to a JSON pointer (`{"auth":[…],"auth":"x"}`)
    swaps nothing.
  - **Multipart forms.** A `form` field is also found in a multipart
    body's text part, `Content-Disposition: form-data; name="<field>"`
    exactly, its whole content the placeholder (no `Content-Type`, or
    `text/plain` in UTF-8), the real value written raw (one with a line
    break gets `403`). The body is read strictly or not at all: an
    unquoted boundary of letters, digits and `'+-._`, CRLF line ends, no
    preamble or epilogue, every `--boundary` in it a delimiter, no folded
    or repeated headers, no `Content-Transfer-Encoding`, no `name*`,
    `filename*`, escapes or `;` inside a quoted name. Werkzeug reads LF
    line ends, a preamble and a quoted boundary, so a proxy that didn't
    would swap where some server reads another field. A file part (any
    `filename`) is never a location: servers keep files and hand them
    back. A field name carried twice, by a file too, swaps nothing. A
    part with no `filename` is a field, `text/plain` included, as Go's
    `mime/multipart`, Werkzeug and the servlet API read it; Rack 1.x may
    keep such a part as a tempfile, so an app there could hand the
    swapped value back as a file.
  - **Body limits.** A body to inspect is read whole before the dial,
    `gzip`, `deflate`, `br` and `zstd` decoded. A swapped body goes out
    decoded, without `Content-Encoding`, with the new `Content-Length`
    (also to HTTP/2 upstreams, and for a chunked upload): coded again, a
    server that ignores the coding and echoes the bytes back would hand
    the client the real value as compressed bits, which no scrub reads.
    Up to 1 MiB (as sent and decoded) it has 30 s; past that it takes one
    of 4 memory slots (waiting up to 30 s) and may grow to 32 MiB, if the
    rest keeps coming at 64 KiB/s (after 5 s) and ends within 2 minutes.
    Past 32 MiB it is spooled, up to `bodies.max_mb` (1 GiB by default,
    [config](config.md)): it takes one of 4 spool slots (waiting up to
    30 s) and goes to a file in the state dir's `spool/` (0700), opened
    0600 and unlinked at once, so a crash leaves nothing (a start sweeps
    what one left between the two). The file holds what the client sent,
    placeholders included, never a real value: the swapped body goes out
    as pieces of the file with each real value, held in memory, between
    them. A spooled body must keep coming at 256 KiB/s, with no time
    limit, and all spooled bodies together stay within `bodies.disk_mb`
    (4 GiB by default) and leave 1 GiB free on that disk. A bigger or
    slower body, one that found no slot or no room, or one in two codings
    or another coding goes out unswapped (a spooled one is swapped at
    its `json` and `form` locations, but never at `json_base64` or in a
    protobuf Secret, which need the body in memory), and the proxy's log says
    `request body not inspected` with the reason (and the config key
    that raises a limit), as does the answer's `Proxy-Status`
    (`secret-proxy; details="request body not inspected: …"`); one that
    stops for 10 s past its pace gets `400`.
    Malformed JSON (invalid UTF-8 and an unpaired `\u` surrogate
    included), a duplicate key, a form field name over 1 KiB, or a
    multipart body that doesn't read strictly or has over 1000 parts:
    unswapped. So is a body whose `Content-Type` names no kind the proxy
    reads (none, two, `text/plain`, a charset other than UTF-8) toward a
    binding that declares a body location (of that kind, for a charset
    or a multipart boundary it doesn't take). The log and `Proxy-Status`
    say so with a fixed token, never text from the body: `invalid-json`,
    `duplicate-key` (at a declared pointer), `malformed-form`,
    `malformed-multipart`, `duplicate-field` (a declared field twice),
    `unread-media-type`, `unread-charset`. Only the client's own
    bindings count, and a malformed body held in memory is noted only
    when it holds one of their placeholders. A WebSocket message gets
    the first two in the log only (its 101 answer has gone by then).
    The finders stream, holding none of the body beyond what they
    compare.
  - **SNI, Host and certificate.** A swap happens only when the client's
    TLS handshake named the bound host (a missing SNI is refused for a
    host name), the `Host` names it, and the upstream's certificate
    verifies for it.
  - **Responses are scrubbed.** The real value (and the base64 token that
    carried it in `Basic`) is rewritten back to the placeholder in response
    headers, 1xx headers, trailers, bodies and upgraded (101) streams; a
    header whose name holds it, in any case, is dropped. The
    scrub streams, catching a value split across reads without stalling SSE.
    (It holds back bytes that could be the start of the value until more
    arrive, so a message ending exactly there waits for the next one.) A
    body the server compresses, asked or not, is decoded first (`gzip`,
    `deflate`, `br`, `zstd`) and reaches the client plain; one in two
    codings at once or an unknown one gets `502`
    (`http_response_content_coding`), since unread it could echo the
    value.
  - **Header names as the server wrote them.** An HTTP/1.1 client gets a
    response's header names in the upstream's case, not Go's canonical
    form, so a client that reads a name case for case (botocore's
    `x-amz-meta-*` user metadata) sees what it would direct. From an
    HTTP/1.1 upstream that is its bytes as they came; an HTTP/2 upstream
    sends every name in lowercase (RFC 9113), so that is its case. The
    names Go's server reads to frame the answer (`Content-Type`,
    `Content-Length`, `Content-Encoding`, `Transfer-Encoding`,
    `Connection`, `Date`, `Trailer`) stay canonical, and so do the proxy's
    own (`Proxy-Status`, `Secret-Proxy-Hint`). An HTTP/2 client gets
    every name in lowercase, as from any HTTP/2 server.
  - **Fail closed.** If the store has no value (empty, missing, locked), the
    request gets `503` and never leaves. It isn't sent on with the placeholder,
    let alone some other value.
- **Errors say what failed.** Every answer the proxy makes itself carries
  an [RFC 9209](https://www.rfc-editor.org/rfc/rfc9209) `Proxy-Status`
  header with the error type and fixed details, and the status that goes
  with it: `dns_error` 502, `dns_timeout` 504, `connection_refused` 502,
  `destination_ip_unroutable` 502, `connection_timeout` 504 (a TLS
  handshake that stalls too), `connection_terminated` 502,
  `tls_certificate_error` / `tls_alert_received` / `tls_protocol_error`
  502, `http_response_timeout` 504, `http_request_denied` 403 for a
  refusal, `http_request_error` 400 for a malformed target,
  `proxy_internal_response` for `503`s it makes; anything else past the
  dial is `http_protocol_error` 502, and an unclassified dial failure
  `destination_unavailable`, kept at 502 (the RFC suggests 503, which
  clients read as "retry later"). A failed `CONNECT`'s
  status alone tells a timeout (504) from the rest, for clients that keep
  nothing else (Node's undici). The details are fixed text, never an
  error's own (which can quote resolver and dialed addresses, certificate
  names or what the client sent), and never a value or header the proxy
  swapped in:
  `Proxy-Status: secret-proxy; error=connection_refused; details="connection refused"`.
  The host's clients also get the whole cause in the body. A gRPC
  client gets every error the proxy makes for its request as a gRPC
  error instead (`PERMISSION_DENIED` for a refusal, `UNAVAILABLE` for a
  `502`, `503` or `504`, `INVALID_ARGUMENT` for a body it couldn't
  read), the cause in `grpc-message` (its first KiB), on an HTTP 200
  with `Proxy-Status`: gRPC clients drop an HTTP error's body.
  When the API itself answers `401` or `403` to a request the proxy swapped
  a secret into, the answer gets a `Secret-Proxy-Hint` header naming the
  secrets and `secret-proxy check NAME`: a wrong or expired stored value,
  or a key without that permission (an upstream's own header of that name
  is dropped).
- **Network changes:** a pooled HTTP/2 connection to an upstream that reads
  nothing for 5 s is pinged, and closed if the ping goes unanswered for 15 s
  (Go's default), so a connection whose route went away (VPN down, Wi-Fi
  roam) leaves the pool instead of holding the next request until the
  5-minute response timeout. A request waiting on it for its answer gets
  `connection_terminated` 502 within those 20 s; one with no body and an
  idempotent method (or an `Idempotency-Key`) is sent once more instead,
  and the proxy's log says so. A request with a body, a timeout or a
  fresh connection's failure is never resent. While the path is up a live
  server answers pings, so a quiet stream or a slow answer is never cut;
  a path down for longer than the ping timeout cuts every stream on that
  connection, a response already streaming mid-body. HTTP/1 has no ping,
  so the kernel watches its upstream connections (Linux and macOS): a
  quiet one is probed every 5 s and dropped once 20 s pass with no
  answer, and one whose sent data goes unacknowledged for 20 s (a
  request written into a dead route) is closed, with the same
  502-or-resend rules. A server that thinks for minutes is fine while
  its kernel answers; on Linux, one that stops reading a large request
  body for 20 s is cut too. CONNECT tunnels keep the system's defaults.
- **Logging:** each use or refusal is one JSON line (time, secret name, host,
  method, path without the query, status). The path is the one the client
  sent, before any swap, with a placeholder shown as its secret's name.
  Values never appear, raw or encoded. The
  [access log](logs.md#logs) adds one line per connection or request.
- **Reload:** the config reloads within 2 s of its mtime changing. A broken
  edit keeps the previous config and is logged once. When the set of bound
  hosts changes, the CA certificate is issued again (same key) into `ca.pem`
  and `bundle.pem` (`add` and `remove` do it right away): a process started
  before that must restart to reach a newly bound host, even one that never
  uses the new secret (its requests there are intercepted now). Node and
  long-running Python read their CA file once; `doctor` lists the programs
  that started before the CA's last issue (pid, name, start time),
  secret-proxy's own aside: none reaches a host through the proxy, and the
  proxy signs with the CA as last issued.
