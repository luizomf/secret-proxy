# Config reference

Part of the [secret-proxy docs](README.md).

## Config

```json
{
  "listen": "127.0.0.1:3128",
  "store": "keychain",
  "no_proxy": ["localhost", "127.0.0.1", "::1"],
  "extra_roots": ["~/ca/acme-root.pem"],
  "secrets": [
    {
      "name": "ACME_API_KEY",
      "placeholder": "acme-proxymanaged-000000000000",
      "hosts": ["api.acme.example", "*.api.acme.example:8443"],
      "headers": ["X-Api-Key"],
      "check_url": "https://api.acme.example/v1/me"
    }
  ]
}
```

| Field          | Meaning                                                                                                     |
| -------------- | ----------------------------------------------------------------------------------------------------------- |
| `listen`       | Keep it on loopback. Local connections are served only from your user; a client on another machine can't be identified, so off loopback anyone who reaches the port can use the bound secrets |
| `store`        | `keychain` (macOS login Keychain via `/usr/bin/security`), `keychain-acl` (macOS, [Install](install.md#a-keychain-that-doesnt-print-keychain-acl)), `systemd-creds`, or `dir:/path` (one file per secret, mode 600) |
| `no_proxy`     | Goes into `NO_PROXY` for opted-in processes. The default is loopback only. Add your agent's own API (say `"api.example.com"`; `".example.com"` for every name under it) and the agent keeps working while the proxy is down. The list replaces the default, so keep the loopback names in it: without them, clients send local calls to the proxy too. An entry that covers a host a secret is bound to is left out, so that key is swapped (and the rest under that entry goes through the proxy too; a loopback entry stays, whatever is bound there) |
| `extra_roots`  | Extra PEM files (for example a private home CA): trusted by the proxy toward bound hosts, and added to `bundle.pem` for clients. They vouch for the servers that receive real keys, so use CAs name-constrained to your own names (or that you fully control) |
| `name`         | The environment variable name, and the item name in the store: letters, digits and `_` only                 |
| `placeholder`  | 16+ characters, unique. Keep the real key's prefix and length so clients that check the format accept it. `add` generates one (below) |
| `hosts`        | Exact names or `*.suffix` (host names, not URLs); port 443 unless given. `*.x.com` matches `a.x.com`, not `x.com` or `evilx.com` |
| `headers`      | Headers the swap may happen in (`Authorization` forms: [How it works](how-it-works.md#how-it-works)). Optional when another location is given        |
| `query`, `path`, `json`, `json_base64`, `form`, `cookie`, `grpc` | Optional: the other [locations](#where-a-secret-goes) the placeholder may stand in |
| `scope`        | Optional path templates without `{}` (`["/oauth/token"]`): the secret is swapped only on requests whose path matches one ([below](#where-a-secret-goes)) |
| `check_url`    | Optional: a cheap authenticated `GET` for `secret-proxy check` (on a [SigV4](sigv4.md#checking-a-pair) key id, check signs it with the placeholders) |
| `check_method`, `check_body`, `check_content_type` | Optional, with `check_url`: the request check sends there, for an API no `GET` reaches auth on: `HEAD`, or `POST` with a body (64 KiB at most) and its media type. The request without the key goes the same way, so `check_body` holds no placeholder. A gRPC answer's `grpc-status` counts: `UNAUTHENTICATED` in an HTTP 200 fails the check |
| `oauth`, `issued_by`, `rotate` | Optional, one per secret: a [token](tokens.md#tokens-oauth-token-exchange-rotation) an OAuth server issues, or a key an API creates (`issued_by` `store`) |
| `seal`         | Optional: URLs of GitHub's secret PUTs where the proxy [seals the value](tokens.md#github-secrets-sealed-boxes) for the client |
| `jwt`          | Optional: the value is a private key, and the placeholder a [JWT the proxy signs](tokens.md#self-signed-jwts-github-apps-apns-app-store-connect) with it |
| `totp`         | Optional, `{}` or `{"algorithm": "SHA256", "digits": 8, "period": 60, "reuse": true}`: the value is an authenticator seed, and the placeholder its [current code](tokens.md#totp-codes-2fa-logins) |
| `digest`       | Optional, `{"username": "U"}`: the value is U's [HTTP Digest](#http-digest) password, the placeholder what the client logs in with |
| `azure`, `oci`, `hmac`, `ntlm` | Optional, one per secret: the value [signs requests or answers a login](signers.md#signatures-and-logins-past-sigv4-azure-oci-hmac-ntlm) (Azure Storage Shared Key, OCI, a declared HMAC, NTLM), and the placeholder is what the client signs with |
| `sandbox_only` | Optional, `true`: only [sandboxes](sandbox.md#sandbox-mode) that list it may use it ([Sandboxes](sandbox.md#sandbox-mode))                           |
| `explicit_only` | Optional, `true` (or `add -explicit-only`): swapped only for programs that use the proxy on purpose (`HTTPS_PROXY`, a sandbox), never for a connection host capture brought in |
| `dangerously_allow_plaintext` | Optional, `true`: the value may cross the network in clear, for a server that can't do TLS ([below](#plain-text-dangerously_allow_plaintext)). Read that section first |
| `bodies`       | Optional, top level: `{"max_mb": 1024, "disk_mb": 4096, "sign_mb": 32}`, the biggest request body the proxy reads to swap in it (MiB, 32 up to 1048576; past 32 MiB it is [spooled to disk](how-it-works.md#how-it-works), placeholders only) and how much disk all spooled bodies may take at once (at least `max_mb`); a bigger body goes out unswapped. `sign_mb` (1-256) is the biggest body held in memory to hash or sign it: a [SigV4](sigv4.md) request that declares no payload hash, an [HMAC](signers.md#signatures-and-logins-past-sigv4-azure-oci-hmac-ntlm) over `{body}`; a bigger one is refused. Each such request holds its own, so requests at once hold up to their number times `sign_mb`: a sandbox alone up to `max_conns` × 16 (HTTP/2 streams per connection) × `sign_mb`. Whatever `sign_mb` says, an HMAC over a body the proxy spooled to disk to look for a placeholder (past 32 MiB, when the host has a `json` or `form` location for its media type, swapped or not) and a SigV4 body swap past 32 MiB are refused, saying so. Absent: those defaults. Binaries older than `sign_mb` refuse a config with it |
| `access_log`   | Optional, top level: `{"max_mb": 10, "keep": 1}`, when each [access log](logs.md#logs) file rotates (MiB, 1-1024) and how many older files it keeps (0-20). A sandbox may set its own. Absent: those defaults |

### Where a secret goes

A binding lists the places the proxy may swap its placeholder; at least one.
The placeholder must be the whole value there.

```json
{
  "name": "MAPS_KEY",
  "placeholder": "mk-proxymanaged-0000000000000",
  "hosts": ["maps.example.com"],
  "query": ["key"],
  "path": ["/bot{}/**", "/hooks/*/{}"],
  "json": ["/client_secret", "/auth/0/key"],
  "form": ["client_secret"],
  "cookie": ["session"]
}
```

| Kind      | Value                    | Swaps                                                                                     |
| --------- | ------------------------ | ----------------------------------------------------------------------------------------- |
| `headers` | header names             | the header's value (`<scheme> <p>`, `Token token=<p>` and `Basic` forms included)           |
| `query`   | parameter names          | `?key=<p>`; the real value percent-encoded                                                |
| `path`    | path templates           | the segment with `{}`: `/bot{}/**` matches `/bot<p>/sendMessage`. `*` is one segment, a last `**` any rest, other text literal |
| `json`    | JSON pointers (RFC 6901) | the string at that pointer in an `application/json` (or `*+json`, or AWS's `x-amz-json-1.0`/`1.1`) body, JSON-escaped        |
| `json_base64` | JSON pointers        | the string at that pointer when it is the placeholder in base64 ([below](#base64-values)): Kubernetes Secret `/data/KEY`, Google Secret Manager `/payload/data`, AWS KMS `/Plaintext`, Pulumi's `/plaintext` |
| `form`    | field names              | the field in an `application/x-www-form-urlencoded` body, or a text field of a `multipart/form-data` one (never a file part) |
| `cookie`  | cookie names             | that cookie's value in the `Cookie` header (cookie characters only)                       |
| `websocket` | JSON pointers          | the string at that pointer in the first message the client sends on a WebSocket (APIs that authenticate after connecting) |
| `grpc`    | method path, field numbers | the string or bytes field at those field numbers in a gRPC request message to that method: `/pkg.Service/Method/2/1` ([below](#grpc-messages)) |
| `digest`  | `{"username": "U"}`      | an `Authorization: Digest` login as U whose client used the placeholder as the password: the proxy answers the challenge again with the real one ([below](#http-digest)) |

Where servers could read a spot differently, nothing is swapped: a name
given twice (in any case; a JSON key too, which Go's `encoding/json` binds
case-insensitively), a parameter name written other than as declared or
as `url.QueryEscape` writes it (nginx reads `k%65y` as another name), a
cookie inside a quoted value, after a tab, in a header with a space inside
or after a pair, or in a request with more than one `Cookie` line
(Werkzeug joins them with `,`), a form field the query also names (the
servlet API and Flask's `values` read the query's first), a body whose
`charset` isn't UTF-8, a
path segment that is only `;` parameters (Tomcat drops it). A real value
with `/` or `\` can't go in a path segment (escaped, nginx and Werkzeug
still split on it; Tomcat answers 400). `just rig` checks these against
real servers.

### Base64 values

APIs that take bytes take them in base64: `kubectl create secret generic
--from-literal`, `gcloud secrets versions add`, `aws kms encrypt`,
`pulumi config set --secret`. A `json_base64` pointer (`add -json-base64
/data/token`) swaps the placeholder there when the decoded value is
exactly the placeholder, or it and one trailing newline (`echo` adds it;
the real value gets it too). The real value goes back in the client's
alphabet (`-_` for the URL one) and padding; binary values are fine. A
decoded value that holds the placeholder with anything else around it
(`KEY=<p>`), base64 split over lines, or a key given twice is refused
(`403`, nothing sent): the server would store the placeholder, and
nothing would tell you. A value without the placeholder goes as it came.
For a Kubernetes API, give it a `scope` too, so the swap stays on
Secrets (a ConfigMap or a Pod's env would publish the value):

```json
{"name": "APP_TOKEN", "placeholder": "at-proxymanagedAPPTOKEN000000000",
 "hosts": ["k8s.example.com:6443"], "scope": ["/api/v1/namespaces/*/secrets/**"],
 "json_base64": ["/data/token"], "json": ["/stringData/token"]}
```

- A CRC32C beside the value (Secret Manager's `payload.dataCrc32c`, Cloud
  KMS's `plaintextCrc32c`: the name with `Crc32c` or `_crc32c` appended,
  a number or a decimal string) is recomputed when it is the
  placeholder's checksum; any other checksum is refused.
- kubectl 1.36 sends a Secret it creates as Kubernetes protobuf: there the
  `json_base64` pointers `/data/KEY` and `json` pointers `/stringData/KEY`
  name the Secret's entries, under the same rules (one secret per Secret
  sent that way). A `stringData` entry is text: a value that isn't UTF-8
  is refused there. On a host where such a secret is bound (a
  `json_base64` pointer, or a `json` one under `/stringData/`), the proxy
  asks for answers in JSON instead of protobuf.
- Answers from the secret's hosts read the base64 of the real value (either
  alphabet, padded or not, with or without the newline, and as a server
  escapes it: `%2F`, `\/`, `\u002b`) as the placeholder's, on every
  request, not only the one that sent it: such an API hands the value
  back (`kubectl get secret -o yaml`, a Decrypt, the apiserver's answer to
  a `stringData` create). A store that can't say what it holds (locked)
  gets `503` with nothing sent, since the answer couldn't be scrubbed.
- On a SigV4 request (`aws kms encrypt`) the proxy checks the client's
  signature over the body sent, then signs the swapped body
  ([SigV4](sigv4.md)). A compressed body goes out decoded, as every
  swapped body does, and is signed so; a client whose signature lists
  `content-encoding` is refused, since that header won't go out. A body
  swap in a SigV4 body past 32 MiB is refused.
- Only JSON bodies (and kubectl's protobuf Secret) up to 32 MiB are read
  for `json_base64`: a multipart text field, or a body spooled to disk
  past that, goes out with it as it came (for a spooled one, the log and
  the answer's `Proxy-Status` say `request body not inspected`). The body
  is read as strictly as for `json` (invalid UTF-8 or an unpaired `\u`
  surrogate swaps at neither).

`websocket` reads only the first data message, and only when it is one
masked text frame of 1 MiB at most (pings may come before it): a binary,
fragmented, compressed or longer first message, or a later one, goes as
it came. With `"websocket_every": true` (`add -websocket-every`) it
reads every such message: an API that authenticates again mid-stream, or
sends its init late. Later messages carry only those secrets; frames
between them (binary, fragmented, over 1 MiB) go as they came. Turn it on
only where the server can't store or echo that field: any message with
the pointer, of any type, gets the real value. Its value is read before the upgrade (missing: `503`, nothing
sent), and the grant is checked again when that message arrives (a
secret removed or changed meanwhile: no swap). The proxy offers the
server no extensions (no `permessage-deflate`), so every frame stays
readable for the response scrub, which rewrites each server frame whole
with its new length; a server that agrees to one anyway gets `502`. On a
WebSocket that carries a secret, a server frame over 16 MiB, a masked
one, or a control frame the scrub would take past 125 bytes closes the
connection rather than pass unread. Only HTTP/1.1 upgrades: a WebSocket
over HTTP/2 (RFC 8441) isn't offered, so clients open theirs over
HTTP/1.1. A value split across two of the server's frames isn't scrubbed. Not on a
token secret (`oauth`, `issued_by`, `rotate`, `jwt`) or a `totp` one: the
message would carry what's stored, not the token or code.

`scope` narrows all of them to some paths: `"scope": ["/oauth/token"]` keeps
a `client_secret` field from being swapped on the host's other endpoints
(where an app's settings might store or echo it). Outside its scope the
placeholder is refused in a header or the URL and left as it is in a body.
A host whose other endpoints take that field name deserves one. A `check_url`
must fall inside the scope.

Placeholders used outside headers take letters, digits and `-._~` only
(`add`'s always do). `secret-proxy check` puts the placeholder in the first
header, else the first query parameter, else the first cookie; a secret with
only body or path locations can't be checked with a `GET`, so the config
refuses a `check_url` on one.

`add`'s placeholder is a vendor tag the key starts with, then
`proxymanaged`, the name, and padding to the key's length, using the key's
letter case and digits. Tags on a fixed list (`hf_`, `ghp_`, `sk-proj-`,
`github_pat_`, `xoxb-`, ...) are kept by default: piped, silently; on a
terminal, after a `[Y/n]` question. Another start that looks like a tag is
offered on a terminal (described, never shown), default no, since it may be
part of a random key; piped, it's dropped. `-prefix P` sets one (ending in `-` or
`_`, 10 characters at most). The placeholder depends only on that prefix,
the length and which character classes occur, never on the rest of the key:
two keys of the same shape get the same placeholder. When it would overlap
another, a counter replaces the end of the padding.

### gRPC messages

The Google Cloud client libraries speak gRPC by default: their requests
carry protobuf messages, not JSON. A `grpc` location (`add -grpc`) names
a field of one method's request messages: the method's path, as the
client calls it, then the field numbers down to the value, read off the
method's `.proto` (the proxy needs no `.proto` file):

```json
{"name": "DB_PASSWORD", "placeholder": "dp-proxymanagedDBPASSWORD00000",
 "hosts": ["secretmanager.googleapis.com"],
 "grpc": ["/google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion/2/1"],
 "json_base64": ["/payload/data"]}
```

```python
client.add_secret_version(parent=secret, payload={"data": os.environ["DB_PASSWORD"].encode()})
```

`AddSecretVersionRequest.payload` is field 2 and `SecretPayload.data` its
field 1, hence `/2/1`; the `json_base64` pointer covers the REST transport
(`gcloud`). Cloud KMS's `Encrypt` takes the plaintext at
`/google.cloud.kms.v1.KeyManagementService/Encrypt/2`.

- The field must hold exactly the placeholder, or it and one trailing
  newline (the real value gets it too). The placeholder beside anything
  else there is refused (`PERMISSION_DENIED`, nothing sent), and so is
  the placeholder there when it may not be swapped (outside the scope, a
  sandbox not granted it, plain http), with the fix; anywhere else in a
  message it goes as it came.
- Every field on the way is given once: a message field twice (protobuf
  merges them), the value twice (the server keeps the last), or a
  message that doesn't parse (a group included) swaps nothing, noted. A
  repeated field can't be picked by index.
- A CRC32C beside the value (Secret Manager's `data_crc32c`, KMS's
  `plaintext_crc32c`) that is the placeholder's checksum is recomputed
  for the real value. Without the `.proto` the proxy goes by the value:
  any number beside the field equal to the placeholder's checksum gets
  the real value's, whichever field the client put it in.
- Up to 10 field numbers; one secret's locations for a method can't lie
  inside each other (`/2` and `/2/1`).
- Messages are read one at a time, each whole (16 MiB at most), and each
  goes on once read, so client and two-way streams keep working. A
  compressed one (`gzip`, `deflate`, `zstd`) is decoded; swapped, it goes
  on uncompressed, else as it came. In another coding, past 16 MiB, or with a framing the
  proxy can't follow, a message goes on as it came, and so does the rest
  of the call; the log and, when the answer's headers haven't gone yet,
  its `Proxy-Status` say `request body not inspected`. A refused message
  ends the call: a gRPC error when the answer hasn't begun, else the
  stream is cut. The server's status (trailers, a gRPC-Web trailer
  frame, a trailers-only answer) waits for a message still arriving to
  be judged, so a refused call never ends in the server's OK, even from
  a server that answers before it reads; one that doesn't finish
  arriving within 10 s cuts the call. What the client sends after the
  server's status goes nowhere. A message the client cut short goes on
  as it came, and the call fails there.
- `application/grpc` (and `+proto`) and gRPC-Web's binary form are read;
  gRPC in JSON (`+json`) and gRPC-Web text aren't. An answer in gRPC-Web
  text (base64) from the secret's hosts can't be scrubbed: `502`
  (`UNAVAILABLE` to a gRPC client), nothing passed on.
- The value is read before the call goes (a store that can't give it:
  `UNAVAILABLE`, nothing sent), and answers from the secret's hosts read
  it as the placeholder, base64 included, as for `json_base64`. An answer
  message carrying the value (`AccessSecretVersion`) decodes only when the
  placeholder has the value's length ([Fine print](limits.md#fine-print)).
- Not with `totp` (each call to the method would spend a code), nor on a
  token secret (`oauth`, `issued_by`, `rotate`, `jwt`) or a SigV4 key:
  a message carries a stored value. Refused on a request a signing
  binding (`sigv4`, `azure`, `oci`, `hmac`) signs: the signature would
  cover the unswapped messages.
- Python's `grpcio` trusts `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, which
  `env` sets ([Commands](commands.md)).

### HTTP Digest

Some APIs log in with HTTP Digest (MongoDB Atlas's Admin API, appliances,
cameras): the client never sends the password, only a hash of it over the
server's challenge. Give the client the placeholder as the password; the
proxy checks the hash was made from the placeholder and puts the one the
real password gives in its place.

```sh
printf '%s' "$PRIVATE_KEY" | secret-proxy add -host cloud.mongodb.com -digest "$PUBLIC_KEY" ATLAS_KEY
curl --digest -u "$PUBLIC_KEY:$ATLAS_KEY" https://cloud.mongodb.com/api/atlas/v2/groups
```

```json
{"name": "ATLAS_KEY", "placeholder": "...", "hosts": ["cloud.mongodb.com"],
 "digest": {"username": "PUBLIC_KEY_VALUE"}}
```

- Any Digest client works (curl `--digest`, Python requests'
  `HTTPDigestAuth`, a browser): it does the `401` round trip itself, and
  the proxy keeps no state between requests.
- MD5, SHA-256 and SHA-512-256, `-sess` or not, `qop=auth` or none,
  `userhash` too. The `uri` it answers for must be the request's own path
  and query, and the request carries one `Authorization` header.
- Where the secret could be swapped, a login as its username the proxy
  can't answer (`qop=auth-int`, which hashes the body; another algorithm;
  another `uri`) gets `403` saying why. Elsewhere, and a login as another
  user or hashed from another password, goes out as it came.
- The password never travels, so a digest secret has no other location.
  Its placeholder doesn't follow the password's shape.
- What the server sends back from the real password reads as the
  placeholder's: an echoed `response`, and `Authentication-Info`'s
  `rspauth`, so a client that checks it still passes. An echo of the
  password itself does too, which makes a short one guessable by a client
  that sends guesses for the server to echo: use the strongest password
  the device takes.
- `check_url` works: `check` asks, then answers an MD5, SHA-256 or
  SHA-512-256 challenge (qop `auth` or none) with the placeholder.

### Client certificates (mTLS)

A secret can be a client certificate's private key. The proxy presents the
certificate to the secret's hosts when they ask for one; the client holds
neither the certificate nor the key.

```json
{ "name": "KUBE_ADMIN", "hosts": ["k8s.example.com:6443"],
  "client_cert": "kube-admin.crt", "server_ca": "cluster-ca.pem" }
```

- `client_cert` is the certificate (PEM, chain allowed), relative to the
  config's folder. It's public; a file with a private key in it is
  refused. A renewed file applies at the next request; with a new key,
  replace the file first, then `set` the key (`503` in between).
- The value is the private key, piped (a prompt can't take several
  lines): `secret-proxy set KUBE_ADMIN < client.key` (PEM: PKCS #8,
  PKCS #1 or SEC 1; RSA, ECDSA or Ed25519; unencrypted), or a
  kubeconfig's `client-key-data` as it is. It must belong to the
  certificate. `add KUBE_ADMIN -client-cert kube-admin.crt -host ... <
  client.key` writes the entry and stores the key in one go.
- `server_ca` (optional) is the CA that signs the hosts' own certificates
  when it's private, like a cluster's. It alone vouches for them on
  requests that present the certificate, and for nothing else; prefer it
  to `extra_roots`, which every bound host and `bundle.pem` trust.
- The client sends nothing for it: every request to its hosts from a
  client that may use it (within its `scope`) presents it. Hence: never
  on a connection host capture brought in (`explicit_only` is implied: a
  browser could be led there by any page); a TLS handshake that didn't
  name the host gets `403`; a key that's missing or isn't the
  certificate's gets `503`.
- Several for one host (two accounts on one cluster): the client picks
  one with the header `Secret-Proxy-Cert: <its placeholder>` (`add` gives
  each one; `secret-proxy env` exports it under its name, so `curl -H
  "Secret-Proxy-Cert: $KUBE_ADMIN"`). The proxy strips the header. With
  two that apply and no header, the request gets `403` saying how to
  pick; a header naming one that can't go there (another host, out of
  scope, not granted, a captured connection) gets `403`, never another
  certificate. Its placeholder anywhere else is refused like any other.
  A client that can't add a header (kubectl) keeps one per host and path.
- Each client gets its own upstream connections per certificate, never
  shared with requests that don't present it. The access log names the
  secret on each request it was offered for (the server may not have
  asked).
- Revoking it means `remove` (or a fixed file): a certificate file that
  goes missing or unreadable makes the reload fail, and the proxy keeps
  the last good config. A server that asks for the certificate only after
  the handshake (TLS renegotiation, TLS 1.3 post-handshake auth) gets
  none.

Kubernetes, from a kubeconfig that uses a client certificate:

```sh
kubectl config view --raw -o jsonpath='{.users[0].user.client-certificate-data}' | base64 -d > kube-admin.crt
kubectl config view --raw -o jsonpath='{.users[0].user.client-key-data}' | secret-proxy set KUBE_ADMIN
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > cluster-ca.pem
```

The agent's kubeconfig names the same server, `certificate-authority:` the
proxy's `bundle.pem`, and a user with a dummy token (`token: unused`):
with no credentials at all kubectl stops to ask for a username, and the API
server authenticates the certificate before it looks at a token.

### Plain text (`dangerously_allow_plaintext`)

By default a real value crosses the network only inside checked TLS: a
placeholder on plain `http://` gets `403`, and a database or mail
binding whose login carries the password itself refuses `"tls": "off"`.
The fix is TLS, with a private CA if you like (`extra_roots`, or a
database binding's `server_ca`). For a device that can't do TLS at all
(an old NAS, a router, a broker on the LAN), a secret can opt in:

```json
{ "name": "NAS_TOKEN", "placeholder": "nas-proxymanaged0000000000", "hosts": ["nas.lan:80"],
  "headers": ["Authorization"], "dangerously_allow_plaintext": true }
```

What it means: the real value crosses in clear. Anyone on the path reads
it (every device on that network, and for a public host every network
between you and it), and whatever answers in the server's place (a
spoofed name, an ARP or DNS trick) gets it: without TLS the proxy can't
tell who it talks to. Rotate the value if the network isn't yours.

It is the one consent for that secret; nothing asks again:

- **HTTP:** a plain `http://` request, sent to the proxy as a forward
  proxy request (`HTTP_PROXY`; a `CONNECT` tunnel to the port is still
  taken for TLS), to a host and port the secret is bound to is swapped,
  and its answer scrubbed, as over https (bodies, Digest, the other
  signers and WebSocket messages included; NTLM is https-only, as it
  needs the connection). The binding names a port other than 443: a
  host without one, or with 443, always means https, so a client can't
  downgrade it with `http://nas.lan:443/`. Only 443 is held to https:
  an https binding on another port (`:8443`) of the same secret takes
  `http://` too. So bind `nas.lan:80` (or the port it serves on) in a
  secret of its own, and the key covers nothing else (`doctor` warns
  when a secret with it has more than one binding, or when it does
  nothing). A host the secret isn't bound to stays refused,
  and another secret bound to the same host without the key keeps its
  refusal: its value never crosses. No client certificate over plain
  http (it needs TLS). `check_url` stays https-only, so `check` can't
  test a secret bound only to port 80.
- **Tokens from a plain answer:** a `rotate` secret with the key
  refreshes over plain `http://` too, and an `issued_by` endpoint on a
  port other than 443 answers over it when the secret it fills has the
  key (the URL keeps `https://`; its port, as in
  `https://nas.lan:80/v1/keys`, is where the plain request goes). An
  endpoint whose secret lacks the key stays refused before anything is
  sent; where an answer fills several secrets (a key pair, two bindings
  of one endpoint), each needs it. **The risk:** anyone on the path can
  forge that answer. The proxy stores the forged value (or mints a
  placeholder for it) and sends it to the secret's hosts from then on;
  for `rotate`, the real refresh token is lost. Each such place gets a
  warning at load and in `doctor`, and the log warns each time a value
  is taken from a plain answer off this machine.
- **Databases:** `"tls": "off"` becomes valid for `ldap` (a simple bind
  in clear, no StartTLS), `mssql` (PRELOGIN says encryption isn't
  supported; a server that requires it is refused) and AMQP, MQTT and
  Kafka PLAIN off loopback. With `allow_cleartext`, Postgres and MySQL
  (`mysql_clear_password`) send the password itself over `off` too.
  Postgres, MySQL, Redis and MongoDB take `off` without the key, as they
  always did.
- **Mail:** `smtp`, `imap` and `pop3` blocks take `"tls": "off"`: SMTP
  `AUTH PLAIN` or `LOGIN`, IMAP `AUTHENTICATE PLAIN` or `LOGIN`, POP3
  SASL `PLAIN` or `USER`/`PASS`, with no STARTTLS. The server must accept
  a plain sign-in (an IMAP server that says `LOGINDISABLED` won't).

Every binding whose value crosses a network in clear (this key's, and
any database binding with `tls` `off`) gets a warning line in the
proxy's log each time it loads the config, one in a mail relay's log
when it starts and again at a sign-in that finds its accounts'
crossings changed (it reads the config each time), and a ⚠️ in
`doctor`. The warning is louder for a public
host than for a private one: loopback, RFC 1918, CGNAT (100.64/10), ULA
and link-local addresses, and single-label, `.local`, `.lan`,
`.home.arpa` and `.internal` names count as private, by name or address
alone (no DNS: a public name that resolves to a LAN address is warned as
public, and so is a single label of digits or `0x` hex, which resolvers
read as an address). Loopback (`localhost` or a loopback address)
crosses no network and gets no warning. Warnings never block anything or
change `doctor`'s exit status.

Real values are read when a request needs them and cached in memory for a
minute. They never go into arguments, environment variables or logs.
