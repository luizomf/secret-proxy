# Signatures and logins past SigV4 (Azure, OCI, HMAC, NTLM)

Part of the [secret-proxy docs](README.md).

Some keys never travel: the client signs each request with them, or
answers a login challenge. The proxy handles these as it does
[SigV4](sigv4.md) and [Digest](config.md#http-digest). The client signs
with the placeholder. The proxy checks the signature with the
placeholder, then signs the request again with the real value as it
leaves, over the request as sent upstream (other swaps included). A
signature in the secret's form that doesn't verify with the placeholder
is refused (`403`, saying why) wherever the secret could be used. Any
other signature goes out as it came. None of these secrets has another
location (`json_base64` and `seal` included) or a `totp` block, and one
signs at most once per request: a request whose signatures verify with
the placeholders of two HMAC secrets is refused (`403`), since the
second would go out signed with its placeholder.

A signed date has to be within 15 minutes of the proxy's clock. The
proxy re-signs the moment the request leaves, so a client's clock skew
counts and the proxy's own adds nothing. When upstream sends the
proxy's signature back, the client sees its own.

## Adding one, and checking it

`add` writes each kind in one command, with a placeholder of the right
shape, and prints how the client uses it:

```sh
printf '%s' "$KEY" | secret-proxy add -azure myaccount -host myaccount.blob.core.windows.net AZURE_STORAGE_KEY
secret-proxy add -oci ocid1.tenancy.oc1..aaa/ocid1.user.oc1..bbb -host objectstorage.sa-saopaulo-1.oraclecloud.com OCI_KEY < key.pem
printf '%s' "$SECRET" | secret-proxy add -hmac-param signature -hmac-message '{query}{body}' -hmac-timestamp param:timestamp -host api.binance.com BINANCE_SECRET
printf '%s' "$PASSWORD" | secret-proxy add -ntlm 'CORP\svc-agent' -host intranet.example.com WIN_PASSWORD
```

- Each kind goes alone, with no `-header`, `-json-base64`, `-totp` or
  other location (`-host`,
  `-scope`, `-check`, `-sandbox-only`, `-explicit-only` and `-replace`
  still apply). The other `-hmac-*` flags are the fields of the table
  below: `-hmac-header`, `-hmac-prefix`, `-hmac-alg`, `-hmac-key`,
  `-hmac-encoding`, `-hmac-timestamp-format`. An OCI key is piped, never
  typed at a prompt. Later changes of value go through `set`. An HMAC
  placeholder reads `proxymanaged` (a `base64` key's in its text; a
  `hex` key can't spell it, so it is in the bytes only).
- `check NAME` signs, or logs in, with the placeholder as the client
  would, through the running proxy, and reports the server's answer. Its
  `check_url` has to answer `200` to a signed `GET` (no other
  `check_method`): a container list
  (`?comp=list`), OCI's namespace (`/n/`), a signed read-only endpoint,
  a page behind the login. Azure signs Shared Key (the Table form on a
  `table` host). OCI signs `date`, `(request-target)` and `host`, and
  needs `tenancy` and `user` in `oci` for its `keyId` (`add -oci` writes
  them; without them check says what to add). HMAC adds the timestamp
  and the placeholders of the host's header bindings (an API key beside
  the signature). NTLM logs in, then sends the request on the logged-in
  connection.

## Azure Storage Shared Key

```json
{"name": "AZURE_STORAGE_KEY", "placeholder": "<base64, 64 bytes>",
 "hosts": ["myaccount.blob.core.windows.net", "myaccount.table.core.windows.net"],
 "azure": {"account": "myaccount"}}
```

- The value is the account key (base64), and the placeholder a base64
  key of its own (`add -azure` makes one; by hand,
  `head -c 64 /dev/urandom | base64`). Give the SDK the
  placeholder as the account key (`AccountName=myaccount;AccountKey=$AZURE_STORAGE_KEY`).
- `SharedKey` and `SharedKeyLite`, in the Blob, Queue and File forms and
  the Table form. Only a request for `account` is checked; another
  account's goes out as it came.
- Bodies stream through unread (the signature covers `Content-Length`
  and `Content-MD5`, not the body), so uploads of any size work. A Shared
  Key request whose body a binding would swap is refused: the swap would
  change the length the signature covers.
- SAS: a URL the agent signs with the placeholder (the SDK's
  `generate_*_sas` given it as the account key) and sends through the
  proxy is signed again with the real key: account and service SAS, for
  Blob (`dfs` too), File, Queue and Table. One that doesn't verify with
  the placeholder (signed with the real key outside the proxy) goes as it
  came, and so does a user delegation SAS (`skoid`). One the placeholder
  made but the server could read otherwise is refused by name: a signed
  field twice, a control character in one, an escaped `sig` name. A SAS
  handed to
  someone who never touches the proxy has to be signed with the real
  key, outside it ([Limits](limits.md#limits)).

## OCI request signing

```json
{"name": "OCI_KEY", "placeholder": "<base64 PKCS#8 DER of a throwaway RSA key>",
 "hosts": ["objectstorage.sa-saopaulo-1.oraclecloud.com"],
 "oci": {"tenancy": "ocid1.tenancy.oc1..aaa", "user": "ocid1.user.oc1..bbb"}}
```

- The value is the API signing key. `secret-proxy set OCI_KEY < key.pem`
  takes the PEM and stores it as one line. The placeholder is a throwaway
  RSA key in the same one-line form:
  `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER | base64`.
  To give it to the SDK, turn it back into a PEM
  (`printf -- '-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n' "$(printf %s "$OCI_KEY" | fold -w 64)"`).
- `tenancy` and `user` are optional: the OCIDs of the SDK's config, for
  `check`'s `keyId`. `add -oci` writes them and prints an SDK config for
  the placeholder key.
- The `keyId`'s fingerprint can be the placeholder key's (what the SDK's
  config computes from it) or the real one's. The proxy writes the real
  key's either way.
- `rsa-sha256` only (OCI signs nothing else). The signature has to cover
  `date` or `x-date`, and may cover no pseudo-header but
  `(request-target)` and no header that doesn't reach the server as sent.
  OCI's `x-content-sha256` is the client's to compute and stays as it
  was; the body streams through.

## A declared HMAC (exchanges, webhooks)

APIs that sign with a shared secret in a shape of their own get a
declared one: where the signature goes, and what it covers.

```json
{"name": "BINANCE_SECRET", "placeholder": "...", "hosts": ["api.binance.com"],
 "hmac": {"param": "signature", "message": "{query}{body}", "timestamp": "param:timestamp"}},
{"name": "OKX_SECRET", "placeholder": "...", "hosts": ["www.okx.com"],
 "hmac": {"header": "OK-ACCESS-SIGN", "encoding": "base64",
          "message": "{header:OK-ACCESS-TIMESTAMP}{method}{uri}{body}",
          "timestamp": "header:OK-ACCESS-TIMESTAMP"}},
{"name": "HOOK_SECRET", "placeholder": "...", "hosts": ["hooks.example.com"],
 "hmac": {"header": "X-Hub-Signature-256", "prefix": "sha256=", "message": "{body}"}}
```

| Field       | Value |
| ----------- | ----- |
| `header`, `param` | where the signature goes (one of them); a `param` is in the query or in a form-encoded body (python-binance signs a GET in its query and a POST in its body) |
| `prefix`    | what precedes it in the header (`sha256=`) |
| `message`   | what is signed: text with `{method}`, `{host}`, `{path}` (as sent), `{query}` (raw, without the signature param), `{uri}` (path, then `?query`), `{body}` (as sent, without the signature param when that is in it) and `{header:NAME}`; `{{` and `}}` are literal braces |
| `alg`       | `sha256` (default), `sha384`, `sha512`, `sha1` |
| `key`       | how the value is the key: `raw` (default), `base64`, `hex`; the placeholder must decode the same way |
| `encoding`  | of the signature: `hex` (default, the client's case kept), `base64`, `base64url` |
| `timestamp` | `header:NAME` or `param:NAME`, a time the message covers (Unix seconds, milliseconds or microseconds, an HTTP date or RFC 3339); the proxy signs only a request dated within 15 minutes. A param is read only where the message signs it: the query with `{query}` or `{uri}`, a form body with `{body}` |
| `timestamp_format` | how `check` writes the timestamp: `unix_ms` (default), `unix`, `iso`; with `timestamp` |

- An API key that travels beside the signature is an ordinary binding:
  swapped first, so a message that covers it covers the real one.
- A message with `{body}` reads the body of a request that carries the
  signature, up to 32 MiB (`bodies.sign_mb`; past that, refused); a
  request without one streams through unread. A `json` or `form` swap in
  that body happens before signing. A form body past the cap still goes
  upstream whole.

## NTLM (Windows logins)

```json
{"name": "WIN_PASSWORD", "placeholder": "nt-proxymanaged...",
 "hosts": ["intranet.example.com"], "ntlm": {"username": "svc-agent", "domain": "CORP"}}
```

```sh
curl --ntlm -u "CORP\\svc-agent:$WIN_PASSWORD" https://intranet.example.com/
```

- The value is the account's password, the placeholder what the client
  logs in with. `domain` is optional (any domain then).
- NTLM logs in a connection, not a request. A client connection that
  starts a login gets an upstream connection of its own, never the
  shared pool. On it the proxy sees the challenge. It checks the client's
  NTLMv2 answer against the placeholder and makes it again from the
  password, its session key and MIC too. A channel binding the client
  made of the proxy's certificate (Extended Protection) becomes the
  server's.
- Any answer to the login but `401` (a redirect too) leaves the
  connection logged in. Every later request on it speaks as the login:
  the proxy holds each to the secret's hosts, grants and scope, and logs
  it as using the secret. Any login token on it (a new login, an
  `AUTHENTICATE` for another account or none) starts on a new upstream
  connection, logged out; a `401` to the proxy's login does too. Of two
  secrets for one account, the login is the one whose placeholder made
  it.
- HTTP/1.1 only (an HTTP/2 connection isn't a login). A login token
  over HTTP/2, or over plain HTTP, goes upstream on a connection closed
  after it, so it logs nothing in. NTLMv1, and a
  `Negotiate` login that isn't raw NTLM (SPNEGO, Kerberos), are refused
  by name. A login as another account goes out as it came, on its own
  pinned connection too.
- Any connection-bound login (`NTLM` or `Negotiate`) over HTTP/1.1 gets
  its own upstream connection, bound or not, so no other client draws a
  connection someone logged in on. That connection keeps the client
  certificate a [`client_cert`](config.md#client-certificates-mtls)
  binding gives; a request picking another one goes on a new connection,
  logged out.
