# Tokens, signed JWTs, TOTP codes and sealed secrets

Part of the [secret-proxy docs](README.md).

## Tokens: OAuth, token exchange, rotation

Three fields make a secret stand for a token an OAuth server issues, so the
agent holds neither the token nor what renews it. Each is one per secret.

**`oauth`: the proxy gets the access token itself.** The stored value is the
credential, as one JSON line; the agent holds a placeholder that never
expires.

```json
{
  "name": "GMAIL_TOKEN",
  "placeholder": "gm-proxymanagedGMAILTOKEN00000",
  "hosts": ["gmail.googleapis.com"],
  "headers": ["Authorization"],
  "oauth": {
    "token_url": "https://oauth2.googleapis.com/token",
    "grant": "refresh_token",
    "scope": "https://www.googleapis.com/auth/gmail.readonly"
  }
}
```

```sh
jq -c . authorized_user.json | secret-proxy set GMAIL_TOKEN
```

| `grant`              | The credential holds                                    | For example                                  |
| -------------------- | ------------------------------------------------------- | -------------------------------------------- |
| `refresh_token`      | `refresh_token`, `client_id`, `client_secret` (if any)  | Google's `authorized_user` file, any OAuth app |
| `client_credentials` | `client_id`, `client_secret`                            | an Azure service principal, a service account |
| `jwt_bearer`         | `private_key`, `client_email` (`private_key_id`)        | a Google service-account key file (RFC 7523) |

More `oauth` fields: `client_id` (when the credential has none),
`client_auth` (`body`, the default, or `basic`), `scope`, `subject`
(`jwt_bearer`'s `sub`) and `params` (more form fields: `audience`,
`resource`). The access token stays in memory and is renewed shortly
before its `expires_in` (a tenth of its life, at most a minute), or after
the upstream answers 401 to a token older than 30 seconds. A renewal the
token endpoint refuses answers 503 with its OAuth error code, and isn't
tried again for 10 seconds. The proxy's own renewal presents no client
certificate (a token endpoint that wants one, RFC 8705, works with
`issued_by` and a `client_cert` binding instead). For a client that wants a token rather than a
key file, give it the placeholder (`GOOGLE_OAUTH_ACCESS_TOKEN`, gcloud's
`auth/access_token_file`).

**`issued_by`: the client runs the flow, the proxy rewrites the answer.**
The client logs in itself (`docker login`, a client-credentials call, its
own refresh) with placeholders the proxy swaps. In the token endpoint's
JSON response, each value at the given pointers gets a placeholder minted
for it (`minted-proxymanaged...`), kept in memory for the token's
`expires_in` plus 10 minutes, and swapped back toward the secret's hosts and
locations, for the client it was issued to:

```json
{"name": "HUB_PASSWORD", "placeholder": "hp-proxymanagedHUBPASSWORD0000",
 "hosts": ["auth.docker.io"], "headers": ["Authorization"], "scope": ["/token"]},
{"name": "HUB_TOKEN", "placeholder": "ht-proxymanagedHUBTOKEN0000000",
 "hosts": ["registry-1.docker.io"], "headers": ["Authorization"],
 "issued_by": {"url": "https://auth.docker.io/token", "json": ["/token", "/access_token"]}}
```

Only the response to a request that carried a secret (a placeholder, or a
client certificate the proxy presented) is rewritten, and the
token endpoint's host must be bound to one. A response that can't be
rewritten never reaches the client: over 1 MiB (decoded), compressed in
a way the proxy doesn't decode (it decodes `gzip`, `deflate`, `br` and
`zstd`, one at a time), not JSON, anything but a string at a declared
pointer, a 2xx with nothing there, or a token in an error answer gets
502. A server may answer `/token/` or
`//token` as it answers `/token`, so every secret sent to the endpoint's
host needs a `scope` (the config is refused without one). Another spelling
of the token path (case, slashes, dot segments) is held to the token
path's rules, and on that host any response to a request that carried a secret, at a path outside
`issued_by`, gets 502 when it has a top-level `access_token`,
`refresh_token`, `id_token` or `token` string (or one at the host's
`issued_by` pointers) that isn't a value already rewritten. A refresh
token can't be issued this way (it must outlive the proxy's memory): use
`rotate`, or `oauth`. A minted placeholder
the proxy no longer holds (expired, or from before a restart) goes out as
it is, and the upstream's 401 sends the client back for a new token. An
issued secret has no stored value; `env` doesn't export its own
placeholder.

**`issued_by` with `store`: a secret an API creates.** An API that makes
a new key and shows it once (`POST /api-keys`, a personal access token,
a deploy token) gets `"store": true` and the creating request's
`method`. The value at the pointers is stored as the secret's own value,
before the client sees the answer, which carries the secret's fixed
placeholder; the client uses that placeholder from then on, across
restarts, as any stored secret's (`env` exports it, `check` and `set`
work).

```json
{"name": "GITEA_TOKEN", "placeholder": "0000proxymanagedGITEATOKEN000000000000000",
 "hosts": ["git.example.com"], "headers": ["Authorization"],
 "issued_by": {"url": "https://git.example.com/api/v1/users/*/tokens",
               "method": "POST", "json": ["/sha1"], "store": true}}
```

**`also`: the same key's other endpoints.** A key that is rotated or
regenerated elsewhere (GitLab's `POST .../personal_access_tokens/self/rotate`,
Cloudflare's roll, a regenerated OAuth client secret) lists those
endpoints in `also`, each with its own `url`, `method` and `json`; each
answer's value is stored as the one above is, and the client keeps the
one placeholder. Two endpoints of one secret that one request could
reach (same method, paths a single path matches) are refused (merge
their `json`), and so are two secrets' that take the same pointer of
one answer; two secrets taking their own pointers of one answer (a key
id and its secret) are fine.

```json
"issued_by": {"url": "https://git.example.com/api/v1/user/applications/oauth2",
              "method": "POST", "json": ["/client_secret"], "store": true,
              "also": [{"url": "https://git.example.com/api/v1/user/applications/oauth2/*",
                        "method": "PATCH", "json": ["/client_secret"]}]}
```

Requests to a stored key's endpoints go one at a time, whatever
credential they carry, from reading the key until the answer is stored
(as `rotate` does, each with 30 seconds; a request still unanswered
then is cut, and a rotation the server made meanwhile loses the key:
`set` a new one): a rotation queued behind
another sends the key that one stored, never the one it rotated away
(GitLab revokes the whole token family when one comes back), and rolls
at once end with the server's newest stored. Other requests carrying
the key take no turn: one in flight during a rotation may still go out
with the old key and get the server's `401`.

- One value per secret: a new one replaces the last in the store, and
  answers no longer read the old one as the placeholder (a new key
  leaves the old alive at the API until you revoke it; a rotation
  usually revokes it there). A `2xx` with exactly one storable value
  at the pointers is stored before the rest of the answer is checked,
  even when that answer then gets `502` (an uncovered `refresh_token`
  beside it): the server may have revoked the key before it. Refused
  at the endpoint, `502`, nothing stored: two different values, a mask
  (`***`, `•`), a placeholder, more than 4096 printable ASCII
  characters, a `2xx` without JSON, or an answer the proxy can't read
  (over 1 MiB, compressed in two codings or an unknown one); after a
  rotation that loses the key, so `set` a new one. A pair (a SigV4 key
  id and its secret key, or two XML bindings of one endpoint) is stored
  whole or not at all: one half missing or unstorable gets `502` with
  neither stored. A store that can't take the write now keeps the key
  in memory, in use, and writes it over whatever it holds once it can;
  lost only if the proxy stops first.
- Only that method's answer is stored, so a listing on the same path
  can't put a masked copy over it. Refused before it is sent (`403`),
  as the server could create or rotate a key there whose answer
  couldn't be stored: another unsafe method at an endpoint's exact path
  (`PATCH` where `PUT` is declared, a form `POST` whose `_method` the
  server reads; send the declared method, or declare that one in
  `also`); another spelling of an endpoint's path (case, slashes,
  `;params`, `.json`) unless the method is `GET`, `HEAD` or `OPTIONS`;
  and, with any method, a request to its path in any spelling with a
  method override (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`, or `_method` in the query; send the real method).
  `DELETE`, and the safe methods there, go out held to the response
  guard: any string at the pointers gets `502`, so a server that rotates
  the key on `DELETE` loses it (`set` a new one). An answer over 1 MiB or
  compressed in a way the proxy can't read gets `502` too. The
  stored key reads as its placeholder in every answer from its hosts, so
  showing it again (`GET /keys/ID`) passes the placeholder. A partial
  copy passes (Gitea's `token_last_eight`), as
  any part of a value does ([Fine print](limits.md#fine-print)). A key
  an endpoint no binding names returns reaches the client
  ([Limits](limits.md#limits)).
- The key that creates them needs no `scope`. A sandbox must be granted
  the stored secret to create it (`403` otherwise): the key serves every
  client that may use it.
- Before the first one, the placeholder answers `503`.

**Form and XML answers.** A token answer is read by its `Content-Type`.
Form-encoded (GitHub's OAuth token endpoint, unless asked for JSON): a
top-level pointer names the field, so `"json": ["/access_token"]` covers
both of GitHub's answers, and the answer stays a form. XML (AWS's query
APIs): the endpoint says `"answer": "xml"`, and its pointers are element
paths from the root, namespaces aside. AWS answers every action of an API
at `POST /`, with the action's name as the root, so such a binding applies
only to answers under the root its pointers start with; other actions (and
another API's JSON on the same host) pass. A `2xx` to a request that
names the binding's action (`Action=CreateAccessKey`, in the form body or
the query, the name in any case) gets `502` unless it is that XML: a JSON
answer would carry the key past the binding. So does one to a request
whose body the proxy didn't read as a form (not form-encoded, spooled to
disk past 32 MiB, or skipped) and that isn't AWS's JSON protocol (no
`X-Amz-Target`): its body may name the action. A value written with an entity, CDATA or a
comment, or an answer with a DOCTYPE, gets `502`. Where no binding says
`"answer": "xml"`, an XML answer is no JSON, and a token endpoint fails
it as before. IAM's
`CreateAccessKey` stores both halves of a new key into a SigV4 pair, which
takes `issued_by` `store` for that:

```json
{"name": "BOT_KEY_ID", "placeholder": "AKIAproxymanagedBOT0",
 "hosts": ["s3.us-east-1.amazonaws.com"], "sigv4": {"secret_key": "BOT_SECRET"},
 "issued_by": {"url": "https://iam.amazonaws.com/", "method": "POST", "answer": "xml", "store": true,
   "json": ["/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/AccessKeyId"]}},
{"name": "BOT_SECRET", "placeholder": "bs-proxymanagedBOTSECRET000000000000000",
 "issued_by": {"url": "https://iam.amazonaws.com/", "method": "POST", "answer": "xml", "store": true,
   "json": ["/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/SecretAccessKey"]}}
```

Both halves name the same `issued_by` endpoints (url, method, answer,
`also` included), or the config is refused, and they are stored together
or not at all: an answer that leaves one out, or holds one no store
takes, gets `502` with neither stored, the working pair kept. The key
IAM created then is unused: delete it there.

**`rotate`: a refresh token the client sends itself.** JSON pointers where
the response to a request that used this secret carries its next value. It
goes only in a refresh grant's body (`"form": ["refresh_token"]` or
`"json": ["/refresh_token"]`), and a request using it must be exactly one
`grant_type=refresh_token` with the placeholder as its `refresh_token`,
else 403: a request of another grant could bring back another login's
refresh token, which would then be stored in its place.

```json
{"name": "APP_REFRESH", "placeholder": "ar-proxymanagedAPPREFRESH00000",
 "hosts": ["login.example.com"], "form": ["refresh_token"],
 "scope": ["/oauth/token"], "rotate": ["/refresh_token"]}
```

Once a server rotates a refresh token, only the new one works, and some
servers revoke the whole login when the old one comes back. So, for
`oauth` renewals and `rotate` secrets alike:

- One request at a time uses the secret, from reading it to storing the
  next value: the same refresh token is never sent twice.
- The new value is stored before the client sees the response (or the
  renewed token is used), even when the rest of the answer fails closed:
  atomically, and synced to disk for `dir:` and `systemd-creds`. Only a
  2xx's value is stored.
- A store that refuses the write: the value stays in memory, is used from
  there and retried every 15 seconds, and the log says `rotated value not
  stored yet`. A value stored meanwhile (`secret-proxy set`) wins.
- A store that hands back a value the proxy rotated away (copied by
  `migrate-store` mid-rotation, a backup restored) gets the newer one
  written over it, and the proxy uses that.
- A stop (launchd, systemd, Ctrl-C) waits up to 35 seconds for renewals in
  flight (the shipped units allow 45), and a client that gives up doesn't
  cut one short. It exits 1 if a rotated value is still unstored. A
  LaunchAgent installed before that allowance stops sooner: `doctor` warns
  about any unit that gives under 40.5 seconds, and `setup` rewrites it.
- Lost anyway when the server rotated and the proxy was killed outright
  (`kill -9`, power loss) before its answer arrived and was written: sign in
  again and `set` the value. Servers with a reuse grace period (Auth0's
  reuse interval, Okta's grace period) close that window; Keycloak, with
  refresh-token revocation on, ends the whole login when an old token
  comes back.
- One proxy per login: the same refresh token stored for two proxies dies
  at the first rotation.

## Self-signed JWTs (GitHub Apps, APNs, App Store Connect)

Some APIs take a JWT the client signs with its own private key as the
credential: a GitHub App, Apple Push (APNs), App Store Connect, Google's
self-signed JWT access, an Azure certificate assertion. With `jwt` the
proxy holds the key and signs; the agent holds a placeholder that never
expires.

```json
{"name": "GH_APP_JWT", "placeholder": "gj-proxymanagedGHAPPJWT00000000",
 "hosts": ["api.github.com"], "headers": ["Authorization"], "scope": ["/app", "/app/**"],
 "jwt": {"claims": {"iss": "Iv23liEXAMPLE"}}}
```

```sh
secret-proxy set GH_APP_JWT < my-app.2026-12-17.private-key.pem
```

- The value is the private key, piped (PEM: PKCS #8, PKCS #1 or SEC 1, or
  a service-account key file's JSON); `set` stores it as one line. RSA
  signs `RS256` (`"alg": "PS256"` for PSS), ECDSA `ES256`, `ES384` or
  `ES512` by its curve, Ed25519 `EdDSA`.
- `claims` are the fixed claims, as JSON; the proxy adds `iat` and `nbf`
  (a minute back, for clock drift), `exp` and a random `jti` to each
  token (`null` leaves one of those out: `"exp": null`). `header` adds
  string header fields (`kid`, `x5t#S256`); `alg` isn't one of them.
  `expires_in` is `exp - iat` in seconds, 600 by default (GitHub's most).
- One token is signed and reused until shortly before `exp` (a tenth of
  its life, at most a minute), then signed again; a new key (within the
  store cache's minute) or a config edit signs a new one, and so does a
  `401` to a token older than 30 seconds. `"single_use": true` signs a
  new one, with its own `jti`, for every request: client assertions,
  which Okta and Keycloak take once. A key that can't sign answers `503`,
  and nothing is sent.
- Remove the secret rather than its `jwt` block: without it the stored
  key is an ordinary value, swapped as it is.
- It goes wherever its locations say: `Authorization: Bearer <p>` above,
  a form's `client_assertion` for an Azure certificate credential. A
  `scope` keeps it to the endpoints that take it.

| API                 | `jwt`                                                                                   |
| ------------------- | --------------------------------------------------------------------------------------- |
| GitHub App          | `"claims": {"iss": "<client id>"}` (the `.pem` GitHub gives)                            |
| APNs                | `"claims": {"iss": "<team id>", "exp": null, "nbf": null, "jti": null}, "header": {"kid": "<key id>"}, "expires_in": 3000` (renewed every 48 minutes, past Apple's 20-minute floor). APNs clients speak HTTP/2 only, which the proxy serves (Fine print) |
| App Store Connect   | `"claims": {"iss": "<issuer id>", "aud": "appstoreconnect-v1"}, "header": {"kid": "<key id>"}, "expires_in": 1200` |
| Google, no exchange | `"claims": {"iss": "<client_email>", "sub": "<client_email>", "aud": "https://<service>.googleapis.com/"}, "header": {"kid": "<private_key_id>"}, "expires_in": 3600` |
| Entra assertion     | `"form": ["client_assertion"]`, `"alg": "PS256"`, `"single_use": true`, `"claims": {"aud": "<token URL>", "iss": "<app id>", "sub": "<app id>"}, "header": {"x5t#S256": "<base64url SHA-256 cert thumbprint>"}` (Microsoft's documented form; not run against a tenant) |

A token a server issues for the JWT reaches the client unless an
[`issued_by`](#tokens-oauth-token-exchange-rotation) binding covers that
endpoint: a GitHub App's installation token (`POST
/app/installations/{id}/access_tokens`, `"json": ["/token"]`), the
access token Entra or Okta answers a client assertion with
(`"json": ["/access_token"]`).

## TOTP codes (2FA logins)

A 2FA login wants the code an authenticator app shows, made from a seed
and the clock (RFC 6238). With `totp` the proxy holds the seed and the
agent a placeholder that stands for the current code: it logs in with
no seed and no app.

```sh
secret-proxy add LOGIN_OTP -totp -host git.example.com -form passcode < otpauth.txt
```

```json
{"name": "LOGIN_OTP", "placeholder": "proxymanagedloginotp0000",
 "hosts": ["git.example.com"], "form": ["passcode"], "totp": {}}
```

- The value is the seed as the site shows it (base32, spaces, dashes and
  any case are fine) or the `otpauth://totp/...` URI its QR code holds;
  the store keeps the base32, marked `totp:`. `add` takes a URI's `algorithm`, `digits`
  and `period` into the `totp` block; `set` with a URI whose parameters
  the block doesn't have refuses and names the block to write. An
  `otpauth://hotp/` URI is refused: a HOTP counter lives on the server,
  which the proxy can't follow. `add` and `set` refuse an `otpauth://`
  URI for a secret without `-totp` or a `totp` block.
- `totp`: `algorithm` `SHA1` (default), `SHA256` or `SHA512`, `digits` 6
  (default) to 8, `period` in seconds, 30 by default.
- The code goes wherever the locations say: a login form's field, a JSON
  body's (`{"otp": "<p>"}` sends the code as a string), a header (Gitea's
  `X-Gitea-OTP`, with the password a Basic placeholder of its own), a
  query parameter, a path segment, a cookie. Among a request's swaps a
  code's is made last, so a slow token renewal can't age it.
- Each code goes out once, as RFC 6238 servers want (Gitea refuses one
  already used, its API too): a second request in a period waits for the
  next period, so a seed serves one request per period, and one that
  would wait more than two periods is refused (`403`, naming when to
  retry); so is one whose wait would outlast the request's own deadline.
  A client that gives up waiting leaves its period unspent. This is kept
  per seed and period length, so two secrets on one seed share it, and a
  changed `period` starts afresh; a restart forgets it. `"reuse": true`
  (`add -totp-reuse`) shares a period's code between requests, for
  servers that take one more than once.
- A code with under 2 seconds of its period left waits for the next
  period, so a server that takes only the current one still gets it in
  time. The proxy's clock makes the codes: keep it on NTP. When the
  server answers `401` or `403` to a code and its `Date` is off from this
  host's clock by a third of a period or more, the answer's
  `Secret-Proxy-Hint` and the proxy's log say by how much.
- The seed never travels: `totp` goes with no `websocket` (its swap writes
  the stored value), `digest`, `seal`, `sigv4`, `client_cert`, a signer
  (`azure`, `oci`, `hmac`, `ntlm`), token kind, database or mail (`smtp`,
  `imap`, `pop3`); a relay refuses to send a
  stored seed as a password. A seed that doesn't decode answers `503`, and nothing
  is sent.
- An answer is scrubbed of the code only where it stands quoted (`"123456"`,
  `'123456'`) or as an element's text (`>123456<`): a bare run of digits
  matches ids, lengths and timestamps by chance. A code that slips
  through is spent (each goes out once) and dies with its period.
- `check LOGIN_OTP` reads the seed and, on a terminal, compares it with
  the code your authenticator app shows; it never prints a code. A
  `totp` secret takes no `check_url`: a code alone opens no `GET`, and
  each check would spend one. `doctor` checks that the stored seed
  decodes.
- The placeholder must be the whole value where it stands, so a login
  that wants the password and the code in one field (`password123456`)
  isn't covered.
- The session cookie or token the login answers with reaches the client
  unless an [`issued_by`](#tokens-oauth-token-exchange-rotation) binding
  covers that endpoint.
- A binding that loses its `totp` block refuses its placeholder (`403`)
  rather than send the stored seed, which the `totp:` mark gives away; a
  seed stored before the mark existed draws a `doctor` warning, and `set`
  stores it marked.

## GitHub secrets (sealed boxes)

GitHub takes an Actions, Dependabot, Codespaces, environment,
organization or user Codespaces secret only sealed (libsodium's `crypto_box_seal`) to the
repository's public key, so the client encrypts before sending and a
placeholder can't be swapped on the wire. `seal` has the proxy do it:
`gh secret set NAME --body "$NPM_TOKEN"` sets the real value.

```json
{"name": "NPM_TOKEN", "placeholder": "npm_proxymanagedNPMTOKEN000000000000",
 "hosts": ["registry.npmjs.org"], "headers": ["Authorization"],
 "seal": ["https://api.github.com/repos/your-user/your-repo/actions/secrets/*"]}
```

- Every store `gh secret set` writes fits:
  `repos/O/R/{actions,dependabot,codespaces}/secrets/*`,
  `repos/O/R/environments/ENV/secrets/*`,
  `orgs/O/{actions,dependabot,codespaces}/secrets/*`,
  `user/codespaces/secrets/*`, and GitHub Enterprise Server's under
  `/api/v3/`. Other CI and secret stores take values in clear, an
  ordinary body swap ([Limits](limits.md#limits)).
- Each URL is a PUT that sets a secret: `https://host/path`, `*` one
  segment, ending in `/secrets/` and the secret's name or `*`; matched in
  any case, as GitHub matches owners and repositories. `hosts` and
  locations are optional: a secret may exist only to be sealed. The
  proxy decrypts a seal URL's host for the clients that may use the
  secret, so the token the client sends GitHub may be its own. `scope`
  doesn't apply here: the seal URLs are the secret's scope for sealing.
- A `GET .../public-key` beside such a URL gets a key of the proxy's own
  in place of GitHub's (the same after a restart, one per GitHub key).
  The client seals to it as usual; on the PUT the proxy opens the box,
  fetches GitHub's key itself (with the request's own credentials; a
  line of its own in the access log, and a `401` there renews a cached
  token), and seals to it again, with the real value where the whole sealed
  value (a trailing newline allowed) was the placeholder. Its own values
  are sealed again as they are.
- A placeholder sent in clear as `encrypted_value` is sealed the same
  way: `gh api -X PUT repos/O/R/actions/secrets/NAME -f
  encrypted_value="$NPM_TOKEN" -f key_id=KEY_ID`.
- At a seal URL, refused (`403`), nothing sent: a box the proxy's key
  doesn't open (sealed to a key fetched before, or elsewhere: fetch
  `public-key` again through the proxy), a `key_id` that isn't the
  current key's, a body that isn't one JSON object, a placeholder that
  isn't the whole value, another secret's placeholder in a box, and
  another spelling of the URL (doubled or trailing slashes, dot
  segments). An `explicit_only` secret's seal URL or its
  `public-key`, on a connection host capture brought in, refused the
  same way (use `HTTPS_PROXY`). GitHub's key can't be
  fetched: `502`. A renamed repository
  answers its old path with a redirect, which fails: list its new name.
- Anyone who can push a workflow to that repository can read the
  secret, sandbox or not, and an organization secret's PUT picks which
  repositories get it: name repositories in `seal`, not `*` owners, and
  keep the token's scopes small.
