# What it covers

Part of the [secret-proxy docs](README.md).

**HTTP APIs, wherever the key goes**

- Any spot in a request: a header, a query parameter, a path segment
  (`/bot<key>/sendMessage`), a JSON or form body field (multipart form
  fields too; bodies up to 1 GiB by default, compressed or not), a cookie.
- Values sent in base64: Kubernetes Secret `data` (kubectl's protobuf
  included), Google Secret Manager (its CRC32C recomputed), AWS KMS and
  Secrets Manager (signed again), Pulumi secrets.
- Fields of gRPC request messages, which Google's client libraries send by
  default ([how](config.md#grpc-messages)).
- Any `Authorization` scheme that carries a token: `Bearer`, `token`,
  `SSWS`, `ApiKey`, `DeepL-Auth-Key`, `Token token=...`, and `Basic`
  (username or password).
- git over HTTPS: the placeholder from a credential helper
  (`gh auth git-credential`) or as the URL's username; `doctor` flags a
  real token left in git's credential store.
- HTTP/1.1 and HTTP/2, gRPC included; WebSocket, in the first message or
  every message.
- Placeholders keep a key's vendor prefix and length (`ghp_`, `sk-proj-`,
  `hf_`...), so tools that check the format accept them.

**Tokens and signatures the proxy handles for you**

- OAuth: the proxy gets and renews access tokens itself (refresh token,
  client credentials, RFC 7523 JWT bearer such as a Google service
  account), or the client runs the flow (a registry login) and every token
  it gets back is swapped for a placeholder. Rotating refresh tokens are
  stored before the client sees the answer.
- Keys an API creates and shows once (`POST /api-keys`, a new access
  token, an IAM access key), and their rotations: stored by the proxy;
  the client only ever sees a placeholder. Token answers in JSON, form
  (GitHub OAuth) or XML (AWS).
- JWTs signed by the proxy: GitHub Apps, Apple Push (APNs), App Store
  Connect, Google self-signed JWTs, Entra client assertions.
- TOTP codes for 2FA logins: the seed (or its `otpauth://` URI) stays in
  the store, and the placeholder goes out as the current code, each code
  once.
- AWS SigV4 (S3, R2, MinIO, Bedrock, any AWS-style API): the proxy signs
  again with the real key, presigned URLs and chunked uploads included,
  and can renew STS `AssumeRole` sessions itself.
- GitHub Actions, Dependabot and Codespaces secrets:
  `gh secret set NAME --body "$NPM_TOKEN"` seals the real value.
- HTTP Digest logins (MongoDB Atlas's Admin API, appliances): the client
  answers with the placeholder, the proxy answers again with the password.
- Azure Storage Shared Key and SAS, OCI request signing, a declared HMAC
  (crypto exchanges, outbound webhooks) and NTLM logins: the client signs
  or logs in with the placeholder, the proxy does it again with the real
  value. `add` sets each up in one command, and `check` tests it.
- mTLS client certificates: `kubectl` works with a kubeconfig that holds
  no key; several per host, the client picking one by its placeholder in
  a header.

**Beyond HTTP: relays that sign in for the client**

- Postgres, MySQL and MariaDB, Redis, MongoDB, LDAP, SQL Server: the
  client logs in (or binds) with no password, through a socket
  (sandboxes) or a loopback port (your host).
- RabbitMQ (AMQP 0-9-1), MQTT and Kafka (SASL PLAIN and SCRAM): the same,
  every Kafka broker fronted and the metadata pointed at the relay.
- Mail: a sandbox sends (SMTP) and reads (IMAP, POP3) as the accounts it
  was granted, with a password or `XOAUTH2` (Gmail, Microsoft 365).
- SSH: a filtered ssh-agent that signs logins with keys the sandbox never
  holds.
- GPG: sign commits, tags and files, and decrypt, with keys the sandbox
  never holds.

**Wherever your agents run**

- Your shell: `eval "$(secret-proxy env)"` opts in curl, git, `gh`, Python,
  Node 22.21+, Go, uv and anything else that honours `HTTPS_PROXY`. Trust is per
  process; nothing goes into the system trust store (so macOS's own
  `/usr/bin/python3` needs a [hand](limits.md#limits) with `urllib`).
- Programs that ignore `HTTPS_PROXY`: host capture on Linux (opt-in,
  `sudo secret-proxy capture try`) sends your user's HTTPS to bound hosts
  through the proxy too. If the proxy is down, the placeholder goes out
  and gets a `401`, never a real key.
- Agents you don't trust: sandbox mode on Linux. Run the container with
  `--network none` and one socket to the proxy: default-deny egress, its
  own grants, profiles and deny lists, and no way to the LAN or the host
  unless you list it. Or a VM whose only way out is the proxy.

**Built to fail safe**

- The real value goes only to the hosts it's bound to, only at the spot
  its binding declares, only after the TLS name, the `Host` header and
  the server's certificate agree (unless a secret opts in to
  [plain text](config.md#plain-text-dangerously_allow_plaintext)). A placeholder in another header or in
  the URL gets `403`; sent to any other host, it's a worthless string.
- The proxy's CA is name-constrained to your bound hosts and the names under
  them; everything else
  is a plain tunnel it never decrypts.
- No stored value means `503`, never a request sent on without the key.
- Other users on the machine can't spend your keys: the proxy serves only
  your user's processes and, on Linux, root's.
- No command prints a value. The access log records every use
  and which program or sandbox made it ([logs](logs.md)), never the
  value.
- Keys live in the macOS Keychain (or `keychain-acl`, which `security -w`
  can't print), `systemd-creds` (encrypted for your user), or plain
  files.

Tested against open-source servers and AWS's published signing examples. The
cloud services named above follow their documented formats, with no live run on
record ([status](testing.md#status)).

What it doesn't cover, and why: [Limits](limits.md).

## Related work

- **Docker sbx:** `sbx secret set-custom` covers agents inside sbx microVMs.
- **devvm:** a Lima VM per project with a similar strict-swap proxy.
- **Claude Code** `sandbox.credentials` `mode: "mask"`: Claude's sandboxed
  Bash only.
- **Fly.io tokenizer:** needs clients to send a sealed header.

secret-proxy is the standalone, host-level piece of the same idea.
