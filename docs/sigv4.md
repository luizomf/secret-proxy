# AWS SigV4 (S3, R2, MinIO, Bedrock, any AWS-style API)

Part of the [secret-proxy docs](README.md).

A SigV4 secret access key never travels: only signatures made with it do.
So the proxy signs. The client signs with placeholders as usual; the proxy
checks that signature with the placeholder secret, then signs the request
again, as it leaves, with the real key id and secret.

```json
{"name": "AWS_ACCESS_KEY_ID", "placeholder": "AKIAproxymanaged0000",
 "hosts": ["s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com"],
 "sigv4": {"secret_key": "AWS_SECRET_ACCESS_KEY", "region": "us-east-1", "service": "s3"}},
{"name": "AWS_SECRET_ACCESS_KEY", "placeholder": "proxymanaged-aws-secret-000000",
 "hosts": ["s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com"]},
{"name": "AWS_SESSION_TOKEN", "placeholder": "proxymanaged-aws-token-0000000",
 "hosts": ["s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com"],
 "headers": ["X-Amz-Security-Token"], "query": ["X-Amz-Security-Token"]}
```

- The binding sits on the access key id, the value that travels (the
  `Credential` of the `Authorization` header, or `X-Amz-Credential` of a
  presigned URL). `sigv4.secret_key` names the secret holding the secret
  access key, which declares no location of its own.
- `region` and `service` are optional; when set, a request scoped to another
  is refused, so a key bound to `*.amazonaws.com` for `s3` signs nothing else.
- `secret-proxy add -sigv4 AWS_SECRET_ACCESS_KEY -host HOST [-region R]
  [-service S] AWS_ACCESS_KEY_ID` writes both entries and stores both
  values (two hidden prompts, or two lines piped: the key id, then the
  secret). Every name goes to `env`, and a sandbox needs each one granted.
- An endpoint whose host holds an account id, like R2's
  `ACCOUNT_ID.r2.cloudflarestorage.com`, goes in `-host-literal` instead of
  `-host`, which takes a 32-hex label for a pasted key and refuses it.
  `add` writes a `-host-literal` host as given, whatever its shape, never
  looks it up in DNS, and never prints it back. `-host` doesn't take a
  key cut into pieces by dots or hyphens: two or more random-looking runs
  (mixed case, letters and digits mixed, numbers of four digits or more)
  that add up to 16 characters. One such run, like ECR's account id,
  passes. A host with several in one label (a UUID, an ALB's
  name-id-number) goes in `-host-literal`. Sandboxes can read bound hosts
  (the CA's name constraints), so a `-host-literal` host that still looks
  like a key (a `_`, mixed case past a label's first letter, more than
  one id label, or one among the last two, a last label that isn't
  letters, a dotless one that isn't a short LAN name) gets a loud
  warning: if it was a key pasted in the wrong place,
  `secret-proxy remove` it and rotate that key.
- A session token is an ordinary binding (header and query
  `X-Amz-Security-Token`; `add -header X-Amz-Security-Token -query
  X-Amz-Security-Token`): it is swapped before signing, so the signature
  covers the real one. Such temporary credentials expire: `secret-proxy
  set` all three again when they do, or let the proxy renew them (below).

## Temporary credentials the proxy renews (STS AssumeRole)

With `assume_role`, the stored pair is a long-term key used for one thing:
the proxy asks STS `AssumeRole` for temporary credentials, signs with
those, and adds their session token itself. The client holds the same two
placeholders as for a long-term key (no `AWS_SESSION_TOKEN`; one it sends
is refused).

```json
"sigv4": {"secret_key": "AWS_SECRET_ACCESS_KEY", "service": "s3",
  "assume_role": {"url": "https://sts.us-east-1.amazonaws.com/",
                  "role_arn": "arn:aws:iam::123456789012:role/agent-s3",
                  "duration_seconds": 3600,
                  "policy": {"Version": "2012-10-17", "Statement": [...]}}}
```

- `add ... -assume-role ARN [-sts URL]` writes it (`-sts` defaults to
  `https://sts.amazonaws.com/`). `region` signs the STS call (default: the
  URL's `sts.REGION.amazonaws.com`, else `us-east-1`); `duration_seconds`
  is 900 to 43200 (default 3600; above the role's maximum session duration
  STS refuses); `policy`, optional, narrows what the session may do.
- The credentials live in memory and are renewed a minute before they
  expire, one renewal per binding at a time (requests wait for it), the
  same way as an `oauth` access token. An error code that says the
  session is dead (`ExpiredToken`, `InvalidToken`, `InvalidAccessKeyId`
  and the like) has the next request renew, at most every 30 s; an
  `AccessDenied` does only for a session 15 minutes old (IAM's "revoke
  active sessions" answers that way). Nothing is written to the store; a
  restart asks STS again.
- STS failing fails closed: 503 naming its error code, nothing sent
  upstream, and STS asked again after 10 s.
- Give the long-term key only `sts:AssumeRole` on that role: what it can
  do with S3 then goes through a session the proxy renews and you can
  revoke.
- The payload hash a request declares in `x-amz-content-sha256` is signed as
  it is (the server checks a hex hash against the body), so uploads stream
  through unread: hex hashes, `UNSIGNED-PAYLOAD`,
  `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, and the chunk-signed
  `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (and `-TRAILER`), whose chunk
  signatures the proxy checks and makes again on the way, one chunk in memory
  at a time. A request that declares no hash (most non-S3 APIs) has its body
  read and hashed, up to 32 MiB (`bodies.sign_mb` in the
  [config](config.md#config) changes it).
- A body location (`json`, [`json_base64`](config.md#base64-values)) in a
  signed request: the client's signature is checked over the body it sent,
  then the proxy hashes the swapped body and signs that, rewriting a
  declared `x-amz-content-sha256` (which must be the sent body's hash) and
  a signed `Content-Length`. `UNSIGNED-PAYLOAD` stays; a chunk-signed body
  can't take a body swap. KMS `Encrypt`'s `Plaintext` and Secrets
  Manager's `SecretString`/`SecretBinary` go this way.
- Responses map the real key id, token and signature back to what the client
  sent, raw, percent-encoded and as hex bytes (S3's `SignatureDoesNotMatch`
  echoes them). A signed `Accept-Encoding` is signed again as `identity`, so
  the response comes back plain and the scrub sees it.
- The proxy signs only what is due: an `X-Amz-Date` within 15 minutes of its
  clock (a presigned URL may be older, not newer), and a presigned URL with
  an `X-Amz-Expires` of 7 days at most (required, as the SDK presigners
  write it), not yet expired.
- Refused by name: SigV2 (boto3 presigns with it unless given
  `Config(signature_version="s3v4")`), SigV4a, a signature that doesn't
  verify with the placeholders, and requests the proxy couldn't send as
  signed (a query the reverse proxy would rewrite, a signed hop-by-hop
  header, a signed `Content-Length` on a bodiless `GET`). Browser POST-policy uploads go out with the
  placeholder and fail.
- A presigned URL works only through the proxy: its signature is the
  placeholder's until the proxy signs the request.
- User metadata (`x-amz-meta-*`) comes back in the case the server sent it,
  lowercase from S3, R2 and MinIO, so botocore's `Metadata` keys match a
  direct call's ([how it works](how-it-works.md#how-it-works)).
- aws-sdk-js makes its own HTTPS agent, which ignores `HTTPS_PROXY`: give it
  one that doesn't (`requestHandler: {httpsAgent: new https.Agent({proxyEnv:
  process.env})}`, Node 24.5+).

## Checking a pair

`check_url` on the access key id (`add -check URL`) is a request `secret-proxy
check` signs as a client would, with the two placeholders (and the
placeholder of the pair's session token: the secret bound in
`X-Amz-Security-Token` whose name starts with the same word,
`AWS_SESSION_TOKEN` for `AWS_ACCESS_KEY_ID`; none with `assume_role`), for
the binding's `region` and `service` (unset: the
host's AWS region or `us-east-1`, which MinIO and R2 take, and `s3`). The
proxy signs it again with the real pair. `check` on either name checks the
pair. A bucket makes a cheap check that fails without the key:

```json
"check_url": "https://ACCOUNT_ID.r2.cloudflarestorage.com/my-bucket", "check_method": "HEAD"
```

A plain `GET` on the bucket lists it (up to 1000 keys); `HEAD` asks only
whether it's there. A redirect isn't followed (it would need signing
again).

`deploy/sigv4-rig/rig.sh` proves it in Docker against MinIO, with aws-cli
v2, boto3, rclone, aws-sdk-js v3 and minio-go's chunk signer, the proxy in a
Linux container: path and virtual-hosted style, multipart uploads that run
past the upstream's 20 s timers, a body that stalls 25 s mid-upload,
presigned URLs, session tokens from STS (set by hand, and renewed by the
proxy with `assume_role`), `check` on each kind of pair (a wrong stored
secret gets MinIO's 403), user metadata keys in the case MinIO stores,
and a sweep of every log and client output for
the real values.
