# SSH, GPG and mail relays

Part of the [secret-proxy docs](README.md).

## SSH from a sandbox

A sandbox reaches an SSH server through the proxy like any other host: a
`raw` entry (`git.example.com:22`) and, in the sandbox, `ProxyCommand nc -X
connect -x 127.0.0.1:3128 %h %p`. For the key, give it a signer, never the
key: run a dedicated `ssh-agent` holding only the keys it may use (with a
lifetime), and hand the sandbox `secret-proxy agent-relay`'s socket, not
the agent's:

```sh
ssh-agent -a ~/.local/state/vm1/agent.sock -t 4h
SSH_AUTH_SOCK=~/.local/state/vm1/agent.sock ssh-add -t 4h deploy_key
secret-proxy agent-relay -listen ~/.local/state/vm1/relay.sock \
  -agent ~/.local/state/vm1/agent.sock -name vm1 -log ~/.local/state/vm1/agent.log
```

The relay passes on listing keys, `session-bind@openssh.com` (so `ssh-add
-h` destination constraints hold), and signing an SSH login request with
a key the agent holds. It refuses adding, removing or locking keys,
other extensions, and signing anything that isn't a login (git commit or
`ssh-keygen -Y` signatures), or a login that names another key than the
one asked to sign it (so a certificate can't sign a login for its plain
key, around the certificate's principals and expiry). A key does sign for
a certificate of its own: that is how OpenSSH logs in when the certificate
is a file beside the key (`CertificateFile`). Each signature is one JSON
line with the key's fingerprint, written before the agent signs (no line,
no signature), never the data signed; refusals are logged too, at most 30
a minute. It refuses your shell's own `SSH_AUTH_SOCK` as `-agent`, and a
socket folder others can write. Mount the relay socket into a container,
or forward it into a VM (`ssh -R GUEST_PATH:RELAY_SOCK`).

Flags you can add, none needed by another:

- `-key SHA256:...` (as `ssh-add -l` or `ssh-keygen -l` prints it;
  repeat it or give a comma list) narrows the relay to those keys: the
  sandbox lists no other, and a signature with another key is refused
  and logged with that key's fingerprint. That line names a key the
  sandbox asked for (any key the agent holds, with `-allow-own-agent`
  every key you loaded): compare it with `ssh-add -l` before you pass
  it to `-key`. If the agent holds none of the keys named, the log says
  so once. For a certificate, `ssh-add -l` prints its key's
  fingerprint, and that grants the key and every certificate of it the
  agent holds (the log notes each such certificate once, at its first
  list or sign); the certificate's own fingerprint (its whole blob's,
  as a refusal names it) grants that certificate, whose logins name it,
  not its plain key.
- `-sign-git` also signs git commits and tags (`gpg.format ssh`): an
  `ssh-keygen -Y` signature in namespace `git`, and no other. The sign
  line names the namespace.
- `-any-data` signs any data with the agent's keys: every `ssh-keygen -Y`
  namespace, and certificates if a key is a CA.
- `-allow-own-agent` takes your shell's own `SSH_AUTH_SOCK` as `-agent`.
  Every key you loaded then signs logins for any host the sandbox
  reaches; narrow it with `-key`.

The last three loosen the default, so each writes a `warning` line to
the log when the relay starts (and to stderr when `-log` is a file):
`doctor` can't see a relay's flags, the log can.

The `raw` list limits where the sandbox can connect, not what the key
can do: while a key is loaded, the sandbox gets a login signature for
whatever session it asks about, including one a colluding allowed host
opened elsewhere. Load keys with `ssh-add -h` destination constraints
(the agent then signs only for the named hosts), a short lifetime, and
a comment you don't mind the sandbox seeing (`ssh-add -L` shows it).

## GPG from a sandbox

A sandbox signs commits, tags and files, and decrypts, with keys it never
holds: its gpg keeps only the public keys, and `secret-proxy gpg-relay`
stands in for its gpg-agent, in front of a dedicated agent on the host.
Give that agent its own `GNUPGHOME` holding only the keys the sandbox may
use (a signing subkey, an encryption subkey) without a passphrase (a key
with one would pop the host's pinentry for every use), never your own
keyring:

```sh
export GNUPGHOME=~/.local/state/vm1/gnupg
gpg -K --with-keygrip
gpg-connect-agent /bye
```

The folder has mode 700; import or create the keys there. `gpg -K` shows
the keygrips to grant, and the last line starts the agent. Then:

```sh
secret-proxy gpg-relay -listen ~/.local/state/vm1/gpg.sock \
  -agent "$(gpgconf --list-dirs agent-extra-socket)" \
  -sign SIGNING_KEYGRIP -decrypt ENCRYPTION_KEYGRIP \
  -name vm1 -log ~/.local/state/vm1/gpg.log
```

In the sandbox, import the public key and make the relay its agent
socket: mount it where `gpgconf --list-dirs agent-socket` points, or
write an Assuan redirect file there
(`printf '%%Assuan%%\nsocket=/run/gpg.sock\n'`), and put `no-autostart`
in its `gpg.conf`. `git commit -S`, `git tag -s`, `gpg --detach-sign` and
`gpg -d` then work as usual.

The relay speaks gpg-agent's protocol to both sides and sends the agent
only lines it writes itself: listing and asking about granted keys,
selecting one, a hash to sign, a ciphertext to decrypt. `-sign` keys
sign and `-decrypt` keys decrypt, nothing else; other keys look absent.
Exporting, importing, deleting or generating keys, passphrase commands,
the smartcard daemon, the agent's environment and a loopback passphrase
prompt are refused, and the sandbox's prompt text and display never
reach the host's pinentry. Each signature or decryption is one JSON line
with the keygrip, written before the agent acts (no line, no signature),
at most 60 a minute; refusals are logged too, at most 30 a minute. The
agent's extra socket is restricted by gpg-agent itself as well, a second
layer. It refuses a socket folder others can write, and your own default
agent as `-agent` when `gpgconf` is there to name it; pointing it at a
dedicated `GNUPGHOME` is still on you.

`-allow-own-agent` takes your own gpg-agent as `-agent`. The grants still
filter (other keys look absent), but granted keys then sign, and a
`-decrypt` key decrypts anything ever encrypted to it, without a prompt
while your passphrase is cached: grant subkeys, not the primary key. The relay writes a `warning` line to its log at start (and
to stderr when `-log` is a file).

What a grant allows is what the key can do: the agent sees a hash, not
what it signs. A granted primary key could also certify (add user IDs,
sign other keys), so grant signing subkeys and keep the primary key off
that agent.

## When the sandbox's agent says no

Inside the sandbox a relay's refusal is all the client gets: ssh,
`ssh-add` and `ssh-keygen -Y` (git's SSH signing) print `agent refused
operation` or a failed signature, gpg `Forbidden` or `No secret key`, and
git then fails to write the commit. The reason is in the relay's log on
the host (its
`-log`, else its stderr): a `refused` line with a `reason`, and the
key's fingerprint or keygrip where it matters. Fix it there, with a
grant or a flag above; copying the key into the sandbox gives up what
the relay is for. The log's `warning` lines at start show which
loosening flags a relay runs with.

## Mail from a sandbox

A sandbox sends mail without the account's password: it speaks SMTP to
`secret-proxy smtp-relay`, which signs in to the mail server with the
stored password and passes the message on. An account is a secret with
an `smtp` block, and the sandboxes that list it in `secrets` may send
through it:

```json
"secrets": [
  { "name": "BOT_MAIL", "smtp": { "server": "smtp.example.com:587",
    "user": "bot@example.com", "from": ["bot@example.com", "*@bots.example.com"] } }
],
"sandboxes": [ { "name": "vm1", "secrets": ["BOT_MAIL"] } ]
```

```sh
secret-proxy set BOT_MAIL
secret-proxy smtp-relay -sandbox vm1 -listen ~/.local/state/vm1/smtp.sock \
  -log ~/.local/state/vm1/smtp.log
```

`set` asks for the account's password.

Gmail and Microsoft 365 want OAuth2 (`AUTH XOAUTH2`): give the account
an `oauth` block, as in [Tokens](tokens.md#tokens-oauth-token-exchange-rotation), and store its
credential (refresh token, client id and, for Google, client secret)
instead of a password. The relay renews the access token from it, stores
the rotated refresh token, and signs in with `XOAUTH2` only (a server
that doesn't offer it is refused; a stored credential is never sent as a
password). A `5xx` refusal drops the access token for the next sign-in
to renew; a `4xx` keeps it. Relays sharing one account take turns renewing through a lock
file in the state folder, so they need the same one (the default; not
across containers with their own), and none sends a refresh token
another already used. A relay whose store refuses the rotated token
keeps the lock until the store takes it; another relay that needs to
renew meanwhile waits a minute, then answers `451` (clients retry).
Stopping waits up to 35 seconds for a renewal under way and tries the
store once more; a relay killed between a renewal and its store write
loses the login with a rotating provider. Such a provider (Microsoft
365, not Google) also makes relays sharing an account renew more often,
each after the other's rotation. The token code's lines go to the
relay's `-log`.

```json
{ "name": "BOT_GMAIL", "smtp": { "server": "smtp.gmail.com:587",
    "user": "bot@example.com", "from": ["bot@example.com"] },
  "oauth": { "token_url": "https://oauth2.googleapis.com/token",
    "grant": "refresh_token", "scope": "https://mail.google.com/" } }
```

In a container, mount the socket's folder and serve it on loopback with
the bridge, ahead of the proxy's own (`secret-proxy bridge -listen
127.0.0.1:2525 -socket /run/smtp/smtp.sock secret-proxy bridge CMD...`);
into a VM, forward it (`ssh -R 2525:SOCKET`). The sandbox's client then
sends to `127.0.0.1:2525` with no sign-in and no TLS (Python's `smtplib`,
`curl smtp://`, `git send-email --smtp-encryption=none`).

- **Which account:** the first one the sandbox lists whose `from` allows
  the envelope sender (`MAIL FROM`): an address, or `*@domain`. A sender
  no listed account allows, and the null sender, are refused. The
  message's `From` (exactly one) and `Sender` headers must be allowed
  senders of the same account, each an address or `Name <address>` (no
  comments, groups or lists, and no `<`, `>` or `@` in the name, even
  encoded, and encoded names only in ASCII-compatible charsets), so what
  a mail program shows is the address checked. Refused by that too: the
  old `addr (Name)` form, escaped quotes in a name, several `From`
  addresses. A name can still mislead (look-alike characters, bidi
  marks); the address sent is always the one checked. The relay reads
  the whole header before anything reaches the server.
- **Server side:** port 465 is implicit TLS and any other port STARTTLS
  (`"tls": "implicit"` or `"starttls"` overrides); the certificate must
  verify for the server's name (system roots plus `extra_roots`). A
  server that doesn't offer STARTTLS is refused: the password doesn't go
  out in plain text (`"off"` only for a secret that
  [opts in](config.md#plain-text-dangerously_allow_plaintext)). Then `AUTH PLAIN`, or `LOGIN` (an `oauth` account:
  `XOAUTH2`). The connection is
  kept for the session's next message through the same account (a
  changed server, login or TLS mode signs in again; a new password, or a
  switch between password and `oauth`, applies from the next sign-in).
- **Client side:** no `AUTH` and no `STARTTLS` (a local socket); `MAIL`
  takes `BODY` and `SIZE` only, `RCPT` no parameters, at most 100
  recipients, 25 MiB, header lines of 998 bytes. Lines must end in CRLF:
  a bare CR or LF, or a NUL, closes the connection and aborts the message
  (the server never gets its end), so the relay and the server always
  agree where a message ends (no SMTP smuggling). Messages are
  dot-unstuffed and stuffed again on the way. A session ends after 25
  errors (refused recipients included: start a new session for a large
  send), and a message must arrive whole within 10 minutes.
- **What the sandbox sees:** the server's own refusals (code and text,
  the password taken out); a failed sign-in or connection is a fixed
  `451`/`454`, and the log says why.
- The config is read again for each message: a grant taken away applies
  to the next one. One JSON line per message (account, server, envelope
  sender, recipient addresses, size, the server's answer), written before
  the relay signs in (no line, no message), at most 30 messages a minute
  per relay (a one-minute window); refusals are logged too, at most 30
  lines a minute. Never the message.

An `smtp` secret has no placeholder, hosts or location, is sandbox-only,
and the proxy never intercepts its server. What a grant allows is what
the account can do: recipients are not limited, so keep accounts
dedicated to the sandbox.

## Reading mail from a sandbox

A sandbox reads a mailbox without the account's password: its mail
program speaks IMAP to `secret-proxy imap-relay` (POP3: `pop3-relay`)
and logs in with the account's name and any password; the relay signs in
to the server with the stored password, or an `oauth` account's access
token (`XOAUTH2`, renewed as for [sending](#mail-from-a-sandbox)), then
passes the session on. An account is a secret with an `imap` or `pop3`
block, or both beside `smtp`: one password or refresh token for the
account, which the relays sharing a state folder renew in turn (two
secrets holding one rotating refresh token would retire each other's).

```json
{ "name": "BOT_MAIL",
  "smtp": { "server": "smtp.example.com:587", "user": "bot@example.com", "from": ["bot@example.com"] },
  "imap": { "server": "imap.example.com:993", "user": "bot@example.com" },
  "pop3": { "server": "pop.example.com:995", "user": "bot@example.com" } }
```

```sh
secret-proxy imap-relay -sandbox vm1 -listen ~/.local/state/vm1/imap.sock \
  -log ~/.local/state/vm1/imap.log
secret-proxy pop3-relay -sandbox vm1 -listen ~/.local/state/vm1/pop3.sock \
  -log ~/.local/state/vm1/pop3.log
```

In a container, serve each socket on loopback with the bridge, nested
(`secret-proxy bridge -listen 127.0.0.1:1143 -socket /run/mail/imap.sock
secret-proxy bridge -listen 127.0.0.1:1110 -socket /run/mail/pop3.sock
CMD...`); into a VM, forward them. The client connects with no TLS and
logs in as the account: `imaplib.IMAP4("127.0.0.1", 1143).login("BOT_MAIL",
"x")`, `curl imap://127.0.0.1:1143/INBOX -u BOT_MAIL:x`, Python's
`poplib`, `curl pop3://127.0.0.1:1110/1 -u BOT_MAIL:x`.

- **Which account:** the one the login names: a secret's name, else the
  first listed account whose block's `user` it is (so one account's login
  never takes another's name). The client's password is never read. An account the sandbox doesn't list is refused with the
  names it may use.
- **Client side:** IMAP `LOGIN` or `AUTHENTICATE PLAIN`, and before that
  only `CAPABILITY`, `NOOP`, `ID` and `LOGOUT`; POP3 `USER` and `PASS` or
  `AUTH PLAIN`, `CAPA`, `QUIT`. No `STARTTLS` or `STLS` (a local socket),
  no APOP; 10 errors before a login close the session. The login's answer
  carries the server's capabilities, less `STARTTLS`, `AUTH=` and
  `UNAUTHENTICATE`.
- **Server side:** 993 (IMAP) and 995 (POP3) are implicit TLS, any other
  port STARTTLS or STLS (`"tls"` overrides); the certificate must verify
  for the server's name. A server that offers no STARTTLS, or greets
  `PREAUTH`, is refused: the password doesn't go out in plain text
  (`"off"` only for a secret that
  [opts in](config.md#plain-text-dangerously_allow_plaintext)). Then
  `XOAUTH2` (an `oauth` account, only that), SASL `PLAIN`, or IMAP `LOGIN`
  (both as literals) or POP3 `USER`/`PASS`. The relay reads every answer
  up to the sign-in's own; the client hears fixed text (`NO
  [AUTHENTICATIONFAILED]`, `NO [UNAVAILABLE]`; POP3 `-ERR [AUTH]`, `-ERR
  [SYS/TEMP]`) and the log says why (the step, `OK`, `NO` or `BAD`, and
  a response code's first word: never the server's text), so nothing the
  server says while the password is in play (a refusal quoting it)
  reaches the sandbox or the log. Only a refusal of the credential (IMAP
  `NO` without a try-later code like `[UNAVAILABLE]`; POP3 `-ERR` but
  `[SYS/TEMP]`, `[IN-USE]`, `[LOGIN-DELAY]`) drops an `oauth` account's
  access token for the next login to renew; anything else is a temporary
  failure that keeps it (for sending, a `4xx` keeps it too).
- **After the login** the session passes through as is, both ways, as
  with the [database relays](databases.md#databases): the relay has read
  every answer up to the sign-in's own, so what follows is the mailbox,
  passed on unscrubbed (a message holding the password is mail, and comes
  through). `IDLE` works, with no idle limit; anything else, `COMPRESS`
  included, passes through unparsed, the client's own `CAPABILITY` and
  its full list too. Only the login's answer leaves out `UNAUTHENTICATE`;
  the relay doesn't block the command: on a server that takes it (RFC
  8437), a client can sign out and log in as an account of its own, with
  credentials it holds, while the log still names the granted one. No
  stored secret is involved.
- The config is read again for each login, and each session's grant
  every 5 seconds: a grant taken away, or the account's server, login or
  TLS mode changed, ends its sessions. One JSON line per login (account,
  server), written before the relay signs in (no line, no session), at
  most 30 logins a minute per relay; one when a session ends (the bytes
  the server sent), and refusals, at most 30 lines a minute. Never a
  password or the mail. At most 32 sessions at a time per relay.

What a grant allows is what the account can do: the client can delete
and move mail, and append it. Keep accounts dedicated to the sandbox.
