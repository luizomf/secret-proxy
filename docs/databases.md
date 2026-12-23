# Databases

Part of the [secret-proxy docs](README.md).

A database password is a secret with a `database` binding: the client
logs in through a socket the proxy serves, with no password (or any
placeholder), and the proxy logs in to the server as the binding's user
with the stored password, then passes the session on: Postgres,
MySQL and MariaDB, Redis, MongoDB, LDAP (a bind) and Microsoft SQL
Server. Message brokers (RabbitMQ, MQTT, Kafka) use the same binding:
[Message brokers](brokers.md#message-brokers).

```json
"secrets": [
  { "name": "APP_DB", "sandbox_only": true,
    "database": { "protocol": "postgres", "address": "db.example.com:5432", "user": "app" } },
  { "name": "CACHE", "sandbox_only": true,
    "database": { "protocol": "redis", "address": "cache.internal:6380", "user": "bot", "server_ca": "cache-ca.pem" } }
],
"sandboxes": [
  { "name": "site-bot", "internal": ["cache.internal:6380"], "secrets": ["PG=APP_DB", "CACHE"] }
]
```

| Field       | Meaning                                                                    |
| ----------- | -------------------------------------------------------------------------- |
| `protocol`  | `postgres`, `mysql` (MySQL and MariaDB), `redis`, `mongodb`, `ldap` or `mssql` |
| `address`   | The server, `host:port`. A sandbox reaches it under its own policy: an internal address needs the sandbox's `internal` list, `deny` applies |
| `user`      | Who the relay logs in as. Redis: leave it out for `requirepass` (the default user). LDAP: the bind DN |
| `tls`       | `verify` (default): TLS to the server, its certificate checked for the address's name; a server that won't do TLS is a failure, never a fallback (LDAP: StartTLS, or LDAPS on port 636; MSSQL: TLS inside TDS's PRELOGIN). `off`: plain, for loopback or a network you trust (Redis's `AUTH` then carries the password in clear; warned at load and by `doctor` off loopback); LDAP and MSSQL, whose logins carry the password itself, only for a secret that [opts in](config.md#plain-text-dangerously_allow_plaintext). `implicit`, LDAP and MSSQL: TLS from the first byte (LDAPS on another port; TDS 8 strict) |
| `server_ca` | With `verify` or `implicit`: a PEM file (relative to the config's folder) of the CA that alone vouches for the server |
| `listen`    | A loopback `host:port` where the host's own clients reach the relay (not with `sandbox_only`) |
| `allow_md5` | Postgres: accept the server asking for md5 (SCRAM-SHA-256 always is)      |
| `allow_cleartext` | Postgres, MySQL: accept the server asking for the password itself (LDAP, PAM, a pooler; MySQL's `mysql_clear_password`); `verify` only, or `off` for a secret that [opts in](config.md#plain-text-dangerously_allow_plaintext) |
| `auth_db`   | MongoDB: the database the user is defined in (default `admin`)            |
| `auth_plugin` | MySQL protocol, MariaDB accounts: `ed25519` or `parsec`, the account's login plugin. The relay's first answer is then empty instead of a fast-hash scramble of the password, and a switch to any other plugin is refused. Matters most with `tls` `off` |

Set the password with `secret-proxy set NAME` (there is no `add` for
these). Each sandbox granted the secret gets a socket in its folder,
`SANDBOX_DIR/NAME/db/VAR/` (VAR as in `"VAR=NAME"`, else NAME), so with the
folder mounted at `/run/secret-proxy` as usual:

```sh
psql "host=/run/secret-proxy/db/PG user=app dbname=app"
redis-cli -s /run/secret-proxy/db/CACHE/redis.sock PING
mysql --socket=/run/secret-proxy/db/MY/mysqld.sock -u app app
mongosh "mongodb://%2Frun%2Fsecret-proxy%2Fdb%2FMONGO%2Fmongodb.sock/app?directConnection=true"
ldapwhoami -x -H ldapi://%2Frun%2Fsecret-proxy%2Fdb%2FLDAP%2Fldap.sock
secret-proxy bridge -listen 127.0.0.1:1433 -socket /run/secret-proxy/db/SQL/mssql.sock \
  sqlcmd -S 127.0.0.1 -No -U app -P any -Q "select suser_sname()"
```

libpq finds `.s.PGSQL.5432` in the folder by itself.

A driver that only does TCP (every SQL Server client but a Go one given
a dialer) gets a loopback port from `secret-proxy bridge -listen
127.0.0.1:5432 -socket /run/secret-proxy/db/PG/.s.PGSQL.5432`, or runs
under it as above.
The socket names the sandbox and the binding: a client picks neither the
server nor the user. The proxy keeps the sockets in step with the grants
(within 2 s); a revoked or changed grant closes its socket and the
sessions on it. Each relay socket takes at most 128 connections, and an
idle session is never cut (pools sit quiet for hours). The access log has
one line when a session opens and one when it closes (`POSTGRES`,
`MYSQL`, `REDIS`, `MONGODB`, `LDAP` or `MSSQL`, the server, its bytes,
and `"tls"`, the TLS version agreed upstream: `1.2` or `1.3`, none for a
plain session); neither log ever holds the password.

- **Postgres.** The client must log in as the binding's `user` (another
  is refused, as is a `replication` connection). The relay speaks
  SCRAM-SHA-256 upstream (with channel binding, `-PLUS`, over TLS),
  checks the server's proof and refuses an iteration count outside
  4096-1048576, so a server that isn't the one holding the password
  learns nothing cheap to crack. md5 only with `allow_md5`; the password
  itself only with `allow_cleartext`, over checked TLS (or `off`, for a
  secret that [opts in](config.md#plain-text-dangerously_allow_plaintext)); one method per
  login (a server asking for a second after an answer is refused);
  nothing else (GSS, SSPI). A
  `CancelRequest` (Ctrl-C) goes to the binding's server. The client's
  `SSLRequest` is answered no: the local hop is a socket. Don't set
  `require_auth` or `channel_binding=require` on the client: the relay
  answers `AuthenticationOk` itself. Passwords outside printable ASCII
  are refused for SCRAM (the relay doesn't do SASLprep's Unicode
  normalization).
- **Redis.** The relay logs in when the client connects (`AUTH`, after
  TLS), then reads every command. A client's `AUTH` becomes the relay's
  own (the binding's user and password), so a client set up with a
  placeholder password works and none logs in as another user; `HELLO`
  loses its `AUTH` (the connection is logged in already), and any option
  but `SETNAME` closes the connection. So do `RESET` (logs out), `CONFIG` (`CONFIG GET
  requirepass` reads the password), `REPLICAOF`/`SLAVEOF` and `CLUSTER
  MEET`/`REPLICATE` (the server would log in to an address the client
  names, with `masterauth`), `ACL`
  other than `WHOAMI`, `CAT`, `LOG`, `USERS`, `DRYRUN`, `GENPASS`, a
  command name outside printable ASCII (Redis reads names up to a NUL),
  an inline command or a malformed one. One server: Cluster and Sentinel
  redirect clients to other addresses.
- **MySQL and MariaDB.** The client must log in as the binding's `user`.
  The relay greets it with the server's version and a scramble of its
  own, and logs in upstream with `caching_sha2_password` (fast, or full
  authentication), `mysql_native_password`, or MariaDB's `ed25519` and
  `parsec` (a signature of the server's nonce, with a key derived from
  the password), following one auth switch. The relay's first answer is
  a scramble for the greeting's plugin (`mysql_native_password`'s
  SHA-1, or caching_sha2's SHA-256), whatever plugin the account uses,
  so with `tls` off anyone who reads the network gets a fast hash of
  the password to crack offline; parsec's PBKDF2 doesn't slow that
  down. On a MariaDB `ed25519` or `parsec` account, `auth_plugin` makes
  that first answer empty.
  A password sent as is (caching_sha2's full authentication, a cold
  cache after a server restart; `sha256_password`; `mysql_clear_password`
  only with `allow_cleartext`) goes only over checked TLS (but
  `mysql_clear_password` over `off`, for a secret that
  [opts in](config.md#plain-text-dangerously_allow_plaintext)): with `tls`
  off, a caching_sha2 user logs in only once the server has it cached,
  and whoever answers in the server's place gets hashes it can crack
  offline. Not supported: the pre-4.1 method. A login the relay won't
  finish, or a client that walks away or stalls (5 s) mid-handshake,
  still ends cleanly upstream (a wrong answer of the right shape, or
  the binding's own login and a quit), so the server doesn't count
  handshake errors against the proxy's host (`max_connect_errors`
  blocks it for every client). A server whose
  certificate fails the check (expired, another CA or name) gets its TLS
  handshake finished anyway (except under FIPS or a TLS `GODEBUG`, where
  crypto/tls checks it), then a login as `secret-proxy-tls-failed`
  with no password, declined, over a connection that carries nothing of
  the binding's. That holds for the plugins above; a
  server whose `connect_timeout` is under about 6 s, a plugin the relay
  doesn't know, or TLS that fails before it's finished (no common
  version, a hang-up) can still count them.
  A login the relay declines upstream (the server offers no TLS while
  `tls` is `verify`, or asks for a method the relay refuses, like a full
  authentication over a plain connection after a server restart) is a
  wrong password for the binding's user, except on a `parsec` account:
  there the relay's answer ends the login as a plugin error, which
  MariaDB counts toward neither `max_password_errors` nor the host.
  Where the
  server locks accounts after failed logins, a sandbox retrying such a
  binding can lock that user out: in MySQL, an account with both
  `FAILED_LOGIN_ATTEMPTS` and `PASSWORD_LOCK_TIME` set (both off by
  default; consecutive failures only); in MariaDB, the global
  `max_password_errors` (4294967295 by default), until `FLUSH
  PRIVILEGES`. A client the relay turns away itself (another user, a
  stall) isn't one by itself: the relay finishes that login as the
  binding's user, which fails only where the binding's own login would.
  A wrong stored password on a `parsec` user costs more: MariaDB counts
  each failed parsec login as a handshake error against the proxy's
  host. A login that succeeds resets the count, but once it reaches
  `max_connect_errors` (100 by default) the host is blocked for every
  client until `FLUSH HOSTS` (`mariadb-admin flush-hosts`) on the
  server. So for a parsec binding (`auth_plugin` parsec, or one seen
  switching to parsec) the relay checks a stored value nobody has
  logged in with yet by itself, one login-and-quit at a time, before
  any client logs in; clients wait on that check. A check the server
  never greeted (no connection, a hang-up or "too many connections" in
  its place) says nothing of the password, so the waiting clients let
  one more check run, a quarter second later, before they hear that
  error; a TLS failure (maybe a changed certificate) answers them all
  at once, and one a sandbox's own policy refused answers only that
  sandbox. After 2 refusals in a
  row ("access denied", 1045; not other errors) it holds the binding:
  it refuses locally, tells the client the binding is on hold, and logs
  the fix on the host. Any `secret-proxy set NAME` (the same value again
  too) or a proxy restart releases the hold. A value that logs in runs
  at most 8 logins of that binding at once, so a burst after a rotation
  on the server stays under the count, and at most 4 of them from one
  sandbox (or the host's port), so a sandbox that stalls its logins
  can't take every slot (two such sandboxes still can); a refusal sends
  it back to the check. Several held bindings still add up. Without
  `auth_plugin`, a binding counts as parsec only once a login has seen
  the switch, again after each restart, so set `auth_plugin: parsec` on
  parsec accounts. Fix the password (`secret-proxy set NAME`), then flush if
  the host is blocked.
  The relay strips compression and `LOCAL
  INFILE` (the server could ask for any file the client can read) from
  what it offers the client; `COM_CHANGE_USER` and MariaDB's `COM_MULTI`
  close the connection. The local hop is a socket, without TLS: the
  `mariadb` client (11.4 and later) needs `--skip-ssl`, and a client set
  to require TLS is refused.
- **MongoDB.** Connect with no credentials and `directConnection=true`
  (the relay is one server; a replica set's other members are out of
  reach). The relay logs in with SCRAM-SHA-256 (SCRAM-SHA-1, for a user
  that has nothing else, only over checked TLS), checking the server's
  proof, then reads each message: `saslStart`, `saslContinue`,
  `authenticate` and `logout` close the connection; a `hello` loses
  `speculativeAuthenticate` and `compression`, so the session stays the
  binding's and nothing is compressed past the relay; compressed or
  checksummed messages and legacy opcodes other than a `hello` are
  refused. Passwords must be printable ASCII (no SASLprep).
- **LDAP.** The relay waits for the client's first message, then binds
  upstream (simple bind over StartTLS or LDAPS; in clear with `tls`
  `off`, which takes [opting in](config.md#plain-text-dangerously_allow_plaintext)) as `user` with the
  stored password, and reads every message after. A bind with no DN or
  with the binding's own (case and spaces around separators aside), any
  password, or SASL `EXTERNAL`, becomes the relay's bind again. A bind
  as another DN is refused (`invalidCredentials`) and goes nowhere, even
  with that user's real password: apps check a user's password by
  binding as them, and a rewrite would say yes to any. Other SASL
  mechanisms get `authMethodNotSupported`; use a simple bind
  (`ldapsearch -x`) or `-Y EXTERNAL`. A client's StartTLS is refused (the
  local hop is a socket; drop `-Z`), as is every Password Modify
  (`ldappasswd`), whatever entry it names: the server may know the
  binding by a spelling the relay can't match (`2.5.4.3=app`, an escaped
  character), and on it the operation would break the stored password,
  or have the server make one up and hand it to the client. Change
  passwords on the server. Refused too: the pre-read, post-read and
  dereference controls (they return entries around the filter that
  follows). Entries come back without `userPassword`, `authPassword`,
  Samba's NT and LM hashes, `unicodePwd`, `krbPrincipalKey`, OpenLDAP's
  `olcRootPW` and `pwdHistory`, a gMSA's `msDS-ManagedPassword` and the
  LAPS password attributes; that list guards against accidents, and
  the server's ACL stays the real guard. The relay follows no referral: a client that does
  leaves the relay (and a sandbox can't reach the other server).
- **MSSQL.** SQL Server authentication only. The relay answers the
  client's PRELOGIN itself, encryption not supported (the local hop is
  a socket), so the client must allow that: `sqlcmd -No`, ODBC
  `Encrypt=Optional`, go-mssqldb `encrypt=disable` or `false`,
  Microsoft.Data.SqlClient and JDBC `Encrypt=false`; a client left on
  Encrypt mandatory or strict gives up on its own. Its login must name
  the binding's `user` (case aside, as SQL Server compares logins), with
  any password; Windows (SSPI) and Entra ID (FEDAUTH) logins, a password
  change at login and `AttachDBFilename` are refused. Upstream the relay
  uses TLS (TDS only XOR-scrambles the password; none with `tls` `off`,
  which takes [opting in](config.md#plain-text-dangerously_allow_plaintext)): inside PRELOGIN
  as TDS 7.x does, or with `tls` `implicit` from the first byte (TDS 8
  strict, ALPN `tds/8.0`; SQL Server 2025 on Linux takes it, 2022
  refuses it with error 17821). The relay offers TLS 1.2 and 1.3; SQL
  Server does 1.3 only on strict, so inside PRELOGIN it picks 1.2 even
  with 1.3 allowed, and on strict 1.3 when `network.tlsprotocols`
  allows it (2025; 2022 on Linux has no 1.3). The access log's `tls`
  says which. Give SQL Server a certificate (`mssql-conf
  set network.tlscert`): its self-signed fallback changes at every
  restart and no CA vouches for it. The relay rebuilds the login with
  the binding's user and the stored password, keeps the client's
  options (database, app name, features such as UTF-8) and passes the
  server's answer on; a login field past TDS's limits (128 characters
  for most) is refused, and so is a stored password over 128
  characters. After it, whole packets pass, and MARS frames when the
  client asked for MARS and the server agreed; a second login, SSPI or
  PRELOGIN packet, bare or inside a MARS frame, closes the connection.
  A login the server routes elsewhere (Azure SQL's Redirect policy, a
  read-only routing list) is refused: use the Proxy policy or the
  listener's own address.

What the server shows and allows is the server's business: give the
binding a user that can't read credentials or make new ones. In
Postgres, not a superuser (`pg_authid` holds the password's verifier),
and since any role may `ALTER ROLE CURRENT_USER PASSWORD` (a password
of the agent's own, and the stored one broken), limit the role in
`pg_hba.conf` to the proxy's address. In Redis, an ACL user without
`@admin` and `@dangerous` rather than `requirepass`'s all-powerful
default user. In MySQL, no `SELECT` on `mysql.user`; any user may `SET
PASSWORD` for itself, so limit its host to the proxy's address. In
MongoDB, no `viewUser` (with `showCredentials` it reads the stored keys)
and no `changeOwnPassword`. In LDAP, a DN that may not read password
attributes (the relay strips the usual ones, not a schema's own) nor
write its own `userPassword` with a Modify (OpenLDAP's common `by self
write` allows both). In SQL Server, not `sysadmin` (`sys.sql_logins`
holds the password hash), and no linked servers it can create or
use as itself (the server would log in elsewhere with the binding's
password). `deploy/db-rig/rig.sh` (`just db-rig`) runs
Postgres 17, MySQL 8.4 and 9, MariaDB 11, Redis 8 and MongoDB 8 in
Docker with psql and libpq 18, pgx, psycopg, the mysql and mariadb
clients, go-sql-driver, PyMySQL, redis-cli, redis-py, mongosh and
pymongo in `--network none` containers, and sweeps every log and client
output for the passwords. `deploy/db-rig/ldap-mssql.sh` (also in `just
db-rig`) does the same for OpenLDAP with ldapwhoami, ldapsearch,
ldappasswd and python ldap3, and SQL Server 2025 with sqlcmd (ODBC
Driver 18), go-mssqldb, pymssql and pyodbc. pyodbc runs ODBC Driver 18
with `MARS_Connection=yes`: two result sets read in turns on one
connection, and a 200000-character parameter sent while both are open,
over both bindings (a MARS session by SQL Server's own
`net_transport`; without MARS the driver finds the connection busy).
SQL Server allows TLS 1.2 and 1.3 (`MSSQL_TLS`), and the rig holds the
access log's `tls` to 1.2 in-band and 1.3 on strict. SQL Server is
amd64 only, so on an arm64 Docker (Apple silicon) it runs under
emulation; it passes on a native x86-64 Linux host too. The rig uses
CU5: the newest build when it was written (CU11) dies in about half its
starts, native x86-64 included, whatever TLS it allows.
