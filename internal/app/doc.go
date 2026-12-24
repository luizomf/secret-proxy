// Package app is secret-proxy itself: the HTTPS proxy that swaps
// placeholders for real values, the relays that sign in for a client
// (databases, mail), its config, and the commands that set it up and
// check it.
//
// It is one package on purpose. The proxy, its relays and its token
// engine share state: one config and its reload lock, the held and
// rotating tokens with their per-key locks, the CA, the shutdown. The
// database relays are the Proxy's own listeners, under its lock;
// smtp-relay runs a Proxy as its token engine; and a token is refreshed
// under the same locks a request swaps it under. Moving any of them out
// would export those internals to the one package that uses them
// (counted: about 70 references from the proxy into a tokens
// package, 40 to 70 each way for the database relays) and remove no
// difficulty. What
// shares none of that state lives below app: relay (agent-relay,
// gpg-relay), capture (the host catcher), store, ca, files, hostname,
// tunnel and cli. The proxy and its commands also share one test harness
// (a real proxy against a fake upstream, helpers_test.go).
//
// Files group by feature through their name prefix, and a _darwin,
// _linux, _unix or _other suffix is that file's platform variant. Most
// test files share a source file's name; the rest name the behaviour
// they test, and rig_*_test.go run against real servers in Docker
// (rig_test.go).
//
//   - proxy.go, listen.go, upstream_sock*.go: the proxy's sockets, the
//     sandboxes' and the pooled upstream connections
//   - swap.go, locate*.go, kubeproto.go, grpc.go, body.go, multipart.go,
//     scrub.go, respond*.go: where a value goes into a request, and what
//     comes back out of a response
//   - config.go, sandbox.go, policy.go, noproxy.go: what may reach where
//   - tokens*.go: OAuth tokens the proxy holds, refreshes and rotates
//   - jwt.go, totp.go, sigv4*.go, sts.go, digest.go, clientcert.go,
//     seal.go, websocket.go: the other binding kinds
//   - signers.go, azure.go, azure_sas.go, oci.go, hmac.go, ntlm.go:
//     requests signed, or logins answered, again with the real value;
//     signer_add.go and signer_check.go: add's flags and check's probes
//     for them
//   - dbrelay*.go: the database and broker relays (Postgres, MySQL,
//     MongoDB, Redis, LDAP, MSSQL; AMQP, MQTT, Kafka) and the SCRAM
//     sign-in three of them use
//   - smtprelay*.go: smtp-relay
//   - mailrelay*.go: imap-relay and pop3-relay, and what the mail relays
//     share (mail secrets, the server's TLS, the oauth token engine)
//   - capture_*.go: the proxy's side of host capture (the catcher is
//     internal/capture)
//   - peer*.go: who is on the other end of a socket
//   - caller*.go: which program that is, a name for the log
//   - access.go, servelog*.go, status.go: the logs, and the Proxy-Status
//     header on the proxy's own answers
//   - commands.go, add.go, manage.go, migrate.go, setup.go, doctor.go,
//     checkverdict.go, stale.go, logcmd.go, watch*.go: the commands
//   - sys.go, terminal_*.go, lockfile_*.go: the machine the commands run
//     on: service manager, terminal, file locks
package app
