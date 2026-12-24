# Documentation

New here? Start with the [guide](GUIDE.md).

| Page                                | What's in it |
| ----------------------------------- | ------------ |
| [Guide](GUIDE.md)                   | Step by step: install, add, rotate, remove, everyday commands, troubleshooting, a sandbox, uninstall |
| [How it works](how-it-works.md)     | Threat model, the swap rules, errors, network changes, reload |
| [What it covers](what-it-covers.md) | Every kind of key, login and signature the proxy handles, and related work |
| [Install](install.md)               | `setup`, stores, Linux without systemd, `keychain-acl` |
| [Config](config.md)                 | Every field, where a secret goes, placeholders, client certificates |
| [Tokens](tokens.md)                 | OAuth, `issued_by`, `rotate`, proxy-signed JWTs, TOTP codes, GitHub secrets (`seal`) |
| [AWS SigV4](sigv4.md)               | Signing, presigned URLs, chunked uploads, STS `AssumeRole` |
| [Other signers](signers.md)         | Azure Shared Key, OCI, a declared HMAC, NTLM |
| [Commands](commands.md)             | Every command, opting a process in, when the proxy is down, rollback |
| [Sandboxes](sandbox.md)             | Sandbox mode for containers and the egress policy |
| [Relays](relays.md)                 | SSH, GPG and mail from a sandbox |
| [Databases](databases.md)           | Postgres, MySQL and MariaDB, Redis, MongoDB, LDAP, SQL Server |
| [Message brokers](brokers.md)       | RabbitMQ (AMQP 0-9-1), MQTT, Kafka |
| [Host capture](capture.md)          | Every program of your user through the proxy, Linux and macOS |
| [Logs](logs.md)                     | The proxy's log, the access log, `watch`, `log -f`, `-summary`, `-hints` |
| [Tests and status](testing.md)      | What the tests and rigs prove, benchmarks, where it has run |
| [Limits](limits.md)                 | What no proxy can carry, what it can't stop, accepted risks |
| [Security policy](../SECURITY.md)   | How to report a vulnerability |
