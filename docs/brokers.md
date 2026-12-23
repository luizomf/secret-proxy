# Message brokers

Part of the [secret-proxy docs](README.md).

A broker password works like a [database](databases.md#databases) one: a
secret with a `database` binding whose protocol is `amqp` (RabbitMQ and
other AMQP 0-9-1 brokers), `mqtt` (3.1, 3.1.1 and 5) or `kafka` (SASL). The
client connects through a relay socket the proxy serves, with no password
(or any placeholder); the proxy logs in to the broker as the binding's
user with the stored password, then passes the session on.

```json
"secrets": [
  { "name": "RABBIT", "sandbox_only": true,
    "database": { "protocol": "amqp", "address": "rabbit.internal:5671", "user": "app" } },
  { "name": "SENSORS", "sandbox_only": true,
    "database": { "protocol": "mqtt", "address": "mqtt.example.com:8883", "user": "bot" } },
  { "name": "EVENTS", "sandbox_only": true,
    "database": { "protocol": "kafka", "address": "kafka-1.internal:9093", "user": "app",
                  "mechanism": "SCRAM-SHA-512", "brokers": ["kafka-2.internal:9093", "kafka-3.internal:9093"] } }
],
"sandboxes": [
  { "name": "site-bot", "internal": ["rabbit.internal:5671", "kafka-1.internal:9093", "kafka-2.internal:9093", "kafka-3.internal:9093"],
    "secrets": ["RABBIT", "SENSORS", "EVENTS"] }
]
```

The fields are the database ones (`address`, `user`, `tls`, `server_ca`,
`listen`; see [Databases](databases.md#databases)), plus for Kafka:

| Field       | Meaning                                                                    |
| ----------- | -------------------------------------------------------------------------- |
| `mechanism` | Kafka, required: `PLAIN`, `SCRAM-SHA-256` or `SCRAM-SHA-512`, the one the user logs in with. Never negotiated: a broker that doesn't enable it gets no login |
| `brokers`   | Kafka: the cluster's other brokers, `host:port` as each advertises itself (its `advertised.listeners`) |

`tls` is `verify` by default (TLS from the first byte: AMQPS on 5671,
MQTT on 8883, Kafka's `SASL_SSL`). AMQP's PLAIN and AMQPLAIN, MQTT's
CONNECT and Kafka's PLAIN carry the password itself, so the config
refuses `tls` `off` for them unless `address` (and every broker) is
loopback, or the secret [opts in](config.md#plain-text-dangerously_allow_plaintext).
Kafka's SCRAM sends only a proof and may go `off`
([Accepted risks](limits.md#accepted-risks)).

Set the password with `secret-proxy set NAME`. Each sandbox granted the
secret gets its sockets in `SANDBOX_DIR/NAME/db/VAR/` (mounted at
`/run/secret-proxy/db/VAR`):

MQTT: clients that take a Unix socket use it as is (paho-mqtt:
`Client(transport="unix")`, then
`connect("/run/secret-proxy/db/SENSORS/mqtt.sock")`):

```sh
mosquitto_pub --unix /run/secret-proxy/db/SENSORS/mqtt.sock -t t -m hi
```

AMQP: pika and most clients want TCP, so bridge the socket to a port:

```sh
secret-proxy bridge -listen 127.0.0.1:5672 -socket /run/secret-proxy/db/RABBIT/amqp.sock CMD...
```

Kafka: bridge the folder; each broker gets its port, bootstrap from the
first:

```sh
secret-proxy bridge -socket /run/secret-proxy/db/EVENTS CMD...
kcat -b 127.0.0.1:9093 -L
```

On the host, `listen` gives a loopback port (Kafka: the brokers on the
ports after it). The access log has a line when a session opens and one
when it closes (`AMQP`, `MQTT`, `KAFKA`, and `"tls"` with the TLS version
agreed upstream, none for a plain session); no log holds the password. Each
socket takes at most 128 connections, and idle sessions stay open.

- **AMQP 0-9-1.** The relay passes the broker's `Connection.Start` on
  (its capabilities included), offering the client PLAIN and AMQPLAIN;
  the client's `Start-Ok` keeps its properties but loses its
  credentials, and the relay logs in with PLAIN (AMQPLAIN when the
  broker offers no PLAIN). From the broker's `Tune` on, the client
  tunes, opens its vhost and heartbeats with the broker itself. A
  later `Start-Ok`, `Secure-Ok` or `Update-Secret` closes the
  connection, as does any `Connection` method on a channel other than
  0. A broker that answers with a challenge
  (`Connection.Secure`) is refused. AMQP 1.0 isn't relayed. A broker that
  refuses the login sends its own `Connection.Close` (`ACCESS_REFUSED`)
  to the client; other failures come as a `Close` from the relay that
  says why.
- **MQTT.** The client's CONNECT goes to the broker with the binding's
  user and the stored password in place of the client's (any, or none);
  the broker's CONNACK comes back as it is. A v5 CONNECT naming an
  Authentication Method (enhanced auth) is refused, as are a second
  CONNECT and an AUTH (re-authentication) later. The client picks its
  own client id: give the user an ACL that bounds it if that matters.
- **Kafka.** A client bootstraps from one broker, then connects to the
  brokers the metadata names, so every broker gets a socket of its
  own, `kafka-PORT.sock`: `address` on its own port, then each of
  `brokers` on the ports after it (9093, 9094, 9095 above), which
  `bridge` serves on `127.0.0.1:PORT`. The relay rewrites the brokers
  that Metadata, FindCoordinator, DescribeCluster and Produce name to
  those ports. Each socket dials only its configured broker: the relay
  never dials an address it read off the wire, so a broker (or anyone
  in its place) that advertises another sends the client nowhere the
  password goes. A broker the binding doesn't list is advertised as
  `unrelayed-broker.secret-proxy.invalid`, and the proxy's log names
  it with the fix (add it to `brokers`). Two Kafka grants whose ports
  overlap can't share a sandbox (the config says which); grant them to
  separate ones.
  Connect with `security.protocol=PLAINTEXT`, or `SASL_PLAINTEXT` with
  PLAIN and any password (the relay answers it; SCRAM from the client is
  declined, as it would need the client's password). Requests pass an
  allowlist of API keys and versions the relay has read; the rest close
  the connection, and the relay's ApiVersions answer leaves them out, so
  clients don't ask: delegation tokens and SCRAM credentials (each would
  hand out or change a credential that works without the relay), the
  brokers' and controllers' own APIs, share groups, Fetch from v16 and
  DescribeQuorum from v2. A broker with `connections.max.reauth.ms` set
  drops each session when its login expires; clients reconnect.

What the broker allows is its business: give the binding a user that
can't manage users (RabbitMQ: no `administrator` tag; Kafka: no `Alter`
on the cluster, no delegation tokens; Mosquitto and others: an ACL that
bounds topics). `deploy/mq-rig/rig.sh` (`just mq-rig`) runs RabbitMQ 4,
Mosquitto 2 and a two-broker Kafka 4.3 cluster in Docker with pika,
paho-mqtt, `mosquitto_pub`/`mosquitto_sub`, kcat and the Java clients in
`--network none` containers, and sweeps every log and client output for
the passwords.
