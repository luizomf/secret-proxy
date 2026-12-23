#!/bin/bash
# Message broker relays end to end in Docker (Docker Desktop on a Mac, or
# Linux): RabbitMQ (AMQP 0-9-1), Mosquitto (MQTT) and a two-broker Kafka
# cluster (KRaft, SASL), with real clients. The proxy, built from this
# checkout, runs in a Linux container with its state on a Docker volume;
# each client runs with --network none and only its sandbox's folder of
# that volume mounted, so the relay sockets are its only way out. Clients
# log in with no password or a placeholder; the servers check the real
# ones.
#
#   deploy/mq-rig/rig.sh [keep]     # keep: leave containers, volume, files
#
# Needs network for images (and pip modules on the first run). The real
# passwords are random per run and never printed; the last step sweeps
# every log and client output for them.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
KEEP=${1:-}
rnd(){ head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "$1"; }
N=sp-mqrig-$(rnd 6)   # its own names: other rigs may run on this Docker at once
RABBIT_IMG=${RABBIT_IMG:-rabbitmq:4}
MOSQ_IMG=${MOSQ_IMG:-eclipse-mosquitto:2}
KAFKA_IMG=${KAFKA_IMG:-apache/kafka:4.3.1}
KCAT_IMG=${KCAT_IMG:-edenhill/kcat:1.7.1}
KCAT_PLATFORM=${KCAT_PLATFORM:-linux/amd64}   # its only build (emulated on arm64)
PY_IMG=${PY_IMG:-python:3.13-slim}
GO_IMG=golang:$(awk '/^go /{print $2}' "$REPO/go.mod")
W=$(mktemp -d "${TMPDIR:-/tmp}/sp-mqrig.XXXXXX"); chmod 755 "$W"
# pip's cache: a named volume (secret-proxy-rigcache-pip), not a host folder,
# since Docker Desktop holds a host file handle per file a bind mount serves.
VOL=$N-state
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $(echo "$2" | tail -c 900)"; return 0; }
# expect NAME WANT-SUBSTRING OUTPUT (every output lands in out/clients.log for the sweep)
expect(){ printf '%s\n' "$3" >> "$W/out/clients.log"; case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $3";; esac; }
cleanup(){
  if [ -z "$KEEP" ]; then
    docker rm -f $N-proxy $N-rabbit $N-rabbit2 $N-mosq $N-kafka1 $N-kafka2 >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; docker volume rm $VOL >/dev/null 2>&1
    rm -rf "$W"
  else echo "kept: $W, containers $N-*, network $N, volume $VOL"; fi
}
trap cleanup EXIT

# Real passwords, never printed. Characters PLAIN, SCRAM and the
# brokers' own config files must carry.
# (Kafka's --add-scram splits on = and ,: none in its passwords.)
PW_RABBIT="rb+/=$(rnd 24)"; PW_MQTT="mq+/=$(rnd 24)"; PW_K512="k5+/-$(rnd 24)"; PW_K256="k2+/-$(rnd 24)"
PW_KPLAIN="kp+/-$(rnd 24)"; PW_BAD="bad+/-$(rnd 24)"; PW_ADMIN="adm$(rnd 24)"
PH=proxymanaged-mq-placeholder-000
mkdir -p "$W/certs" "$W/out" "$W/bin" "$W/kafka" "$W/mosq" "$W/rabbit"

echo "== build the proxy"
arch=$(docker info -f '{{.Architecture}}'); case $arch in aarch64|arm64) arch=arm64;; *) arch=amd64;; esac
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/bin/secret-proxy" ./cmd/secret-proxy) || exit 1

echo "== certificates, network, volume"
(cd "$W/certs" && openssl req -x509 -sha256 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout ca.key -out ca.pem -days 2 \
   -subj "/CN=sp-mq-rig" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
 openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout server.key -out srv.csr -subj "/CN=mq.rig" 2>/dev/null &&
 printf "subjectAltName=DNS:rabbit.rig,DNS:rabbit2.rig,DNS:mqtt.rig,DNS:kafka1.rig,DNS:kafka2.rig\nextendedKeyUsage=serverAuth\n" > srv.ext &&
 openssl x509 -req -sha256 -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile srv.ext 2>/dev/null &&
 openssl req -x509 -sha256 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout other.key -out other-ca.pem -days 2 \
   -subj "/CN=sp-mq-rig-other" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
 cat server.crt server.key > keystore.pem && chmod 644 ./*) || { echo "openssl failed"; exit 1; }
docker network create $N >/dev/null && docker volume create $VOL >/dev/null || exit 1

echo "== RabbitMQ ($RABBIT_IMG): 5672 plain, 5671 TLS, an app user; a second offering only AMQPLAIN"
cat > "$W/rabbit/rabbitmq.conf" <<'EOF'
listeners.tcp.default = 5672
listeners.ssl.default = 5671
ssl_options.cacertfile = /certs/ca.pem
ssl_options.certfile = /certs/server.crt
ssl_options.keyfile = /certs/server.key
ssl_options.verify = verify_none
loopback_users = none
EOF
docker run -d --name $N-rabbit --network $N --network-alias rabbit.rig -v "$W/certs:/certs:ro" \
  -v "$W/rabbit/rabbitmq.conf:/etc/rabbitmq/conf.d/90-rig.conf:ro" -e RABBITMQ_DEFAULT_USER=admin -e RABBITMQ_DEFAULT_PASS="$PW_ADMIN" \
  "$RABBIT_IMG" >/dev/null || exit 1
# A second one that offers only AMQPLAIN, so the relay logs in with it.
{ grep -v '^listeners.tcp' "$W/rabbit/rabbitmq.conf"; echo 'auth_mechanisms.1 = AMQPLAIN'; } > "$W/rabbit/amqplain.conf"
docker run -d --name $N-rabbit2 --network $N --network-alias rabbit2.rig -v "$W/certs:/certs:ro" \
  -v "$W/rabbit/amqplain.conf:/etc/rabbitmq/conf.d/90-rig.conf:ro" -e RABBITMQ_DEFAULT_USER=admin -e RABBITMQ_DEFAULT_PASS="$PW_ADMIN" \
  "$RABBIT_IMG" >/dev/null || exit 1

echo "== Mosquitto ($MOSQ_IMG): 1883 plain, 8883 TLS, a password file"
cat > "$W/mosq/mosquitto.conf" <<'EOF'
per_listener_settings false
allow_anonymous false
password_file /mosquitto/config/passwd
listener 1883
listener 8883
cafile /certs/ca.pem
certfile /certs/server.crt
keyfile /certs/server.key
EOF
docker run --rm -v "$W/mosq:/m" "$MOSQ_IMG" sh -c 'touch /m/passwd && mosquitto_passwd -b /m/passwd app "$1" && chmod 0644 /m/passwd' _ "$PW_MQTT" >/dev/null 2>&1 || exit 1
docker run -d --name $N-mosq --network $N --network-alias mqtt.rig -v "$W/certs:/certs:ro" -v "$W/mosq:/mosquitto/config:ro" \
  "$MOSQ_IMG" mosquitto -c /mosquitto/config/mosquitto.conf >/dev/null || exit 1

echo "== Kafka ($KAFKA_IMG): two KRaft nodes, SASL_SSL on 9093, SASL_PLAINTEXT on 9095, SCRAM-SHA-512/256 and PLAIN users"
CID=$(docker run --rm "$KAFKA_IMG" /opt/kafka/bin/kafka-storage.sh random-uuid 2>/dev/null | tail -1)
for i in 1 2; do
  cat > "$W/kafka/server$i.properties" <<EOF
process.roles=broker,controller
node.id=$i
controller.quorum.voters=1@kafka1.rig:9094,2@kafka2.rig:9094
listeners=INTERNAL://:9092,SASLSSL://:9093,CONTROLLER://:9094,SASLPLAIN://:9095
advertised.listeners=INTERNAL://kafka$i.rig:9092,SASLSSL://kafka$i.rig:9093,SASLPLAIN://kafka$i.rig:9095
listener.security.protocol.map=INTERNAL:PLAINTEXT,SASLSSL:SASL_SSL,CONTROLLER:PLAINTEXT,SASLPLAIN:SASL_PLAINTEXT
inter.broker.listener.name=INTERNAL
controller.listener.names=CONTROLLER
sasl.enabled.mechanisms=PLAIN,SCRAM-SHA-256,SCRAM-SHA-512
listener.name.saslssl.plain.sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required user_plainuser="$PW_KPLAIN";
listener.name.saslplain.plain.sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required user_plainuser="$PW_KPLAIN";
listener.name.saslssl.scram-sha-256.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
listener.name.saslssl.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
listener.name.saslplain.scram-sha-256.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
listener.name.saslplain.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
ssl.keystore.type=PEM
ssl.keystore.location=/certs/keystore.pem
log.dirs=/tmp/kraft-logs
num.partitions=4
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
group.initial.rebalance.delay.ms=0
EOF
  docker run -d --name $N-kafka$i --network $N --network-alias kafka$i.rig -v "$W/certs:/certs:ro" -v "$W/kafka:/cfg:ro" \
    -e KAFKA_HEAP_OPTS="-Xmx400m -Xms400m" --entrypoint /bin/bash "$KAFKA_IMG" -c \
    "/opt/kafka/bin/kafka-storage.sh format -t $CID -c /cfg/server$i.properties \
       --add-scram 'SCRAM-SHA-512=[name=app512,password=$PW_K512]' --add-scram 'SCRAM-SHA-256=[name=app256,password=$PW_K256]' >/dev/null &&
     exec /opt/kafka/bin/kafka-server-start.sh /cfg/server$i.properties" >/dev/null || exit 1
done

echo "== the proxy"
# kbox SECRET: the sandbox a Kafka grant gets to itself (its name, lower case)
kbox(){ printf %s "$1" | tr '[:upper:]' '[:lower:]'; }
cat > "$W/config.json" <<EOF
{"listen": "127.0.0.1:3128", "store": "dir:/state/store", "sandbox_dir": "/state/sb",
 "secrets": [
  {"name": "RABBIT", "sandbox_only": true, "database": {"protocol": "amqp", "address": "rabbit.rig:5671", "user": "app", "server_ca": "mq-ca.pem"}},
  {"name": "RABBIT_AMQPLAIN", "sandbox_only": true, "database": {"protocol": "amqp", "address": "rabbit2.rig:5671", "user": "app", "server_ca": "mq-ca.pem"}},
  {"name": "RABBIT_BAD", "sandbox_only": true, "database": {"protocol": "amqp", "address": "rabbit.rig:5671", "user": "app", "server_ca": "mq-ca.pem"}},
  {"name": "RABBIT_BADCA", "sandbox_only": true, "database": {"protocol": "amqp", "address": "rabbit.rig:5671", "user": "app", "server_ca": "other-ca.pem"}},
  {"name": "RABBIT_HOST", "database": {"protocol": "amqp", "address": "rabbit.rig:5671", "user": "app", "server_ca": "mq-ca.pem", "listen": "127.0.0.1:15672"}},
  {"name": "MQTT", "sandbox_only": true, "database": {"protocol": "mqtt", "address": "mqtt.rig:8883", "user": "app", "server_ca": "mq-ca.pem"}},
  {"name": "MQTT_BAD", "sandbox_only": true, "database": {"protocol": "mqtt", "address": "mqtt.rig:8883", "user": "app", "server_ca": "mq-ca.pem"}},
  {"name": "MQTT_BADCA", "sandbox_only": true, "database": {"protocol": "mqtt", "address": "mqtt.rig:8883", "user": "app", "server_ca": "other-ca.pem"}},
  {"name": "K512", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "brokers": ["kafka2.rig:9093"], "user": "app512", "mechanism": "SCRAM-SHA-512", "server_ca": "mq-ca.pem"}},
  {"name": "K256", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka2.rig:9093", "brokers": ["kafka1.rig:9093"], "user": "app256", "mechanism": "SCRAM-SHA-256", "server_ca": "mq-ca.pem"}},
  {"name": "KPLAIN", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "brokers": ["kafka2.rig:9093"], "user": "plainuser", "mechanism": "PLAIN", "server_ca": "mq-ca.pem"}},
  {"name": "KTCP", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9095", "brokers": ["kafka2.rig:9095"], "user": "app512", "mechanism": "SCRAM-SHA-512", "tls": "off"}},
  {"name": "KONE", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "user": "app512", "mechanism": "SCRAM-SHA-512", "server_ca": "mq-ca.pem"}},
  {"name": "KBAD", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "brokers": ["kafka2.rig:9093"], "user": "app512", "mechanism": "SCRAM-SHA-512", "server_ca": "mq-ca.pem"}},
  {"name": "KBADCA", "sandbox_only": true, "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "user": "app512", "mechanism": "SCRAM-SHA-512", "server_ca": "other-ca.pem"}},
  {"name": "KHOST", "database": {"protocol": "kafka", "address": "kafka1.rig:9093", "brokers": ["kafka2.rig:9093"], "user": "app512", "mechanism": "SCRAM-SHA-512", "server_ca": "mq-ca.pem", "listen": "127.0.0.1:19093"}}
 ],
 "sandboxes": [
  {"name": "bot", "internal": ["rabbit.rig:5671", "rabbit2.rig:5671", "mqtt.rig:8883"],
   "secrets": ["RABBIT", "RABBIT_AMQPLAIN", "RABBIT_BAD", "RABBIT_BADCA", "MQTT", "MQTT_BAD", "MQTT_BADCA"]},
$(for k in K512 K256 KPLAIN KTCP KONE KBAD KBADCA; do  # one Kafka grant a sandbox: their brokers take the same ports
  printf '  {"name": "%s", "internal": ["kafka1.rig:9093", "kafka2.rig:9093", "kafka1.rig:9095", "kafka2.rig:9095"], "secrets": ["%s"]},\n' "$(kbox $k)" "$k"; done)
  {"name": "nointernal", "secrets": ["MQTT"]}
 ]}
EOF
cp "$W/certs/ca.pem" "$W/mq-ca.pem"   # not ca.pem: the proxy's own CA has that name
cp "$W/certs/other-ca.pem" "$W/other-ca.pem"
docker run --rm -v $VOL:/state -v "$W:/w:ro" "$GO_IMG" sh -c \
  'cp /w/bin/secret-proxy /w/config.json /w/mq-ca.pem /w/other-ca.pem /state/ && mkdir -m 700 /state/store' || exit 1
sp(){ docker run --rm -i -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state "$@"; }
for kv in RABBIT:"$PW_RABBIT" RABBIT_AMQPLAIN:"$PW_RABBIT" RABBIT_BAD:"$PW_BAD" RABBIT_BADCA:"$PW_RABBIT" RABBIT_HOST:"$PW_RABBIT" \
          MQTT:"$PW_MQTT" MQTT_BAD:"$PW_BAD" MQTT_BADCA:"$PW_MQTT" \
          K512:"$PW_K512" K256:"$PW_K256" KPLAIN:"$PW_KPLAIN" KTCP:"$PW_K512" KONE:"$PW_K512" KBAD:"$PW_BAD" KBADCA:"$PW_K512" KHOST:"$PW_K512"; do
  printf %s "${kv#*:}" | sp set "${kv%%:*}" >/dev/null || exit 1
done
docker run -d --name $N-proxy --network $N -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state serve >/dev/null || exit 1

# The brokers up (and the RabbitMQ user made) before clients come.
for r in $N-rabbit $N-rabbit2; do
  for _ in $(seq 90); do docker exec $r rabbitmq-diagnostics -q check_port_connectivity >/dev/null 2>&1 && break; sleep 1; done
  docker exec $r rabbitmqctl -q add_user app "$PW_RABBIT" >/dev/null 2>&1 &&
    docker exec $r rabbitmqctl -q set_permissions -p / app '.*' '.*' '.*' >/dev/null 2>&1 || { bad "RabbitMQ user ($r)"; exit 1; }
done
for _ in $(seq 90); do docker exec $N-kafka1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka1.rig:9092 --list >/dev/null 2>&1 && break; sleep 1; done
docker exec $N-kafka1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka1.rig:9092 --create --topic spread \
  --partitions 4 --replication-factor 1 >/dev/null 2>&1 || { bad "Kafka topic"; exit 1; }
leaders=$(docker exec $N-kafka1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka1.rig:9092 --describe --topic spread 2>/dev/null | grep -o 'Leader: [0-9]*' | sort -u | wc -l)
[ "$leaders" -ge 2 ] && ok "topic spread has leaders on both brokers" || bad "topic spread's leaders are all on one broker ($leaders)"
for _ in $(seq 50); do docker run --rm -v $VOL:/state "$GO_IMG" test -S /state/sb/bot/db/K512/kafka-9094.sock && break; sleep 0.2; done

# sbx SANDBOX IMG CMD...: a client in a sandbox: no network, only its folder
# (and the proxy's binary, for bridge).
sbx(){ local s=$1; shift; docker run --rm --network none -v "$W/bin:/bin2:ro" \
  --mount "type=volume,src=$VOL,dst=/run/secret-proxy,volume-subpath=sb/$s,readonly" "$@"; }
S=/run/secret-proxy/db
echo "== versions: RabbitMQ $(docker exec $N-rabbit rabbitmqctl -q version 2>/dev/null) | $(docker exec $N-mosq mosquitto -h 2>/dev/null | head -1) | Kafka $(docker exec $N-kafka1 /opt/kafka/bin/kafka-topics.sh --version 2>/dev/null)"

docker run --rm -v secret-proxy-rigcache-pip:/root/.cache/pip -v "$W:/w" "$PY_IMG" sh -c \
  'pip install -q --root-user-action=ignore --target /w/py pika paho-mqtt >/dev/null 2>&1' || bad "pip install pika paho-mqtt"

echo "== AMQP: pika through bridge"
cat > "$W/py/rig_amqp.py" <<'EOF'
import pika, sys
mode = sys.argv[1]
params = pika.ConnectionParameters("127.0.0.1", 5672, credentials=pika.PlainCredentials("guest", "proxymanaged-mq-placeholder-000"),
                                   connection_attempts=1, blocked_connection_timeout=10)
try:
    c = pika.BlockingConnection(params)
except Exception as e:
    print("connect failed:", type(e).__name__, e); sys.exit(0)
ch = c.channel()
if mode == "roundtrip":
    ch.confirm_delivery()
    q = ch.queue_declare("", exclusive=True).method.queue
    for i in range(500):
        ch.basic_publish("", q, b"m%d" % i + b"x" * 2000)
    got = 0
    for method, props, body in ch.consume(q, inactivity_timeout=5):
        if method is None: break
        ch.basic_ack(method.delivery_tag); got += 1
        if got == 500: break
    print("roundtrip", got, "server", c._impl.server_properties.get("product", "?"))
elif mode == "update_secret":
    try:
        c.update_secret("some-token", "rotate")
        print("update_secret answered")
    except Exception as e:
        print("update_secret closed:", type(e).__name__)
c.close() if c.is_open else None
EOF
amqp(){ sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" /bin2/secret-proxy bridge -listen 127.0.0.1:5672 -socket "$S/$1/amqp.sock" python /py/rig_amqp.py "$2" 2>&1; }
expect "pika over TLS upstream: 500 confirmed messages through a queue" "roundtrip 500 server RabbitMQ" "$(amqp RABBIT roundtrip)"
expect "pika to a RabbitMQ offering only AMQPLAIN: the relay logs in with it" "roundtrip 500" "$(amqp RABBIT_AMQPLAIN roundtrip)"
expect "the AMQPLAIN server saw the binding's user log in" "user 'app' authenticated" "$(docker logs $N-rabbit2 2>&1 | grep -o "user '[^']*' authenticated and granted" | sort -u)"
users=$(docker logs $N-rabbit 2>&1 | grep -o "user '[^']*' authenticated and granted" | sort -u)
expect "the server saw the binding's user log in" "user 'app' authenticated" "$users"
case "$users" in *guest*) bad "a client's own user reached the server";; *) ok "no client's user reached the server";; esac
expect "wrong stored password: the server's ACCESS_REFUSED" "ACCESS_REFUSED" "$(amqp RABBIT_BAD roundtrip)"
expect "a CA that didn't sign the server: TLS refused, said in the Close" "TLS to the database failed" "$(amqp RABBIT_BADCA roundtrip)"
expect "Connection.Update-Secret after the login: closed" "update_secret closed" "$(amqp RABBIT update_secret)"
out=$(docker run --rm --network container:$N-proxy -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python -c '
import pika
c = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", 15672, credentials=pika.PlainCredentials("x", "y")))
print("host port open", c.is_open); c.close()' 2>&1)
expect "the host's loopback port (listen)" "host port open True" "$out"

echo "== MQTT: paho-mqtt on the socket itself, mosquitto_pub/sub"
cat > "$W/py/rig_mqtt.py" <<'EOF'
import paho.mqtt.client as mqtt, sys, time
from paho.mqtt.enums import CallbackAPIVersion
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
sock, proto, mode = sys.argv[1], sys.argv[2], sys.argv[3]
version = {"311": mqtt.MQTTv311, "5": mqtt.MQTTv5, "31": mqtt.MQTTv31}[proto]
got, rc = [], []
c = mqtt.Client(CallbackAPIVersion.VERSION2, client_id="rig-" + proto + mode, protocol=version, transport="unix")
c.username_pw_set("someone", "proxymanaged-mq-placeholder-000")
c.on_connect = lambda cl, u, f, reason, p: rc.append(str(reason))
c.on_message = lambda cl, u, m: got.append(m.payload)
props = None
if mode == "authmethod":
    props = Properties(PacketTypes.CONNECT); props.AuthenticationMethod = "SCRAM-SHA-256"
try:
    c.connect(sock, properties=props) if version == mqtt.MQTTv5 else c.connect(sock)
except Exception as e:
    print("connect failed:", type(e).__name__, e); sys.exit(0)
c.loop_start()
for _ in range(50):
    if rc: break
    time.sleep(0.1)
print("connack", rc)
if mode == "roundtrip" and rc and rc[0] == "Success":
    c.subscribe("rig/" + proto, qos=1); time.sleep(0.5)
    for i in range(200):
        c.publish("rig/" + proto, b"m%d" % i, qos=1).wait_for_publish(5)
    for _ in range(50):
        if len(got) >= 200: break
        time.sleep(0.1)
    print("roundtrip", len(got))
c.loop_stop()
EOF
mqtt(){ sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_mqtt.py "$S/$1/mqtt.sock" "$2" "$3" 2>&1; }
expect "paho MQTT 3.1.1 over TLS upstream: 200 QoS 1 messages" "roundtrip 200" "$(mqtt MQTT 311 roundtrip)"
expect "paho MQTT 5" "roundtrip 200" "$(mqtt MQTT 5 roundtrip)"
expect "paho MQTT 3.1" "roundtrip 200" "$(mqtt MQTT 31 roundtrip)"
expect "MQTT 5 enhanced auth (an authentication method): refused" "Bad authentication method" "$(mqtt MQTT 5 authmethod)"
expect "wrong stored password, MQTT 5: the broker's refusal" "Not authorized" "$(mqtt MQTT_BAD 5 connect)"
expect "wrong stored password, MQTT 3.1.1: the broker's refusal" "Not authorized" "$(mqtt MQTT_BAD 311 connect)"
expect "a CA that didn't sign the server: refused" "Server unavailable" "$(mqtt MQTT_BADCA 5 connect)"
expect "a sandbox without internal: the server's internal address refused" "Not authorized" \
  "$(sbx nointernal -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_mqtt.py "$S/MQTT/mqtt.sock" 5 connect 2>&1)"
out=$(sbx bot "$MOSQ_IMG" sh -c "mosquitto_sub --unix $S/MQTT/mqtt.sock -t rig/cli -C 3 -W 10 -u x -P $PH & sleep 1;
  for i in 1 2 3; do mosquitto_pub --unix $S/MQTT/mqtt.sock -t rig/cli -m cli\$i -q 1 -u x -P $PH; done; wait" 2>&1)
expect "mosquitto_pub and mosquitto_sub on the socket" "cli3" "$out"
logs=$(docker logs $N-mosq 2>&1)
case "$logs" in *"u'someone'"*|*"u'x'"*) bad "a client's own username reached the broker";; *"u'app'"*) ok "the broker saw only the binding's user";; *) bad "no login in the broker's log" "$logs";; esac

echo "== Kafka: kcat (librdkafka) and the Java clients through bridge, two brokers"
# kcat SECRET ARGS...: kcat in the sandbox, each broker's socket bridged
# to its loopback port. A literal ARGS string is run by sh.
kcat(){ local sec=$1; shift; sbx "$(kbox "$sec")" --platform "$KCAT_PLATFORM" --entrypoint /bin/sh "$KCAT_IMG" -c \
  "/bin2/secret-proxy bridge -socket $S/$sec >/dev/null 2>&1 & sleep 0.5; $*" 2>&1; }
expect "kcat -L: both brokers at the relay's loopback ports" "127.0.0.1:9094" "$(kcat K512 kcat -b 127.0.0.1:9093 -L)"
out=$(kcat K512 kcat -b 127.0.0.1:9093 -L)
case "$out" in *kafka1.rig*|*kafka2.rig*) bad "metadata names a broker's own address" "$out";; *) ok "metadata names no broker's own address";; esac
out=$(kcat K512 "seq 1 400 | sed 's/.*/k&:v&/' | kcat -b 127.0.0.1:9093 -P -t spread -K: && kcat -b 127.0.0.1:9093 -C -t spread -o beginning -e -q | wc -l")
expect "kcat, SCRAM-SHA-512 over TLS: 400 keyed messages in, across 4 partitions on 2 brokers, and out" "400" "$out"
expect "kcat, SCRAM-SHA-256" "400" "$(kcat K256 kcat -b 127.0.0.1:9093 -C -t spread -o beginning -e -q | wc -l)"
expect "kcat, PLAIN over TLS" "400" "$(kcat KPLAIN kcat -b 127.0.0.1:9093 -C -t spread -o beginning -e -q | wc -l)"
expect "kcat, SCRAM-SHA-512 with tls off" "400" "$(kcat KTCP kcat -b 127.0.0.1:9095 -C -t spread -o beginning -e -q | wc -l)"
expect "kcat with SASL PLAIN and a placeholder: the relay accepts it" "400" \
  "$(kcat K512 kcat -b 127.0.0.1:9093 -X security.protocol=SASL_PLAINTEXT -X sasl.mechanisms=PLAIN -X sasl.username=x -X sasl.password=$PH -C -t spread -o beginning -e -q | wc -l)"
expect "kcat with SASL SCRAM: declined (the relay offers PLAIN)" "PLAIN" \
  "$(kcat K512 kcat -b 127.0.0.1:9093 -X security.protocol=SASL_PLAINTEXT -X sasl.mechanisms=SCRAM-SHA-512 -X sasl.username=x -X sasl.password=$PH -L -m 5)"
expect "a broker the binding doesn't list: unreachable, named in the metadata" "unrelayed-broker.secret-proxy.invalid" "$(kcat KONE kcat -b 127.0.0.1:9093 -L)"
expect "wrong stored password: no session" "ERROR" "$(kcat KBAD kcat -b 127.0.0.1:9093 -L -m 5)"
expect "a CA that didn't sign the brokers: no session" "ERROR" "$(kcat KBADCA kcat -b 127.0.0.1:9093 -L -m 5)"

KJ="/opt/kafka/bin"
# The Java tools retry an unreachable broker forever: each run gets 3 minutes.
java(){ local sec=$1; shift; sbx "$(kbox "$sec")" -e KAFKA_HEAP_OPTS="-Xmx256m" -e JCMD="$*" --entrypoint /bin/bash "$KAFKA_IMG" -c \
  "/bin2/secret-proxy bridge -socket $S/$sec >/dev/null 2>&1 & sleep 0.5; timeout 180 bash -c \"\$JCMD\" || echo 'java: exit' \$?" 2>&1; }
out=$(java K512 "seq 1 300 | $KJ/kafka-console-producer.sh --bootstrap-server 127.0.0.1:9093 --topic jtopic --command-property acks=all >/dev/null 2>&1;
  $KJ/kafka-console-consumer.sh --bootstrap-server 127.0.0.1:9093 --topic jtopic --from-beginning --group rig-group --timeout-ms 15000 2>/dev/null | wc -l;
  $KJ/kafka-consumer-groups.sh --bootstrap-server 127.0.0.1:9093 --describe --group rig-group 2>&1 | grep -c jtopic")
expect "Java producer, consumer in a group (FindCoordinator), consumer-groups --describe" "300" "$out"
out=$(java K512 "$KJ/kafka-topics.sh --bootstrap-server 127.0.0.1:9093 --describe --topic spread; $KJ/kafka-broker-api-versions.sh --bootstrap-server 127.0.0.1:9093 | grep -c 127.0.0.1")
expect "Java admin: topics --describe and broker-api-versions (DescribeCluster)" "PartitionCount: 4" "$out"
case "$out" in *kafka1.rig*|*kafka2.rig*) bad "the Java admin saw a broker's own address" "$out";; *) ok "the Java admin saw only the relay's addresses";; esac
out=$(java K512 "printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=PLAIN\nsasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username=\"x\" password=\"$PH\";\n' > /tmp/c.properties;
  $KJ/kafka-topics.sh --bootstrap-server 127.0.0.1:9093 --command-config /tmp/c.properties --list")
expect "Java admin with SASL PLAIN and a placeholder" "spread" "$out"
out=$(java K512 "touch /tmp/e.properties; $KJ/kafka-delegation-tokens.sh --bootstrap-server 127.0.0.1:9093 --command-config /tmp/e.properties \
  --create --max-life-time-period 86400000 2>&1 | grep -v '^\s*at ' | tail -3")
expect "CreateDelegationToken: not offered, so the client never asks" "does not support CREATE_DELEGATION_TOKEN" "$out"
case "$out" in *TOKENID*|*HMAC*) bad "a delegation token came back" "$out";; *) ok "no delegation token came back";; esac
out=$(docker run --rm --platform "$KCAT_PLATFORM" --network container:$N-proxy "$KCAT_IMG" -b 127.0.0.1:19093 -L 2>&1)
expect "the host's loopback ports (listen): brokers after listen's port" "127.0.0.1:19094" "$out"

echo "== sweep: no real password in the proxy's logs or anything a client saw"
docker logs $N-proxy > "$W/out/proxy.log" 2>&1
docker run --rm -v $VOL:/state "$GO_IMG" sh -c 'cat /state/access*.log' > "$W/out/access.log" 2>&1
for m in AMQP MQTT KAFKA; do
  grep -q "\"method\":\"$m\"" "$W/out/access.log" && ok "the access log has $m lines" || bad "no $m lines in the access log"
done
for why in "AMQP Start-Ok, Secure-Ok or Update-Secret" "MQTT enhanced authentication" "a broker the binding doesn't list"; do
  grep -q "$why" "$W/out/access.log" "$W/out/proxy.log" && ok "logged: $why" || bad "not in the logs: $why"
done
leaks=0
for v in "$PW_RABBIT" "$PW_MQTT" "$PW_K512" "$PW_K256" "$PW_KPLAIN" "$PW_BAD" "$(printf %s "$PW_KPLAIN" | base64)" "$(printf %s "$PW_RABBIT" | base64)"; do
  for f in "$W/out"/*.log; do
    if grep -qF -- "$v" "$f"; then leaks=$((leaks+1)); echo "        a real password (or its base64 form) in $(basename "$f")"; fi
  done
done
[ $leaks = 0 ] && ok "no password in any log or client output ($(ls "$W/out" | tr '\n' ' '))" || bad "passwords leaked ($leaks)"

echo
echo "pass $pass, fail $fail"
[ $fail = 0 ]
