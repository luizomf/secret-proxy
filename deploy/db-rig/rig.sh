#!/bin/bash
# Database relays end to end in Docker (Docker Desktop on a Mac, or Linux):
# real servers, real clients. The proxy, built from this checkout, runs in
# a Linux container with its state on a Docker volume; each client runs
# with --network none and only its sandbox's folder of that volume
# mounted, so the relay sockets are its only way out. Clients log in with
# no password or a placeholder; the servers check the real ones.
#
#   deploy/db-rig/rig.sh [keep]     # keep: leave containers, volume, files
#
# Needs network for images (and pip/go modules on the first run). The
# real passwords are random per run and never printed; the last step
# sweeps every log and client output for them.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
KEEP=${1:-}
rnd(){ head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "$1"; }
N=sp-dbrig-$(rnd 6)   # its own names: other rigs may run on this Docker at once
PG_IMG=${PG_IMG:-postgres:17}
PGCLI_IMG=${PGCLI_IMG:-postgres:18}   # the newest psql/libpq
REDIS_IMG=${REDIS_IMG:-redis:8}
MY84_IMG=${MY84_IMG:-mysql:8.4}
MY9_IMG=${MY9_IMG:-mysql:9}
MARIA_IMG=${MARIA_IMG:-mariadb:11}
MONGO_IMG=${MONGO_IMG:-mongo:8}
PY_IMG=${PY_IMG:-python:3.13-slim}
GO_IMG=golang:$(awk '/^go /{print $2}' "$REPO/go.mod")
W=$(mktemp -d "${TMPDIR:-/tmp}/sp-dbrig.XXXXXX"); chmod 755 "$W"
# pip and Go caches: named volumes (secret-proxy-rigcache-*), not host folders,
# since Docker Desktop holds a host file handle per file a bind mount serves.
VOL=$N-state
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $(echo "$2" | tail -c 600)"; return 0; }
# expect NAME WANT-SUBSTRING OUTPUT (every output lands in out/clients.log for the sweep)
expect(){ printf '%s\n' "$3" >> "$W/out/clients.log"; case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $3";; esac; }
cleanup(){
  if [ -z "$KEEP" ]; then
    docker rm -f $N-proxy $N-pg $N-redis $N-my84 $N-my9 $N-maria $N-maria2 $N-mongo >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; docker volume rm $VOL >/dev/null 2>&1
    rm -rf "$W"
  else echo "kept: $W, containers $N-*, network $N, volume $VOL"; fi
}
trap cleanup EXIT

# Real passwords, never printed. Characters SCRAM and RESP must carry.
PW_SCRAM="pg+/=,$(rnd 24)"; PW_MD5="md5+/=$(rnd 24)"; PW_CLEAR="clr+/=$(rnd 24)"
PW_RACL="racl+/=$(rnd 24)"; PW_RDEF="rdef+/=$(rnd 24)"
PW_MYSHA2="mys+/=$(rnd 24)"; PW_MYNAT="myn+/=$(rnd 24)"; PW_MY9="my9+/=$(rnd 24)"; PW_MARIA="mar+/=$(rnd 24)"; PW_MARED="med+/=$(rnd 24)"; PW_MARPAR="mpa+/=$(rnd 24)"; PW_MYBAD="bad+/=$(rnd 24)"; PW_MONGO="mg+/=,$(rnd 24)"; PW_MONGO1="mg1+/=$(rnd 24)"
PH=proxymanaged-db-placeholder-000
mkdir -p "$W/certs" "$W/out" "$W/pginit" "$W/bin"

echo "== build the proxy and the Go client"
arch=$(docker info -f '{{.Architecture}}'); case $arch in aarch64|arm64) arch=arm64;; *) arch=amd64;; esac
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/bin/secret-proxy" ./cmd/secret-proxy) || exit 1
(cd "$HERE/pgxclient" && docker run --rm -v "$PWD:/src:ro" -v "$W/bin:/out" -v secret-proxy-rigcache-gomod:/go/pkg/mod -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-modcacherw "$GO_IMG" go build -o /out/pgxclient .) || exit 1
(cd "$HERE/myclient" && docker run --rm -v "$PWD:/src:ro" -v "$W/bin:/out" -v secret-proxy-rigcache-gomod:/go/pkg/mod -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-modcacherw "$GO_IMG" go build -o /out/myclient .) || exit 1

echo "== certificates, network, volume"
(cd "$W/certs" && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout ca.key -out ca.pem -days 2 \
   -subj "/CN=sp-db-rig" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
 openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout server.key -out srv.csr -subj "/CN=db.rig" 2>/dev/null &&
 printf "subjectAltName=DNS:pg.rig,DNS:redis.rig,DNS:mysql84.rig,DNS:mysql9.rig,DNS:mariadb.rig,DNS:mongo.rig\nextendedKeyUsage=serverAuth\n" > srv.ext &&
 openssl x509 -req -sha256 -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile srv.ext 2>/dev/null &&
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout other.key -out other-ca.pem -days 2 \
   -subj "/CN=sp-db-rig-other" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
 chmod 644 ./*) || { echo "openssl failed"; exit 1; }
docker network create $N >/dev/null && docker volume create $VOL >/dev/null || exit 1

echo "== Postgres ($PG_IMG): SCRAM, md5 and cleartext users, TLS"
cat > "$W/pginit/init.sh" <<'EOF'
#!/bin/bash
set -e
psql -v ON_ERROR_STOP=1 -q -U postgres <<SQL
CREATE ROLE app_scram LOGIN PASSWORD '$PW_SCRAM';
SET password_encryption = 'md5';
CREATE ROLE app_md5 LOGIN PASSWORD '$PW_MD5';
SET password_encryption = 'scram-sha-256';
CREATE ROLE app_clear LOGIN PASSWORD '$PW_CLEAR';
CREATE DATABASE app OWNER app_scram;
SQL
cat > "$PGDATA/pg_hba.conf" <<HBA
local all all trust
host all app_md5 all md5
host all app_clear all password
host all all all scram-sha-256
HBA
EOF
chmod 755 "$W/pginit/init.sh"
docker run -d --name $N-pg --network $N --network-alias pg.rig -e POSTGRES_PASSWORD="$(rnd 20)" \
  -e PW_SCRAM="$PW_SCRAM" -e PW_MD5="$PW_MD5" -e PW_CLEAR="$PW_CLEAR" \
  -v "$W/certs:/certs:ro" -v "$W/pginit:/docker-entrypoint-initdb.d:ro" --entrypoint bash "$PG_IMG" -c \
  'install -o postgres -m 600 /certs/server.key /certs/server.crt /tmp/ && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key' >/dev/null || exit 1

echo "== Redis ($REDIS_IMG): requirepass on 6379, an ACL user, TLS on 6380"
docker run -d --name $N-redis --network $N --network-alias redis.rig -v "$W/certs:/certs:ro" "$REDIS_IMG" \
  redis-server --requirepass "$PW_RDEF" --port 6379 --tls-port 6380 --tls-cert-file /certs/server.crt \
  --tls-key-file /certs/server.key --tls-ca-cert-file /certs/ca.pem --tls-auth-clients no >/dev/null || exit 1

echo "== MySQL ($MY84_IMG, $MY9_IMG) and MariaDB ($MARIA_IMG): caching_sha2, native, ed25519 and parsec users, TLS with the rig's CA"
# mysql_sql USER PLUGIN PASSWORD: SQL creating a user of database app.
mysql_sql(){ printf "CREATE USER '%s'@'%%' IDENTIFIED WITH %s BY '%s'; GRANT ALL ON app.* TO '%s'@'%%';\n" "$1" "$2" "$3" "$1"; }
# mystart NAME ALIAS IMAGE SERVER-BINARY SQL [server options...]
mystart(){ local name=$1 alias=$2 img=$3 bin=$4 sql=$5; shift 5
  mkdir -p "$W/myinit-$name" && printf 'CREATE DATABASE app;\n%s\n' "$sql" > "$W/myinit-$name/users.sql" && chmod 644 "$W/myinit-$name/users.sql"
  local cnf=(); [ -n "${MYCNF:-}" ] && cnf=(-v "$MYCNF:ro")  # MYCNF=host-file:server-path
  docker run -d --name "$N-$name" --network $N --network-alias "$alias" -e MYSQL_ROOT_PASSWORD="$(rnd 20)" -e MARIADB_ROOT_PASSWORD="$(rnd 20)" \
    ${cnf[@]+"${cnf[@]}"} -v "$W/certs:/certs:ro" -v "$W/myinit-$name:/docker-entrypoint-initdb.d:ro" --entrypoint bash "$img" -c \
    'install -o mysql -m 600 /certs/server.key /certs/server.crt /certs/ca.pem /tmp/ && bin=$1 && shift && exec docker-entrypoint.sh "$bin" --ssl-ca=/tmp/ca.pem --ssl-cert=/tmp/server.crt --ssl-key=/tmp/server.key "$@"' \
    bash "$bin" "$@" >/dev/null || exit 1; }
# MySQL 8.4 with its host cache on (the image turns it off) and a low
# max_connect_errors: a handshake the relay left unfinished would block
# the proxy's host for every client.
printf '%s\n' '[mysqld]' 'datadir=/var/lib/mysql' 'socket=/var/run/mysqld/mysqld.sock' \
  'secure-file-priv=/var/lib/mysql-files' 'user=mysql' 'pid-file=/var/run/mysqld/mysqld.pid' \
  'max-connect-errors=5' 'mysql-native-password=ON' > "$W/my84.cnf" && chmod 644 "$W/my84.cnf"
MYCNF="$W/my84.cnf:/etc/my.cnf" mystart my84 mysql84.rig "$MY84_IMG" mysqld "$(mysql_sql app_sha2 caching_sha2_password "$PW_MYSHA2"; mysql_sql app_native mysql_native_password "$PW_MYNAT")" --mysql-native-password=ON
mystart my9 mysql9.rig "$MY9_IMG" mysqld "$(mysql_sql app_sha2 caching_sha2_password "$PW_MY9")"
# MariaDB likewise (its image turns the host cache off in 05-skipcache.cnf),
# with ed25519 and parsec users (parsec needs 11.6 or later).
printf '%s\n' '[mariadbd]' 'max-connect-errors=3' > "$W/maria.cnf" && chmod 644 "$W/maria.cnf"
MYCNF="$W/maria.cnf:/etc/mysql/mariadb.conf.d/05-skipcache.cnf" mystart maria mariadb.rig "$MARIA_IMG" mariadbd \
  "$(mysql_sql app mysql_native_password "$PW_MARIA" | sed 's/WITH mysql_native_password BY/BY/')
INSTALL SONAME 'auth_ed25519'; CREATE USER 'app_ed'@'%' IDENTIFIED VIA ed25519 USING PASSWORD('$PW_MARED');
INSTALL SONAME 'auth_parsec'; CREATE USER 'app_parsec'@'%' IDENTIFIED VIA parsec USING PASSWORD('$PW_MARPAR');"
# The same users on a MariaDB without TLS: tls verify bindings to it are
# declined, which must not count against the proxy's host either.
MYCNF="$W/maria.cnf:/etc/mysql/mariadb.conf.d/05-skipcache.cnf" mystart maria2 mariadb-notls.rig "$MARIA_IMG" mariadbd \
  "INSTALL SONAME 'auth_ed25519'; CREATE USER 'app_ed'@'%' IDENTIFIED VIA ed25519 USING PASSWORD('$PW_MARED');
INSTALL SONAME 'auth_parsec'; CREATE USER 'app_parsec'@'%' IDENTIFIED VIA parsec USING PASSWORD('$PW_MARPAR');" --skip-ssl

echo "== MongoDB ($MONGO_IMG): a SCRAM-SHA-256 user and a SCRAM-SHA-1-only one, TLS (preferred)"
mkdir -p "$W/mongoinit"
cat > "$W/mongoinit/users.js" <<'EOF'
const admin = db.getSiblingDB("admin");
admin.createUser({user: "app", pwd: process.env.PW_MONGO, roles: [{role: "readWrite", db: "app"}]});
admin.createUser({user: "app_sha1", pwd: process.env.PW_MONGO1, roles: [{role: "readWrite", db: "app"}], mechanisms: ["SCRAM-SHA-1"]});
EOF
docker run -d --name $N-mongo --network $N --network-alias mongo.rig -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD="$(rnd 20)" \
  -e PW_MONGO="$PW_MONGO" -e PW_MONGO1="$PW_MONGO1" -v "$W/certs:/certs:ro" -v "$W/mongoinit:/docker-entrypoint-initdb.d:ro" --entrypoint bash "$MONGO_IMG" -c \
  'cat /certs/server.key /certs/server.crt > /tmp/server.pem && cp /certs/ca.pem /tmp/ && chown mongodb /tmp/server.pem /tmp/ca.pem && exec docker-entrypoint.sh mongod --tlsMode preferTLS --tlsCertificateKeyFile /tmp/server.pem --tlsCAFile /tmp/ca.pem --tlsAllowConnectionsWithoutCertificates' >/dev/null || exit 1

echo "== the proxy"
cat > "$W/config.json" <<EOF
{"listen": "127.0.0.1:3128", "store": "dir:/state/store", "sandbox_dir": "/state/sb",
 "secrets": [
  {"name": "PG_SCRAM", "sandbox_only": true, "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_scram", "server_ca": "db-ca.pem"}},
  {"name": "PG_SCRAM_PLAIN", "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_scram", "tls": "off", "listen": "127.0.0.1:15432"}},
  {"name": "PG_MD5", "sandbox_only": true, "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_md5", "tls": "off", "allow_md5": true}},
  {"name": "PG_MD5_NO", "sandbox_only": true, "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_md5", "tls": "off"}},
  {"name": "PG_CLEAR", "sandbox_only": true, "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_clear", "server_ca": "db-ca.pem", "allow_cleartext": true}},
  {"name": "PG_CLEAR_PLAIN", "sandbox_only": true, "database": {"protocol": "postgres", "address": "pg.rig:5432", "user": "app_clear", "tls": "off"}},
  {"name": "REDIS_ACL", "sandbox_only": true, "database": {"protocol": "redis", "address": "redis.rig:6380", "user": "app", "server_ca": "db-ca.pem"}},
  {"name": "REDIS_DEF", "sandbox_only": true, "database": {"protocol": "redis", "address": "redis.rig:6379", "tls": "off"}},
  {"name": "MY84", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mysql84.rig:3306", "user": "app_sha2", "server_ca": "db-ca.pem"}},
  {"name": "MY84_PLAIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mysql84.rig:3306", "user": "app_sha2", "tls": "off"}},
  {"name": "MY84_NATIVE", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mysql84.rig:3306", "user": "app_native", "tls": "off"}},
  {"name": "MY84_BADCA", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mysql84.rig:3306", "user": "app_native", "server_ca": "other-ca.pem"}},
  {"name": "MY9", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mysql9.rig:3306", "user": "app_sha2", "server_ca": "db-ca.pem"}},
  {"name": "MARIA", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app", "server_ca": "db-ca.pem"}},
  {"name": "MARIA_ED", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_ed", "server_ca": "db-ca.pem"}},
  {"name": "MARIA_ED_PLAIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_ed", "tls": "off"}},
  {"name": "MARIA_ED_BAD", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_ed", "tls": "off"}},
  {"name": "MARIA_PARSEC", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_parsec", "server_ca": "db-ca.pem"}},
  {"name": "MARIA_PARSEC_PLAIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_parsec", "tls": "off"}},
  {"name": "MARIA_ED_PIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_ed", "tls": "off", "auth_plugin": "ed25519"}},
  {"name": "MARIA_PARSEC_PIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_parsec", "tls": "off", "auth_plugin": "parsec"}},
  {"name": "MARIA2_ED", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb-notls.rig:3306", "user": "app_ed", "server_ca": "db-ca.pem"}},
  {"name": "MARIA2_PARSEC", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb-notls.rig:3306", "user": "app_parsec", "server_ca": "db-ca.pem"}},
  {"name": "MARIA2_PLAIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb-notls.rig:3306", "user": "app_parsec", "tls": "off"}},
  {"name": "MARIA_PARSEC_BAD", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app_parsec", "tls": "off"}},
  {"name": "MARIA_PLAIN", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app", "tls": "off"}},
  {"name": "MARIA_BADCA", "sandbox_only": true, "database": {"protocol": "mysql", "address": "mariadb.rig:3306", "user": "app", "server_ca": "other-ca.pem"}},
  {"name": "MONGO", "sandbox_only": true, "database": {"protocol": "mongodb", "address": "mongo.rig:27017", "user": "app", "server_ca": "db-ca.pem"}},
  {"name": "MONGO_SHA1", "sandbox_only": true, "database": {"protocol": "mongodb", "address": "mongo.rig:27017", "user": "app_sha1", "server_ca": "db-ca.pem"}},
  {"name": "MONGO_SHA1_PLAIN", "sandbox_only": true, "database": {"protocol": "mongodb", "address": "mongo.rig:27017", "user": "app_sha1", "tls": "off"}}
 ],
 "sandboxes": [
  {"name": "bot", "internal": ["pg.rig:5432", "redis.rig:6379", "redis.rig:6380", "mysql84.rig:3306", "mysql9.rig:3306", "mariadb.rig:3306", "mariadb-notls.rig:3306", "mongo.rig:27017"],
   "secrets": ["PG=PG_SCRAM", "PGPLAIN=PG_SCRAM_PLAIN", "PGMD5=PG_MD5", "PGMD5NO=PG_MD5_NO", "PGCLEAR=PG_CLEAR",
               "PGCLEARPLAIN=PG_CLEAR_PLAIN", "REDIS=REDIS_ACL", "REDISDEF=REDIS_DEF",
               "MY84", "MY84_PLAIN", "MY84_NATIVE", "MY84_BADCA", "MY9", "MARIA", "MARIA_PLAIN", "MARIA_ED", "MARIA_ED_PLAIN", "MARIA_ED_BAD",
               "MARIA_PARSEC", "MARIA_PARSEC_PLAIN", "MARIA_PARSEC_BAD", "MARIA_ED_PIN", "MARIA_PARSEC_PIN",
               "MARIA2_ED", "MARIA2_PARSEC", "MARIA2_PLAIN", "MARIA_BADCA", "MONGO", "MONGO_SHA1", "MONGO_SHA1_PLAIN"]},
  {"name": "other", "internal": ["redis.rig:6379"], "secrets": ["REDISDEF=REDIS_DEF"]},
  {"name": "nointernal", "secrets": ["PG=PG_SCRAM"]}
 ]}
EOF
cp "$W/certs/ca.pem" "$W/db-ca.pem"   # not ca.pem: the proxy's own CA has that name
cp "$W/certs/other-ca.pem" "$W/other-ca.pem"   # a CA that didn't sign the servers: TLS fails
docker run --rm -v $VOL:/state -v "$W:/w:ro" "$GO_IMG" sh -c \
  'cp /w/bin/secret-proxy /w/config.json /w/db-ca.pem /w/other-ca.pem /state/ && mkdir -m 700 /state/store' || exit 1
sp(){ docker run --rm -i -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state "$@"; }
for kv in PG_SCRAM:"$PW_SCRAM" PG_SCRAM_PLAIN:"$PW_SCRAM" PG_MD5:"$PW_MD5" PG_MD5_NO:"$PW_MD5" PG_CLEAR:"$PW_CLEAR" \
          PG_CLEAR_PLAIN:"$PW_CLEAR" REDIS_ACL:"$PW_RACL" REDIS_DEF:"$PW_RDEF" \
          MY84:"$PW_MYSHA2" MY84_PLAIN:"$PW_MYSHA2" MY84_NATIVE:"$PW_MYNAT" MY84_BADCA:"$PW_MYNAT" MY9:"$PW_MY9" MARIA:"$PW_MARIA" MARIA_PLAIN:"$PW_MARIA" MARIA_BADCA:"$PW_MARIA" \
          MARIA_ED:"$PW_MARED" MARIA_ED_PLAIN:"$PW_MARED" MARIA_ED_BAD:"$PW_MYBAD" MARIA_PARSEC:"$PW_MARPAR" MARIA_PARSEC_PLAIN:"$PW_MARPAR" MARIA_PARSEC_BAD:"$PW_MYBAD" \
          MARIA_ED_PIN:"$PW_MARED" MARIA_PARSEC_PIN:"$PW_MARPAR" MARIA2_ED:"$PW_MARED" MARIA2_PARSEC:"$PW_MARPAR" MARIA2_PLAIN:"$PW_MARPAR" \
          MONGO:"$PW_MONGO" MONGO_SHA1:"$PW_MONGO1" MONGO_SHA1_PLAIN:"$PW_MONGO1"; do
  printf %s "${kv#*:}" | sp set "${kv%%:*}" >/dev/null || exit 1
done
docker run -d --name $N-proxy --network $N -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state serve >/dev/null || exit 1

# Postgres and Redis up (and the Redis ACL user made) before clients come.
for _ in $(seq 60); do docker exec $N-pg pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null && break; sleep 1; done
for _ in $(seq 30); do docker exec $N-redis redis-cli --no-auth-warning -a "$PW_RDEF" PING 2>/dev/null | grep -q PONG && break; sleep 0.5; done
docker exec $N-redis redis-cli --no-auth-warning -a "$PW_RDEF" ACL SETUSER app on ">$PW_RACL" '~*' '&*' +@all -@admin >/dev/null || exit 1
for _ in $(seq 50); do docker run --rm -v $VOL:/state "$GO_IMG" test -S /state/sb/bot/db/PG/.s.PGSQL.5432 && break; sleep 0.2; done

# sbx SANDBOX IMG CMD...: a client in a sandbox: no network, only its folder.
sbx(){ local s=$1; shift; docker run --rm --network none \
  --mount "type=volume,src=$VOL,dst=/run/secret-proxy,volume-subpath=sb/$s,readonly" "$@"; }
S=/run/secret-proxy/db
echo "== versions: $(docker exec $N-pg postgres --version) | $(docker run --rm "$PGCLI_IMG" psql --version) | $(docker exec $N-redis redis-server --version | cut -d' ' -f1-3)"

echo "== Postgres: psql (libpq 18)"
psql(){ sbx bot "$PGCLI_IMG" psql -X -A -t -v ON_ERROR_STOP=1 "$@" 2>&1; }
expect "SCRAM over TLS: current_user, TLS upstream" "app_scram|t" \
  "$(psql "host=$S/PG user=app_scram dbname=app" -c "select current_user, ssl from pg_stat_ssl where pid = pg_backend_pid()")"
expect "a placeholder password is ignored" "app_scram" "$(psql "host=$S/PG user=app_scram dbname=app password=$PH" -c "select current_user")"
expect "protocol 3.2 asked (max_protocol_version=latest): negotiated" "app_scram" \
  "$(psql "host=$S/PG user=app_scram dbname=app max_protocol_version=latest" -c "select current_user")"
expect "SCRAM in plain (tls off)" "app_scram|f" \
  "$(psql "host=$S/PGPLAIN user=app_scram dbname=app" -c "select current_user, ssl from pg_stat_ssl where pid = pg_backend_pid()")"
expect "md5, allowed" "app_md5" "$(psql "host=$S/PGMD5 user=app_md5 dbname=app" -c "select current_user")"
expect "md5, not allowed: refused" "allow_md5 is off" "$(psql "host=$S/PGMD5NO user=app_md5 dbname=app" -c "select 1")"
expect "cleartext password over checked TLS" "app_clear" "$(psql "host=$S/PGCLEAR user=app_clear dbname=app" -c "select current_user")"
expect "cleartext password over plain (no allow_cleartext): refused" "asked for the password in cleartext" "$(psql "host=$S/PGCLEARPLAIN user=app_clear dbname=app" -c "select 1")"
expect "another user: refused" 'logs in as "app_scram"' "$(psql "host=$S/PG user=postgres dbname=app" -c "select 1")"
expect "replication connection: refused" "replication" "$(psql "host=$S/PG user=app_scram dbname=app replication=database" -c "IDENTIFY_SYSTEM")"
out=$(sbx bot "$PGCLI_IMG" sh -c "seq 100000 | sed 's/\$/,x/' | psql -X -At -v ON_ERROR_STOP=1 'host=$S/PG user=app_scram dbname=app' \
  -c 'create table t (n int, s text)' -c '\\copy t from stdin with (format csv)' -c 'select count(*) from t'" 2>&1)
expect "COPY 100000 rows in" "100000" "$out"
out=$(sbx bot "$PGCLI_IMG" sh -c "psql -X -At 'host=$S/PG user=app_scram dbname=app' -c 'copy (select n, s from generate_series(1,200000) n, repeat(\$\$y\$\$, 100) s) to stdout' | wc -l" 2>&1)
expect "COPY 200000 rows of 100 bytes out" "200000" "$out"
t0=$(date +%s)
out=$(sbx bot "$PGCLI_IMG" sh -c "timeout -s INT 2 psql -X 'host=$S/PG user=app_scram dbname=app' -c 'select pg_sleep(30)'" 2>&1); t=$(( $(date +%s) - t0 ))
expect "Ctrl-C mid-query: the CancelRequest reaches the server (${t}s)" "canceling statement due to user request" "$out"
expect "another sandbox has no socket for it" "No such file" "$(sbx other "$PGCLI_IMG" psql "host=$S/PG user=app_scram dbname=app" -c "select 1" 2>&1)"
expect "a sandbox without internal: the server's internal address refused" "can't reach the database" \
  "$(sbx nointernal "$PGCLI_IMG" psql "host=$S/PG user=app_scram dbname=app" -c "select 1" 2>&1)"
expect "the host's loopback port (listen)" "app_scram" "$(docker run --rm --network container:$N-proxy "$PGCLI_IMG" \
  psql -X -At "host=127.0.0.1 port=15432 user=app_scram dbname=app password=$PH" -c "select current_user" 2>&1)"

echo "== Postgres: pgx v5 and psycopg 3"
out=$(sbx bot -v "$W/bin:/bin2:ro" -e PGX_DSN="host=$S/PG user=app_scram dbname=app" "$GO_IMG" /bin2/pgxclient 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
while read -r line; do case $line in ok*) ok "${line#ok   }";; FAIL*) bad "${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"
echo "$out" | grep -q '^ok' || bad "pgx ran nothing" "$out"
# pip runs as the container's root: on Linux its files would be root's here,
# where the rig writes beside them and deletes them.
docker run --rm -v secret-proxy-rigcache-pip:/root/.cache/pip -v "$W:/w" "$PY_IMG" sh -c \
  'pip install -q --root-user-action=ignore --target /w/py "psycopg[binary]" "redis" >/dev/null 2>&1 && chown -R "$0" /w/py' "$(id -u):$(id -g)" || bad "pip install psycopg redis"
cat > "$W/py/rig_pg.py" <<'EOF'
import psycopg, sys
with psycopg.connect(host=sys.argv[1], user="app_scram", dbname="app", password="proxymanaged-db-placeholder-000") as c:
    print("current_user", c.execute("select current_user").fetchone()[0])
    with c.cursor() as cur:
        with cur.copy("copy (select generate_series(1, 30000)) to stdout") as cp:
            print("copied", sum(1 for _ in cp.rows()))
print("psycopg", psycopg.__version__)
EOF
out=$(sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_pg.py "$S/PG" 2>&1)
expect "psycopg 3: login and COPY out" "copied 30000" "$out"

echo "== Redis: redis-cli and redis-py"
rcli(){ local sock=$1; shift; sbx bot "$REDIS_IMG" redis-cli --no-auth-warning -s "$S/$sock/redis.sock" "$@" 2>&1; }
expect "ACL user over TLS, no password: WHOAMI" "app" "$(rcli REDIS ACL WHOAMI)"
expect "with -a placeholder: still the binding's user" "app" "$(rcli REDIS -a "$PH" ACL WHOAMI)"
expect "HELLO 3 with --user root --pass placeholder: the binding's user" "app" "$(rcli REDIS -3 --user root --pass "$PH" ACL WHOAMI)"
expect "SET and GET 1 MiB" "1048576" "$(sbx bot "$REDIS_IMG" sh -c "head -c 1048576 /dev/zero | tr '\\0' v | redis-cli -s $S/REDIS/redis.sock -x SET big >/dev/null && redis-cli -s $S/REDIS/redis.sock STRLEN big" 2>&1)"
expect "the ACL user can't run admin commands (the server says)" "NOPERM" "$(rcli REDIS SAVE)"
expect "ACL LIST (password hashes): the relay closes the connection" "Server closed the connection" "$(rcli REDISDEF ACL LIST)"
expect "REPLICAOF: the relay closes the connection" "Server closed the connection" "$(rcli REDISDEF REPLICAOF 10.9.9.9 6379)"
expect "CONFIG GET requirepass: the relay closes the connection" "Server closed the connection" "$(rcli REDISDEF CONFIG GET requirepass)"
expect "requirepass (default user), plain" "default" "$(rcli REDISDEF ACL WHOAMI)"
expect "the other sandbox: its own grant works" "default" "$(sbx other "$REDIS_IMG" redis-cli -s "$S/REDISDEF/redis.sock" ACL WHOAMI 2>&1)"
expect "the other sandbox: no ACL-user socket" "No such file" "$(sbx other "$REDIS_IMG" redis-cli -s "$S/REDIS/redis.sock" PING 2>&1)"
cat > "$W/py/rig_redis.py" <<'EOF'
import redis, sys
r = redis.Redis(unix_socket_path=sys.argv[1], username="whoever", password="proxymanaged-db-placeholder-000", protocol=3)
print("whoami", r.acl_whoami())
p = r.pipeline(transaction=True)
for i in range(1000):
    p.set(f"k{i}", i)
p.get("k999")
print("pipeline", p.execute()[-1])
print("redis-py", redis.__version__)
EOF
out=$(sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_redis.py "$S/REDIS/redis.sock" 2>&1)
expect "redis-py (RESP3, HELLO AUTH with a placeholder): the binding's user" "whoami b'app'" "$out"
expect "redis-py: a MULTI of 1001 commands" "pipeline b'999'" "$out"

echo "== Redis: what the server shows of the relay's AUTH (MONITOR, SLOWLOG, CLIENT LIST)"
docker exec $N-redis redis-cli --no-auth-warning -a "$PW_RDEF" CONFIG SET slowlog-log-slower-than 0 >/dev/null
sbx bot "$REDIS_IMG" sh -c "timeout 6 redis-cli -s $S/REDISDEF/redis.sock MONITOR" > "$W/out/monitor.log" 2>&1 &
mon=$!; sleep 2
rcli REDISDEF -a "$PH" PING >/dev/null; rcli REDIS -3 --user x --pass "$PH" PING >/dev/null; rcli REDISDEF PING >/dev/null
wait $mon
rcli REDISDEF SLOWLOG GET 200 > "$W/out/slowlog.log"; rcli REDISDEF CLIENT LIST > "$W/out/clientlist.log"
grep -qi auth "$W/out/monitor.log" "$W/out/slowlog.log" && ok "MONITOR and SLOWLOG saw the AUTH commands (checked by the sweep)" \
  || bad "MONITOR/SLOWLOG saw no AUTH: the sweep below proves less" "$(head -c 300 "$W/out/monitor.log")"

echo "== MySQL and MariaDB: mysql and mariadb clients, go-sql-driver, PyMySQL"
for c in my84 my9 maria maria2; do
  for _ in $(seq 120); do docker logs "$N-$c" 2>&1 | grep -q 'ready for connections.*3306' && break; sleep 1; done
done
echo "   versions: $(docker exec $N-my84 mysqld --version | grep -o 'Ver [^ ]*') | $(docker exec $N-my9 mysqld --version | grep -o 'Ver [^ ]*') | $(docker exec $N-maria mariadbd --version | grep -o 'Ver [^ ]*')"
my(){ local s=$1 u=$2; shift 2; sbx bot "$MY9_IMG" mysql --socket="$S/$s/mysqld.sock" -u "$u" -N -B "$@" 2>&1; }
ssl="select current_user(), (select variable_value from performance_schema.session_status where variable_name = 'Ssl_cipher') <> ''"
expect "caching_sha2, plain, cold cache: full authentication refused (needs TLS)" "needs tls" "$(my MY84_PLAIN app_sha2 -e 'select 1')"
expect "caching_sha2 over TLS: full authentication (first login)" "app_sha2@%	1" "$(my MY84 app_sha2 -e "$ssl")"
expect "caching_sha2 over TLS: fast authentication (cached)" "app_sha2@%	1" "$(my MY84 app_sha2 -e "$ssl")"
expect "caching_sha2, plain, warm cache: fast authentication" "app_sha2@%	0" "$(my MY84_PLAIN app_sha2 -e "$ssl")"
expect "mysql_native_password, plain" "app_native@%" "$(my MY84_NATIVE app_native -e 'select current_user()')"
expect "a placeholder password is ignored" "app_sha2@%" "$(my MY84 app_sha2 -p"$PH" -e 'select current_user()')"
expect "another user: refused" "logs in as 'app_sha2'" "$(my MY84 root -e 'select 1')"
# max_connect_errors is 5 on this server: 6 clients that stall past its
# connect_timeout and 6 that log in as another user (with the cold-cache
# caching_sha2 login over plain above, declined): the relay finishes or
# declines each handshake, so the host isn't blocked.
mkdir -p "$W/stall" && printf '%s\n' 'import socket, sys, threading, time' \
  'def stall():' '    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(4096); time.sleep(12); s.close()' \
  'ts = [threading.Thread(target=stall) for _ in range(6)]' '[t.start() for t in ts]; [t.join() for t in ts]' 'print("stalled")' \
  > "$W/stall/stall.py" && chmod 644 "$W/stall/stall.py"
expect "6 clients stalled past connect_timeout" "stalled" "$(sbx bot -v "$W/stall:/stall:ro" "$PY_IMG" python /stall/stall.py "$S/MY84_NATIVE/mysqld.sock" 2>&1)"
for _ in 1 2 3 4 5 6; do my MY84_NATIVE nobody -e 'select 1' >/dev/null; done
expect "then the host isn't blocked (max_connect_errors 5)" "app_native@%" "$(my MY84_NATIVE app_native -e 'select current_user()')"
# TLS that fails on the relay's side (the server's certificate isn't from
# the binding's CA), 6 times in a row.
for _ in 1 2 3 4 5 6; do my MY84_BADCA app_native -e 'select 1' >/dev/null; done
expect "a certificate the binding's CA didn't sign: refused" "TLS to the database failed" "$(my MY84_BADCA app_native -e 'select 1')"
expect "then the host isn't blocked after failed TLS (max_connect_errors 5)" "app_native@%" "$(my MY84_NATIVE app_native -e 'select current_user()')"
expect "MySQL 9 over TLS" "app_sha2@%	1" "$(my MY9 app_sha2 -e "$ssl")"
expect "MariaDB over TLS (mysql client)" "app@%" "$(my MARIA app -e 'select current_user()')"
expect "MariaDB over TLS (mariadb client)" "app@%" "$(sbx bot "$MARIA_IMG" mariadb --socket="$S/MARIA/mysqld.sock" -u app --skip-ssl -N -B -e 'select current_user()' 2>&1)"
mssl="select current_user(), (select variable_value from information_schema.session_status where variable_name = 'Ssl_cipher') <> ''"
expect "MariaDB ed25519 over TLS" "app_ed@%	1" "$(my MARIA_ED app_ed -e "$mssl")"
expect "MariaDB ed25519, plain" "app_ed@%	0" "$(my MARIA_ED_PLAIN app_ed -e "$mssl")"
expect "MariaDB parsec over TLS" "app_parsec@%	1" "$(my MARIA_PARSEC app_parsec -e "$mssl")"
expect "MariaDB parsec, plain" "app_parsec@%	0" "$(my MARIA_PARSEC_PLAIN app_parsec -e "$mssl")"
expect "auth_plugin ed25519: an empty first answer, then the switch" "app_ed@%" "$(my MARIA_ED_PIN app_ed -e 'select current_user()')"
expect "auth_plugin parsec: an empty first answer, then the switch" "app_parsec@%" "$(my MARIA_PARSEC_PIN app_parsec -e 'select current_user()')"
# A server without TLS under tls verify, 4 times per plugin: the relay
# declines the login (ed25519: a wrong signature, a wrong password to
# MariaDB; parsec: a non-empty answer to the nonce, a plugin error).
for _ in 1 2 3 4; do my MARIA2_ED app_ed -e 'select 1' >/dev/null; my MARIA2_PARSEC app_parsec -e 'select 1' >/dev/null; done
expect "MariaDB without TLS, tls verify: refused" "refused TLS" "$(my MARIA2_ED app_ed -e 'select 1')"
expect "then that MariaDB doesn't block the host (max_connect_errors 3)" "app_parsec@%" "$(my MARIA2_PLAIN app_parsec -e 'select current_user()')"
expect "MariaDB parsec (mariadb client)" "app_parsec@%" "$(sbx bot "$MARIA_IMG" mariadb --socket="$S/MARIA_PARSEC/mysqld.sock" -u app_parsec --skip-ssl -N -B -e 'select current_user()' 2>&1)"
# Another user, 4 times on each: the relay finishes each login as the
# binding's user (ed25519, parsec) and quits, so the host isn't blocked.
for _ in 1 2 3 4; do my MARIA_ED_PLAIN nobody -e 'select 1' >/dev/null; my MARIA_PARSEC_PLAIN nobody -e 'select 1' >/dev/null; done
expect "then MariaDB doesn't block the host (max_connect_errors 3)" "app@%" "$(my MARIA app -e 'select current_user()')"
for _ in 1 2 3 4; do my MARIA_BADCA app -e 'select 1' >/dev/null; done
expect "MariaDB: then the host isn't blocked after failed TLS (max_connect_errors 3)" "app@%" "$(my MARIA app -e 'select current_user()')"
expect "MariaDB plain (mariadb client)" "app@%" "$(sbx bot "$MARIA_IMG" mariadb --socket="$S/MARIA_PLAIN/mysqld.sock" -u app --skip-ssl -N -B -e 'select current_user()' 2>&1)"
out=$(sbx bot -v "$W/bin:/bin2:ro" -e MY_DSN="app_sha2@unix($S/MY84/mysqld.sock)/app" "$GO_IMG" /bin2/myclient 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
while read -r line; do case $line in ok*) ok "${line#ok   }";; FAIL*) bad "${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"
echo "$out" | grep -q '^ok' || bad "go-sql-driver ran nothing" "$out"
docker run --rm -v secret-proxy-rigcache-pip:/root/.cache/pip -v "$W:/w" "$PY_IMG" sh -c \
  'pip install -q --root-user-action=ignore --target /w/py pymysql >/dev/null 2>&1 && chown -R "$0" /w/py' "$(id -u):$(id -g)" || bad "pip install pymysql"
cat > "$W/py/rig_my.py" <<'EOF'
import pymysql, sys
c = pymysql.connect(unix_socket=sys.argv[1], user=sys.argv[2], password="proxymanaged-db-placeholder-000", database="app")
with c.cursor() as cur:
    cur.execute("select current_user()")
    print("current_user", cur.fetchone()[0])
# COM_CHANGE_USER to root: the relay closes the connection.
try:
    c._execute_command(0x11, b"root\x00\x00app\x00")
    c._read_ok_packet()
    print("change_user answered")
except Exception as e:
    print("change_user closed:", type(e).__name__)
EOF
out=$(sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_my.py "$S/MARIA/mysqld.sock" app 2>&1)
expect "PyMySQL (MariaDB, TLS)" "current_user app@%" "$out"
expect "COM_CHANGE_USER: the relay closes the connection" "change_user closed" "$out"
out=$(sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_my.py "$S/MY9/mysqld.sock" app_sha2 2>&1)
expect "PyMySQL (MySQL 9, caching_sha2, TLS)" "current_user app_sha2@%" "$out"
# Wrong stored passwords: MariaDB counts a wrong ed25519 answer as a
# wrong password, a wrong parsec one as a handshake error against the
# proxy's host (max_connect_errors, 3 here), so once a binding is known
# to use parsec the relay checks an unproven value with its own login
# first, and after 2 refusals in a row holds the binding until a set.
for _ in 1 2 3; do my MARIA_ED_BAD app_ed -e 'select 1' >/dev/null; done
expect "ed25519, a wrong stored password: the server's refusal" "Access denied" "$(my MARIA_ED_BAD app_ed -e 'select 1')"
expect "then the host isn't blocked (a wrong password)" "app@%" "$(my MARIA app -e 'select current_user()')"
# Errors after a parsec login that worked (here 1044, a database the
# account can't use) aren't refusals of the password: no hold.
for _ in 1 2 3; do my MARIA_PARSEC_PLAIN app_parsec -D nope -e 'select 1' >/dev/null; done
expect "parsec, 3 times a database it can't use (1044): not held" "app_parsec@%" "$(my MARIA_PARSEC_PLAIN app_parsec -e 'select current_user()')"
expect "parsec, a wrong stored password: the server's refusal" "Access denied" "$(my MARIA_PARSEC_BAD app_parsec -e 'select 1')"
expect "then the relay's own check is refused too, and it holds the binding" "on hold" "$(my MARIA_PARSEC_BAD app_parsec -e 'select 1')"
for _ in 1 2 3 4; do my MARIA_PARSEC_BAD app_parsec -e 'select 1' >/dev/null; done
expect "held, so MariaDB doesn't block the host (max_connect_errors 3)" "app@%" "$(my MARIA app -e 'select current_user()')"
printf %s "$PW_MARPAR" | sp set MARIA_PARSEC_BAD >/dev/null
expect "a set releases the hold at once (no restart, no cache wait)" "app_parsec@%" "$(my MARIA_PARSEC_BAD app_parsec -e 'select current_user()')"

echo "== MongoDB: mongosh and pymongo"
for _ in $(seq 90); do docker logs $N-mongo 2>&1 | grep -q 'Waiting for connections.*27017' && break; sleep 1; done
uri(){ printf 'mongodb://%%2Frun%%2Fsecret-proxy%%2Fdb%%2F%s%%2Fmongodb.sock/app?directConnection=true%s' "$1" "${2:-}"; }
msh(){ local s=$1; shift; sbx bot "$MONGO_IMG" mongosh --quiet "$(uri "$s")" "$@" 2>&1; }
who='JSON.stringify(db.runCommand({connectionStatus: 1}).authInfo.authenticatedUsers)'
echo "   version: $(docker exec $N-mongo mongod --version | head -1)"
expect "SCRAM-SHA-256 over TLS: the binding's user, no credentials in the client" '"user":"app","db":"admin"' "$(msh MONGO --eval "$who")"
expect "insert and read back" '"n":3' "$(msh MONGO --eval 'db.t.insertMany([{a:1},{a:2},{a:3}]); print(JSON.stringify({n: db.t.countDocuments()}))')"
expect "SCRAM-SHA-1-only user, over TLS" '"user":"app_sha1"' "$(msh MONGO_SHA1 --eval "$who")"
expect "SCRAM-SHA-1 over plain: refused (no fallback on the server's unchecked word)" "Error" "$(msh MONGO_SHA1_PLAIN --eval "$who")"
expect "db.auth() from the client: the relay closes the connection" "MongoNetworkError" "$(msh MONGO --eval 'db.getSiblingDB("admin").auth("root", "x")')"
expect "credentials in the URI (speculativeAuthenticate stripped, then saslStart): refused" "Error" \
  "$(sbx bot "$MONGO_IMG" mongosh --quiet "mongodb://root:x@%2Frun%2Fsecret-proxy%2Fdb%2FMONGO%2Fmongodb.sock/app?directConnection=true&serverSelectionTimeoutMS=3000" --eval 'db.runCommand({ping:1})' 2>&1)"
docker run --rm -v secret-proxy-rigcache-pip:/root/.cache/pip -v "$W:/w" "$PY_IMG" sh -c \
  'pip install -q --root-user-action=ignore --target /w/py pymongo >/dev/null 2>&1 && chown -R "$0" /w/py' "$(id -u):$(id -g)" || bad "pip install pymongo"
cat > "$W/py/rig_mongo.py" <<'EOF'
import pymongo, sys
from urllib.parse import quote
c = pymongo.MongoClient("mongodb://" + quote(sys.argv[1], safe=""), directConnection=True, compressors="zlib,zstd,snappy")
db = c.app
print("users", db.command("connectionStatus")["authInfo"]["authenticatedUsers"])
db.big.drop()
db.big.insert_many([{"i": i, "s": "x" * 1000} for i in range(20000)])
print("count", db.big.count_documents({}))
print("pymongo", pymongo.version)
EOF
out=$(sbx bot -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" python /py/rig_mongo.py "$S/MONGO/mongodb.sock" 2>&1)
expect "pymongo (compression asked for, stripped): the binding's user" "'user': 'app'" "$out"
expect "pymongo: 20000 documents of 1 KB in one insert_many" "count 20000" "$out"

echo "== sweep: no real password in the proxy's logs or anything a client saw"
docker logs $N-proxy > "$W/out/proxy.log" 2>&1
docker run --rm -v $VOL:/state "$GO_IMG" sh -c 'cat /state/access*.log' > "$W/out/access.log" 2>&1
grep -q '"method":"POSTGRES"' "$W/out/access.log" && grep -q '"method":"REDIS"' "$W/out/access.log" && grep -q '"method":"MYSQL"' "$W/out/access.log" && grep -q '"method":"MONGODB"' "$W/out/access.log" \
  && ok "the access logs have the relays' lines" || bad "no relay lines in the access logs"
for why in "mysql COM_CHANGE_USER" "mongodb saslStart"; do
  grep -q "$why" "$W/out/access.log" "$W/out/proxy.log" && ok "logged: the relay refused $why" || bad "no refusal of $why in the logs"
done
leaks=0
md5u(){ if command -v md5sum >/dev/null; then printf %s "$1$2" | md5sum | cut -c1-32; else printf %s "$1$2" | md5 -q; fi; }
for v in "$PW_SCRAM" "$PW_MD5" "$PW_CLEAR" "$PW_RACL" "$PW_RDEF" "$PW_MYSHA2" "$PW_MYNAT" "$PW_MY9" "$PW_MARIA" "$PW_MARED" "$PW_MARPAR" "$PW_MYBAD" "$PW_MONGO" "$PW_MONGO1" "$(md5u "$PW_MD5" app_md5)" \
         "$(printf %s "$PW_SCRAM" | base64)" "$(printf %s "$PW_RACL" | base64)"; do
  for f in "$W/out"/*.log; do
    if grep -qF -- "$v" "$f"; then leaks=$((leaks+1)); echo "        a real password (or its md5/base64 form) in $(basename "$f")"; fi
  done
done
[ $leaks = 0 ] && ok "no password in any log or client output ($(ls "$W/out" | tr '\n' ' '))" || bad "passwords leaked ($leaks)"

echo
echo "pass $pass, fail $fail"
[ $fail = 0 ]
