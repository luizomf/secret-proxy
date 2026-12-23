#!/bin/bash
# LDAP and MSSQL relays end to end in Docker, as rig.sh runs the other
# databases: OpenLDAP (slapd on Alpine) and SQL Server 2025, each with a
# certificate from the rig's CA, and real clients (ldapwhoami, ldapsearch,
# ldappasswd, python ldap3; sqlcmd with ODBC Driver 18, go-mssqldb,
# pymssql with FreeTDS, pyodbc on ODBC Driver 18 with MARS) in --network
# none containers that see only their sandbox's folder. Clients bind or
# log in with no password or a placeholder; the servers check the real
# ones. The relay's access log names the TLS version it agreed with SQL
# Server for each binding, and the rig holds it to what SQL Server
# should choose: 1.2 inside PRELOGIN (TDS 7.x stops at 1.2), the newest
# MSSQL_TLS allows on TDS 8 strict.
#
#   deploy/db-rig/ldap-mssql.sh [keep]     # keep: leave containers, volume, files
#
# SQL Server ships for amd64 only: on an arm64 Docker (Apple silicon) it
# and sqlcmd run under emulation (Docker Desktop's Rosetta), slower but
# whole. Needs network for images and modules on the first run. The real
# passwords are random per run and never printed; the last step sweeps
# every log and client output for them (UTF-16 and TDS-scrambled too).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
KEEP=${1:-}
rnd(){ head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "$1"; }
N=sp-ldapsql-$(rnd 6)   # its own names: other rigs may run on this Docker at once
LDAP_BASE=${LDAP_BASE:-alpine:3.25}
# 2025: SQL Server 2022 on Linux refuses TDS 8 strict (error 17821, mssql-docker#878)
# CU5, not 2025-latest: the latest (CU11, 2026-12) dies in about half its
# starts on native x86-64, a fatal error in its own lsass whatever TLS it
# allows.
MSSQL_IMG=${MSSQL_IMG:-mcr.microsoft.com/mssql/server:2025-CU5-ubuntu-22.04}
# The TLS versions SQL Server allows (mssql-conf network.tlsprotocols).
# 2025 starts with 1.3 allowed, native and under emulation (amd64 on
# arm64). 2022 on Linux has no TLS 1.3 and stalls with it
# allowed: MSSQL_TLS=1.2 with that image.
MSSQL_TLS=${MSSQL_TLS:-1.2,1.3}
PY_IMG=${PY_IMG:-python:3.13-slim}
ODBC_BASE=${ODBC_BASE:-python:3.13-slim-bookworm} # a Debian Microsoft ships ODBC Driver 18 for
GO_IMG=golang:$(awk '/^go /{print $2}' "$REPO/go.mod")
W=$(mktemp -d "${TMPDIR:-/tmp}/sp-ldapsql.XXXXXX"); chmod 755 "$W"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/secret-proxy-db-rig"; mkdir -p "$CACHE/pip" "$CACHE/go"
VOL=$N-state
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $(echo "$2" | tail -c 600)"; return 0; }
# expect NAME WANT-SUBSTRING OUTPUT (every output lands in out/clients.log for the sweep)
expect(){ printf '%s\n' "$3" >> "$W/out/clients.log"; case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $3";; esac; }
# lacks NAME UNWANTED OUTPUT
lacks(){ printf '%s\n' "$3" >> "$W/out/clients.log"; case "$3" in *"$2"*) bad "$1" "'$2' in: $3";; *) ok "$1";; esac; }
cleanup(){
  if [ -z "$KEEP" ]; then
    docker rm -f $N-proxy $N-ldap $N-sql >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; docker volume rm $VOL >/dev/null 2>&1
    docker rmi $N-ldap $N-odbc >/dev/null 2>&1; rm -rf "$W"
  else echo "kept: $W, containers $N-*, network $N, volume $VOL"; fi
}
trap cleanup EXIT

# Real passwords, never printed: characters a bind and a LOGIN7 must carry.
PW_LDAP="ldp+/=,$(rnd 24)"; PW_ALICE="ali+/=$(rnd 24)"; PW_LDBAD="bad+/=$(rnd 24)"
PW_SQL="Sq1+/=,$(rnd 24)"; PW_SQLBAD="Bad1+/=$(rnd 24)"; SA_PW="Sa1-$(rnd 20)Aa"
PH=proxymanaged-db-placeholder-000
DN=cn=app,ou=svc,dc=rig,dc=test
mkdir -p "$W/certs" "$W/out" "$W/ldap" "$W/bin/amd64"

echo "== build the proxy (and an amd64 one for the sqlcmd container's bridge), the Go client"
arch=$(docker info -f '{{.Architecture}}'); case $arch in aarch64|arm64) arch=arm64;; *) arch=amd64;; esac
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/bin/secret-proxy" ./cmd/secret-proxy &&
 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$W/bin/amd64/secret-proxy" ./cmd/secret-proxy) || exit 1
(cd "$HERE/mssqlclient" && docker run --rm -v "$PWD:/src:ro" -v "$W/bin:/out" -v "$CACHE/go:/go/pkg/mod" -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-modcacherw "$GO_IMG" go build -o /out/mssqlclient .) || exit 1
docker build -q -t $N-ldap - >/dev/null <<EOF || exit 1
FROM $LDAP_BASE
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients py3-ldap3 openssl
EOF
# pyodbc on Microsoft's ODBC Driver 18 (native on arm64 too): the MARS
# client. go-mssqldb and FreeTDS don't do MARS.
docker build -q -t $N-odbc - >/dev/null <<EOF || exit 1
FROM $ODBC_BASE
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates unixodbc >/dev/null \\
 && . /etc/os-release && curl -fsSLo /tmp/ms.deb https://packages.microsoft.com/config/debian/\$VERSION_ID/packages-microsoft-prod.deb \\
 && dpkg -i /tmp/ms.deb >/dev/null && rm /tmp/ms.deb && apt-get update -qq \\
 && ACCEPT_EULA=Y apt-get install -y -qq --no-install-recommends msodbcsql18 >/dev/null \\
 && pip install -q --no-cache-dir --root-user-action=ignore pyodbc && rm -rf /var/lib/apt/lists/*
EOF

echo "== certificates (OpenSSL in the LDAP image: macOS's LibreSSL writes EC keys Go refuses), network, volume"
docker run --rm --user "$(id -u):$(id -g)" -v "$W/certs:/c" -w /c $N-ldap sh -ec '
  ca(){ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout "$1.key" -out "$1.pem" -days 2 \
    -subj "/CN=$2" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null; }
  ca ca sp-ldapsql-rig; ca other-ca sp-ldapsql-rig-other
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout ldap.key -out ldap.csr -subj /CN=ldap.rig 2>/dev/null
  printf "subjectAltName=DNS:ldap.rig\nextendedKeyUsage=serverAuth\n" > ldap.ext
  openssl x509 -req -sha256 -in ldap.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ldap.crt -days 2 -extfile ldap.ext 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout sql.key -out sql.csr -subj /CN=sql.rig 2>/dev/null
  printf "subjectAltName=DNS:sql.rig\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n" > sql.ext
  openssl x509 -req -sha256 -in sql.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out sql.crt -days 2 -extfile sql.ext 2>/dev/null
  chmod 644 ./*' || { echo "openssl failed"; exit 1; }
docker network create $N >/dev/null && docker volume create $VOL >/dev/null || exit 1

echo "== OpenLDAP ($LDAP_BASE): StartTLS on 389, LDAPS on 636; the binding may read its own userPassword (Debian's default ACL)"
cat > "$W/ldap/slapd.conf" <<'EOF'
include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema
modulepath /usr/lib/openldap
moduleload back_mdb.so
TLSCertificateFile /tmp/ldap.crt
TLSCertificateKeyFile /tmp/ldap.key
database mdb
suffix "dc=rig,dc=test"
directory /var/lib/openldap/rig
access to attrs=userPassword by self write by anonymous auth by * none
access to dn.subtree="ou=apps,dc=rig,dc=test" by dn.exact="cn=app,ou=svc,dc=rig,dc=test" write by * read
access to * by * read
EOF
cat > "$W/ldap/start.sh" <<'EOF'
set -e
install -o ldap -m 600 /certs/ldap.key /certs/ldap.crt /tmp/
mkdir -p /var/lib/openldap/rig
cat > /tmp/init.ldif <<LDIF
dn: dc=rig,dc=test
objectClass: dcObject
objectClass: organization
o: rig
dc: rig

dn: ou=svc,dc=rig,dc=test
objectClass: organizationalUnit
ou: svc

dn: ou=people,dc=rig,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=apps,dc=rig,dc=test
objectClass: organizationalUnit
ou: apps

dn: cn=app,ou=svc,dc=rig,dc=test
objectClass: inetOrgPerson
cn: app
sn: app
userPassword: $(slappasswd -s "$PW_LDAP")

dn: uid=alice,ou=people,dc=rig,dc=test
objectClass: inetOrgPerson
uid: alice
cn: alice
sn: alice
userPassword: $(slappasswd -s "$PW_ALICE")
LDIF
slapadd -f /rig/slapd.conf -l /tmp/init.ldif 2>/dev/null
rm /tmp/init.ldif
chown -R ldap:ldap /var/lib/openldap/rig
touch /tmp/ready
exec slapd -d 0 -h "ldap:/// ldaps:///" -f /rig/slapd.conf -u ldap -g ldap
EOF
chmod 644 "$W/ldap/"*
docker run -d --name $N-ldap --network $N --network-alias ldap.rig -e PW_LDAP="$PW_LDAP" -e PW_ALICE="$PW_ALICE" \
  -v "$W/certs:/certs:ro" -v "$W/ldap:/rig:ro" $N-ldap sh /rig/start.sh >/dev/null || exit 1

echo "== SQL Server ($MSSQL_IMG, linux/amd64): the rig CA's certificate, encryption not forced"
printf '%s\n' '[network]' 'tlscert = /certs/sql.crt' 'tlskey = /certs/sql.key' "tlsprotocols = $MSSQL_TLS" 'forceencryption = 0' > "$W/mssql.conf"
chmod 644 "$W/mssql.conf"
start_sql(){ docker run -d --name $N-sql --platform linux/amd64 --network $N --network-alias sql.rig -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$SA_PW" \
  -v "$W/certs:/certs:ro" -v "$W/mssql.conf:/var/opt/mssql/mssql.conf:ro" "$MSSQL_IMG" >/dev/null; }
start_sql || exit 1

echo "== the proxy"
cat > "$W/config.json" <<EOF
{"listen": "127.0.0.1:3128", "store": "dir:/state/store", "sandbox_dir": "/state/sb",
 "secrets": [
  {"name": "LDAP", "sandbox_only": true, "database": {"protocol": "ldap", "address": "ldap.rig:389", "user": "$DN", "server_ca": "db-ca.pem"}},
  {"name": "LDAPS", "sandbox_only": true, "database": {"protocol": "ldap", "address": "ldap.rig:636", "user": "$DN", "server_ca": "db-ca.pem"}},
  {"name": "LDAP_BADCA", "sandbox_only": true, "database": {"protocol": "ldap", "address": "ldap.rig:389", "user": "$DN", "server_ca": "other-ca.pem"}},
  {"name": "LDAP_BAD", "sandbox_only": true, "database": {"protocol": "ldap", "address": "ldap.rig:389", "user": "$DN", "server_ca": "db-ca.pem"}},
  {"name": "SQL", "sandbox_only": true, "database": {"protocol": "mssql", "address": "sql.rig:1433", "user": "app", "server_ca": "db-ca.pem"}},
  {"name": "SQL_STRICT", "sandbox_only": true, "database": {"protocol": "mssql", "address": "sql.rig:1433", "user": "app", "server_ca": "db-ca.pem", "tls": "implicit"}},
  {"name": "SQL_BADCA", "sandbox_only": true, "database": {"protocol": "mssql", "address": "sql.rig:1433", "user": "app", "server_ca": "other-ca.pem"}},
  {"name": "SQL_BAD", "sandbox_only": true, "database": {"protocol": "mssql", "address": "sql.rig:1433", "user": "app", "server_ca": "db-ca.pem"}}
 ],
 "sandboxes": [
  {"name": "bot", "internal": ["ldap.rig:389", "ldap.rig:636", "sql.rig:1433"],
   "secrets": ["LDAP", "LDAPS", "LDAP_BADCA", "LDAP_BAD", "SQL", "SQL_STRICT", "SQL_BADCA", "SQL_BAD"]}
 ]}
EOF
cp "$W/certs/ca.pem" "$W/db-ca.pem"; cp "$W/certs/other-ca.pem" "$W/other-ca.pem"
docker run --rm -v $VOL:/state -v "$W:/w:ro" "$GO_IMG" sh -c \
  'cp /w/bin/secret-proxy /w/config.json /w/db-ca.pem /w/other-ca.pem /state/ && mkdir -m 700 /state/store' || exit 1
sp(){ docker run --rm -i -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state "$@"; }
for kv in LDAP:"$PW_LDAP" LDAPS:"$PW_LDAP" LDAP_BADCA:"$PW_LDAP" LDAP_BAD:"$PW_LDBAD" \
          SQL:"$PW_SQL" SQL_STRICT:"$PW_SQL" SQL_BADCA:"$PW_SQL" SQL_BAD:"$PW_SQLBAD"; do
  printf %s "${kv#*:}" | sp set "${kv%%:*}" >/dev/null || exit 1
done
docker run -d --name $N-proxy --network $N -v $VOL:/state "$GO_IMG" /state/secret-proxy -state /state serve >/dev/null || exit 1
for _ in $(seq 50); do docker run --rm -v $VOL:/state "$GO_IMG" test -S /state/sb/bot/db/SQL/mssql.sock && break; sleep 0.2; done

# sbx SANDBOX DOCKER-ARGS...: a client in a sandbox: no network, only its folder.
sbx(){ local s=$1; shift; docker run --rm --network none \
  --mount "type=volume,src=$VOL,dst=/run/secret-proxy,volume-subpath=sb/$s,readonly" "$@"; }
S=/run/secret-proxy/db
uri(){ printf 'ldapi://%%2Frun%%2Fsecret-proxy%%2Fdb%%2F%s%%2Fldap.sock' "$1"; }

echo "== LDAP: ldapwhoami, ldapsearch, ldappasswd (OpenLDAP's clients over ldapi://)"
for _ in $(seq 60); do docker exec $N-ldap test -f /tmp/ready 2>/dev/null && docker exec $N-ldap ldapsearch -x -H ldap://127.0.0.1 -s base -b "" >/dev/null 2>&1 && break; sleep 0.5; done
echo "   version: $(docker exec $N-ldap slapd -VV 2>&1 | head -1)"
lc(){ sbx bot $N-ldap "$@" 2>&1; }
expect "anonymous bind (-x): the binding's DN, over StartTLS" "dn:$DN" "$(lc ldapwhoami -x -H "$(uri LDAP)")"
expect "the binding's DN and a placeholder password" "dn:$DN" "$(lc ldapwhoami -x -H "$(uri LDAP)" -D "$DN" -w "$PH")"
expect "the binding's DN in another spelling" "dn:$DN" "$(lc ldapwhoami -x -H "$(uri LDAP)" -D "CN=App, OU=svc, dc=rig, dc=test" -w "$PH")"
expect "LDAPS (port 636)" "dn:$DN" "$(lc ldapwhoami -x -H "$(uri LDAPS)")"
expect "SASL EXTERNAL: the socket is the identity" "dn:$DN" "$(lc ldapwhoami -Y EXTERNAL -H "$(uri LDAP)")"
expect "another DN, with that user's real password: refused by the relay" "binds as $DN" \
  "$(lc ldapwhoami -x -H "$(uri LDAP)" -D uid=alice,ou=people,dc=rig,dc=test -w "$PW_ALICE")"
expect "control: the server shows the binding its own userPassword" "userPassword:" \
  "$(docker exec -e LDAPTLS_CACERT=/certs/ca.pem $N-ldap ldapsearch -LLL -x -ZZ -H ldap://ldap.rig -D "$DN" -w "$PW_LDAP" -b "$DN" -s base userPassword 2>&1 | sed 's/^userPassword:.*/userPassword: (hash)/')"
out=$(lc ldapsearch -LLL -x -H "$(uri LDAP)" -b "$DN" -s base '*' userPassword)
expect "ldapsearch of its own entry: cn comes back" "cn: app" "$out"
lacks "...and userPassword doesn't (the relay strips it)" "userPassword" "$out"
expect "ldapsearch -ZZ (StartTLS on the socket): refused" "no StartTLS" "$(lc ldapsearch -x -ZZ -H "$(uri LDAP)" -b "$DN" -s base)"
expect "ldappasswd of its own entry: refused" "Password Modify isn't relayed" "$(lc ldappasswd -x -H "$(uri LDAP)" -s "new-$PH")"
expect "...and the stored password still works" "dn:$DN" "$(lc ldapwhoami -x -H "$(uri LDAP)")"
expect "a CA that didn't sign the server: refused" "TLS to the database failed" "$(lc ldapwhoami -x -H "$(uri LDAP_BADCA)")"
expect "a wrong stored password: the server's refusal" "Invalid credentials" "$(lc ldapwhoami -x -H "$(uri LDAP_BAD)")"

echo "== LDAP: python ldap3 through secret-proxy bridge (TCP)"
cat > "$W/ldap3_rig.py" <<'EOF'
import sys
from ldap3 import Server, Connection, SUBTREE
dn = sys.argv[1]
c = Connection(Server("ldap://127.0.0.1:3389"), user=dn, password="proxymanaged-db-placeholder-000", auto_bind=True)
print("whoami", c.extend.standard.who_am_i())
for i in range(300):
    c.add(f"cn=e{i},ou=apps,dc=rig,dc=test", ["inetOrgPerson"], {"sn": "x" * 200})
n = 0
for e in c.extend.standard.paged_search("ou=apps,dc=rig,dc=test", "(objectClass=inetOrgPerson)", SUBTREE, attributes=["sn"], paged_size=50, generator=True):
    n += e.get("type") == "searchResEntry"
print("paged entries", n)
c.search(dn, "(objectClass=*)", attributes=["*", "userPassword"])
# ldap3 lists a requested attribute the server didn't send, empty
print("own entry attributes", sorted(k for k, v in c.response[0]["raw_attributes"].items() if v))
c.unbind()
EOF
chmod 644 "$W/ldap3_rig.py"
out=$(sbx bot -v "$W/bin:/opt/bin:ro" -v "$W/ldap3_rig.py:/ldap3_rig.py:ro" $N-ldap \
  /opt/bin/secret-proxy bridge -listen 127.0.0.1:3389 -socket "$S/LDAP/ldap.sock" python3 /ldap3_rig.py "$DN" 2>&1)
expect "ldap3: bind with a placeholder, who am I" "whoami dn:$DN" "$out"
expect "ldap3: 300 adds, then a paged search (50 a page)" "paged entries 300" "$out"
lacks "ldap3: its own entry, userPassword asked for: stripped" "userPassword" "$out"

echo "== MSSQL: wait for SQL Server, then its login and database"
sq(){ docker exec $N-sql /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$SA_PW" -l 60 -b "$@"; }
# A SQL Server that dies while it starts (see MSSQL_IMG) is started again,
# at most five times, and the rig says so.
up=; crashes=0
for _ in $(seq 90); do
  sq -Q "select 1" >/dev/null 2>&1 && { up=1; break; }
  if [ "$(docker inspect -f '{{.State.Status}}' $N-sql 2>/dev/null)" = exited ]; then
    crashes=$((crashes+1)); [ $crashes -le 5 ] || break
    echo "   SQL Server died while starting ($crashes): $(docker logs $N-sql 2>&1 | grep -am1 'Reason:' | tr -s ' '); starting it again"
    docker rm -f $N-sql >/dev/null; start_sql || break
  fi
  sleep 2
done
[ -n "$up" ] || { bad "SQL Server didn't answer (stalled under emulation? MSSQL_TLS=1.2 runs it with TLS 1.2 only)" "$(docker logs --tail 30 $N-sql 2>&1)"; echo; echo "pass $pass, fail $fail"; exit 1; }
sq -Q "CREATE LOGIN app WITH PASSWORD = '$PW_SQL', CHECK_POLICY = OFF; CREATE DATABASE app; ALTER LOGIN app WITH DEFAULT_DATABASE = app; GRANT VIEW SERVER PERFORMANCE STATE TO app;" >/dev/null || bad "create the login"
sq -d app -Q "CREATE USER app FOR LOGIN app; ALTER ROLE db_owner ADD MEMBER app;" >/dev/null || bad "create the database user"
echo "   version: $(sq -h -1 -Q 'set nocount on; select @@version' 2>&1 | head -1 | cut -c1-70)"
encq="set nocount on; select suser_sname() + ' ' + encrypt_option from sys.dm_exec_connections where session_id = @@spid"
sqlcmd18(){ local s=$1; shift; sbx bot --platform linux/amd64 -v "$W/bin/amd64:/opt/bin:ro" --entrypoint /opt/bin/secret-proxy "$MSSQL_IMG" \
  bridge -listen 127.0.0.1:1433 -socket "$S/$s/mssql.sock" /opt/mssql-tools18/bin/sqlcmd -S 127.0.0.1 -l 60 -b "$@" 2>&1; }

echo "== MSSQL: sqlcmd (ODBC Driver 18) through bridge"
expect "sqlcmd -No (encryption optional): the binding's login, TLS upstream" "app TRUE" "$(sqlcmd18 SQL -No -U app -P "$PH" -h -1 -Q "$encq")"
expect "sqlcmd with ODBC 18's default (Encrypt=Mandatory): the driver gives up, the relay doesn't fake TLS" "Encryption not supported" "$(sqlcmd18 SQL -U app -P "$PH" -Q "select 1")"
expect "another login: refused" "logs in as 'app'" "$(sqlcmd18 SQL -No -U sa -P "$PH" -Q "select 1")"
expect "TDS 8 strict upstream (tls implicit)" "app TRUE" "$(sqlcmd18 SQL_STRICT -No -U app -P "$PH" -h -1 -Q "$encq")"
expect "a CA that didn't sign the server: refused" "TLS to the database failed" "$(sqlcmd18 SQL_BADCA -No -U app -P "$PH" -Q "select 1")"
expect "a wrong stored password: the server's refusal" "Login failed for user 'app'" "$(sqlcmd18 SQL_BAD -No -U app -P "$PH" -Q "select 1")"
out=$(sqlcmd18 SQL -No -U app -P "$PH" -d app -h -1 -Q "set nocount on; select count(*) from (select top 200000 a.object_id from sys.all_objects a cross join sys.all_objects b) t; select replicate(convert(nvarchar(max), N'y'), 3000000)")
expect "a 200000-row query and a 6 MB value come back" "200000" "$out"
expect "...the 6 MB value whole" "yyyyyyyyyy" "$out"

echo "== MSSQL: go-mssqldb straight to the socket (custom dialer), pymssql (FreeTDS) through bridge"
out=$(sbx bot -v "$W/bin:/bin2:ro" -e MSSQL_SOCK="$S/SQL/mssql.sock" -e MSSQL_DSN="sqlserver://app:$PH@127.0.0.1?database=app&encrypt=disable" "$GO_IMG" /bin2/mssqlclient 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
while read -r line; do case $line in ok*) ok "${line#ok   }";; FAIL*) bad "${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"
echo "$out" | grep -q '^ok' || bad "go-mssqldb ran nothing" "$out"
out=$(sbx bot -v "$W/bin:/bin2:ro" -e MSSQL_SOCK="$S/SQL_STRICT/mssql.sock" -e MSSQL_DSN="sqlserver://app:$PH@127.0.0.1?database=app&encrypt=false" "$GO_IMG" /bin2/mssqlclient 2>&1)
expect "go-mssqldb (encrypt=false) over the strict binding" "login app, encrypted upstream TRUE" "$out"
# pip runs as the container's root: on Linux its files would be root's here,
# where the rig writes beside them and deletes them.
docker run --rm -v "$CACHE/pip:/root/.cache/pip" -v "$W:/w" "$PY_IMG" sh -c \
  'pip install -q --root-user-action=ignore --target /w/py pymssql >/dev/null 2>&1 && chown -R "$0" /w/py' "$(id -u):$(id -g)" || bad "pip install pymssql"
cat > "$W/py/rig_mssql.py" <<'EOF'
import pymssql
c = pymssql.connect(server="127.0.0.1", port=1433, user="app", password="proxymanaged-db-placeholder-000", database="app")
cur = c.cursor()
cur.execute("select suser_sname(), encrypt_option from sys.dm_exec_connections where session_id = @@spid")
print("login", *cur.fetchone())
print("pymssql", pymssql.__version__)
EOF
out=$(sbx bot -v "$W/bin:/opt/bin:ro" -v "$W/py:/py:ro" -e PYTHONPATH=/py "$PY_IMG" \
  /opt/bin/secret-proxy bridge -listen 127.0.0.1:1433 -socket "$S/SQL/mssql.sock" python /py/rig_mssql.py 2>&1)
expect "pymssql (FreeTDS): the binding's login, TLS upstream" "login app TRUE" "$out"

echo "== MSSQL: MARS with pyodbc (ODBC Driver 18, MARS_Connection=yes) through bridge"
# Two result sets read in turns on one connection: each is a MARS
# session (MC-SMP DATA frames), and reading them in 500-row turns makes
# the driver open receive windows (16-byte ACK frames) all along. While
# both are open, a 200000-character parameter goes up on a third
# session: an RPC over many DATA frames, each checked by the relay.
# Without MARS the second execute finds the connection busy: the control.
cat > "$W/py/rig_mars.py" <<'EOF'
import sys, pyodbc
cs = ("DRIVER={ODBC Driver 18 for SQL Server};SERVER=127.0.0.1,1433;DATABASE=app;"
      "UID=app;PWD=proxymanaged-db-placeholder-000;Encrypt=Optional")
if sys.argv[1] == "mars":
    cs += ";MARS_Connection=yes"
c = pyodbc.connect(cs, timeout=60)
c.timeout = 120  # each query: a stalled MARS stream fails instead of hanging the rig
print("driver", c.getinfo(pyodbc.SQL_DRIVER_NAME), c.getinfo(pyodbc.SQL_DRIVER_VER))
a, b, d = c.cursor(), c.cursor(), c.cursor()
a.execute("select suser_sname(), (select string_agg(net_transport + ' ' + encrypt_option, ',') "
          "from sys.dm_exec_connections where session_id = @@spid)")
user, transports = a.fetchone()
print("login", user)
print("transport", transports)
q = ("select top 60000 row_number() over (order by (select null)), replicate('m', 100) "
     "from sys.all_objects x cross join sys.all_objects y")
a.execute(q)
na = len(a.fetchmany(500))
try:
    b.execute(q)
except pyodbc.Error as e:
    print("second execute:", e.args[-1])
    sys.exit(0)
nb, turns = len(b.fetchmany(500)), 0
d.execute("select len(cast(? as nvarchar(max)))", "p" * 200000)  # long strings go as ntext
print("a 200000-character parameter while both are open:", d.fetchone()[0])
while True:
    ra, rb = a.fetchmany(500), b.fetchmany(500)
    if not ra and not rb:
        break
    na, nb, turns = na + len(ra), nb + len(rb), turns + 1
print("two active result sets:", na, "and", nb, "rows in", turns, "turns")
b.execute("select count(*) from sys.dm_exec_requests where session_id = @@spid")
print("after: the session goes on", b.fetchone()[0] >= 0)
c.close()
EOF
odbc(){ local s=$1; shift; sbx bot -v "$W/bin:/opt/bin:ro" -v "$W/py:/py:ro" $N-odbc \
  /opt/bin/secret-proxy bridge -listen 127.0.0.1:1433 -socket "$S/$s/mssql.sock" python /py/rig_mars.py "$@" 2>&1; }
out=$(odbc SQL mars)
echo "   $(echo "$out" | grep -m1 '^driver')"
expect "pyodbc with MARS: the binding's login" "login app" "$out"
expect "...on a MARS session (net_transport Session), TLS upstream" "Session TRUE" "$out"
expect "...two active result sets read in turns on one connection" "two active result sets: 60000 and 60000 rows" "$out"
expect "...and a 200000-character parameter sent while both are open" "while both are open: 200000" "$out"
expect "...and the connection goes on after them" "the session goes on True" "$out"
out=$(odbc SQL_STRICT mars)
expect "pyodbc with MARS over the strict binding (TDS 8)" "two active result sets: 60000 and 60000 rows" "$out"
expect "control: without MARS, the second result set finds the connection busy" "Connection is busy with results for another command" "$(odbc SQL plain)"

echo "== sweep: no real password in the proxy's logs or anything a client saw"
docker logs $N-proxy > "$W/out/proxy.log" 2>&1
docker run --rm -v $VOL:/state "$GO_IMG" sh -c 'cat /state/access*.log' > "$W/out/access.log" 2>&1
grep -q '"method":"LDAP"' "$W/out/access.log" && grep -q '"method":"MSSQL"' "$W/out/access.log" \
  && ok "the access logs have the relays' lines" || bad "no LDAP or MSSQL lines in the access logs"
for why in "ldap bind as another DN" "ldap StartTLS from the client" "another database user"; do
  grep -q "$why" "$W/out/access.log" "$W/out/proxy.log" && ok "logged: the relay refused $why" || bad "no refusal of $why in the logs"
done
# mssqllines FIELD SECRET EVENT: FIELD's values, sorted and unique, on
# the MSSQL lines of that secret and event ("" when a line lacks it);
# FIELD "count": how many lines.
mssqllines(){ python3 - "$W/out/access.log" "$@" <<'EOF'
import json, sys
f, field, secret, event = sys.argv[1:]
vals, n = set(), 0
for line in open(f):
    try:
        a = json.loads(line)
    except ValueError:
        continue
    if a.get("method") == "MSSQL" and a.get("event") == event and secret in (a.get("secrets") or []):
        vals.add(str(a.get(field, ""))); n += 1
print(n if field == "count" else ",".join(sorted(vals)))
EOF
}
# The relay offers 1.2 and 1.3. SQL Server does TLS 1.3 only on TDS 8
# (strict), so inside PRELOGIN it picks 1.2; on strict, the newest
# version MSSQL_TLS allows. In-band is held to 1.2 on purpose: a SQL
# Server that starts doing 1.3 there fails this line, which is news to
# record (and to check the relay's in-band 1.3 against), not a relay bug.
strict=1.2; case ",$MSSQL_TLS," in *,1.3,*) strict=1.3;; esac
for bw in SQL:1.2 SQL_STRICT:$strict; do
  b=${bw%%:*} want=${bw#*:}
  got=$(mssqllines tls "$b" open)
  echo "   $b: upstream TLS $got (SQL Server allows $MSSQL_TLS)"
  [ "$got" = "$want" ] && ok "every $b session's access line: upstream TLS $want" || bad "$b sessions' upstream TLS: '$got', want $want"
done
for b in SQL SQL_STRICT; do
  opens=$(mssqllines count "$b" open) closes=$(mssqllines count "$b" close) why=$(mssqllines reason "$b" close)
  [ "$closes" -gt 0 ] && [ "$closes" = "$opens" ] && [ -z "$why" ] && ok "$b: all $closes sessions closed, none by a relay refusal (MARS frames, packets)" ||
    bad "$b sessions: $opens opened, $closes closed, refusals: '$why'"
done
leaks=$(python3 - "$W/out" "$PW_LDAP" "$PW_ALICE" "$PW_LDBAD" "$PW_SQL" "$PW_SQLBAD" <<'EOF'
import base64, os, sys
d, pws = sys.argv[1], sys.argv[2:]
def forms(p):
    u = p.encode("utf-16-le")
    yield p.encode(); yield u; yield base64.b64encode(p.encode())
    yield bytes(((c << 4 | c >> 4) & 0xff) ^ 0xa5 for c in u)  # TDS's scramble
n = 0
for f in os.listdir(d):
    b = open(os.path.join(d, f), "rb").read()
    for p in pws:
        for v in forms(p):
            if v in b:
                n += 1; print("        a real password (or a form of it) in", f, file=sys.stderr)
print(n)
EOF
)
[ "$leaks" = 0 ] && ok "no password in any log or client output ($(ls "$W/out" | tr '\n' ' '))" || bad "passwords leaked ($leaks)"

# On a failure, the relay's own warnings say why (the sweep above found no password in them).
[ $fail = 0 ] || [ "$leaks" != 0 ] || { echo "== the proxy's warnings"; grep -E '"level":"(WARN|ERROR)"' "$W/out/proxy.log" | tail -12 | cut -c1-500; }
echo
echo "pass $pass, fail $fail"
[ $fail = 0 ]
