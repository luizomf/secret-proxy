#!/bin/bash
# The token rig's scenarios, inside its runner container (rig.sh starts
# it): the proxy, built from /src, between real clients (curl, crane) and
# real servers (Keycloak, Ory Hydra, docker_auth + registry:2). The
# harness reads real tokens straight from the servers to check them; the
# clients only ever talk through the proxy, and everything they receive
# lands in $OUT, scanned at the end for any real token.
set -u
# KEEP=1 (rig.sh): the store, which lives in this container, is copied out.
trap '[ "${KEEP:-}" = 1 ] && cp -a "$S" "$W/store"' EXIT
W=/work; CA=$W/certs/ca.crt; OUT=$W/client; B=$W/state/bundle.pem
# The store lives in the container's own filesystem: its permissions hold
# on any Docker (a stop scenario makes it unwritable).
S=/tmp/sp-store
mkdir -p "$OUT" "$S" "$W/state"; chmod 700 "$S"
KCH=keycloak.rig.test:8443; KC=https://$KCH/realms/rig/protocol/openid-connect
KC_SECRET=rig-client-secret-5f2c9a7e1b
HY=https://hydra.rig.test:4444; HYA=https://hydra.rig.test:4445
REG=registry.rig.test; AUTH=auth.rig.test:5001
# Placeholders (what the clients hold).
P_USER=kcu-proxymanagedKCUSER000000000; P_SVC=kcs-proxymanagedKCSVC0000000000
P_RT=kcr-proxymanagedKCRT00000000000; P_CS=kcc-proxymanagedKCCS00000000000
P_AT=kca-proxymanagedKCAT00000000000; P_SA=hys-proxymanagedHYSA00000000000
P_REG=rgp-proxymanagedREGPASS00000000; P_REGT=rgt-proxymanagedREGTOK00000000
P_SLOW=kcw-proxymanagedKCSLOW000000000
pass=0; fail=0; n=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $(printf '%s' "$2" | head -c 400)"; return 0; }
# pcurl: a client request through the proxy; the status in $CODE, the
# headers and body in $OUT ($n names them; body reads the last).
CODE=
pcurl(){ n=$((n+1)); CODE=$(curl -sS -m 40 --proxy http://127.0.0.1:3128 --cacert "$B" -D "$OUT/$n.hdr" -o "$OUT/$n.body" -w '%{http_code}' "$@" 2>"$OUT/$n.err"); }
body(){ cat "$OUT/$n.body"; }
# direct: the harness itself, straight to a server.
direct(){ curl -sS -m 40 --cacert "$CA" "$@"; }
kc_login(){ direct -d grant_type=password -d client_id=agent-app -d client_secret=$KC_SECRET \
  -d username=alice -d password=alice-rig-pass -d scope=openid "$KC/token" | jq -r .refresh_token; }
kc_refresh(){ direct -o "$W/refresh.out" -w '%{http_code}' -d grant_type=refresh_token -d client_id=agent-app \
  -d client_secret=$KC_SECRET -d "refresh_token=$1" "$KC/token"; }
stored(){ cat "$S/$1"; }
PID=
start_proxy(){
  "$W/secret-proxy" -state "$W/state" -config "$W/config.json" serve -log "$W/proxy.log" & PID=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null http://127.0.0.1:3128/ && return 0; sleep 0.1; done
  bad "proxy start" "$(tail -5 "$W/proxy.log")"; exit 1
}
stop_proxy(){ [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null; PID=; }
kill9_proxy(){ [ -n "$PID" ] && kill -9 "$PID" 2>/dev/null && wait "$PID" 2>/dev/null; PID=; }
wait_up(){ for _ in $(seq 1 180); do direct -o /dev/null "$1" 2>/dev/null && return 0; sleep 1; done; return 1; }

echo "== build and servers"
(cd /src && go build -o "$W/secret-proxy" ./cmd/secret-proxy) || { bad "build"; exit 1; }
(cd /src/deploy/token-rig/slowrelay && go build -o "$W/slowrelay" .) || { bad "build slowrelay"; exit 1; }
for u in "https://$KCH/realms/rig/.well-known/openid-configuration" "$HY/health/ready" "https://$AUTH/" "https://$REG/v2/"; do
  wait_up "$u" || { bad "server up: $u"; exit 1; }
done
ok "Keycloak, Hydra, docker_auth and the registry answer over TLS"

echo "== control: Keycloak really rotates (no proxy)"
rt=$(kc_login); c1=$(kc_refresh "$rt"); next=$(jq -r .refresh_token "$W/refresh.out"); c2=$(kc_refresh "$rt"); c3=$(kc_refresh "$next")
[ "$c1/$c2" = 200/400 ] && ok "a refresh token works once; sent again it is refused ($c1, then $c2)" || bad "Keycloak rotation control" "$c1/$c2"
echo "        after that reuse, the rotated token answers $c3 (400: the reuse ended the login)"
rt=$(kc_login); (kc_refresh "$rt" >"$W/c1") & (kc_refresh "$rt" >"$W/c2") & wait
echo "        two parallel refreshes with one token, no proxy: $(cat "$W/c1") and $(cat "$W/c2")"

echo "== seed"
# The slow token endpoint: Keycloak behind a relay that holds each token
# answer back for $W/slow.delay seconds (kcslow.rig.test is this runner).
# Started after the control's bare wait, which would wait for it too.
echo 0 >"$W/slow.delay"
"$W/slowrelay" -listen 127.0.0.1:8443 -cert "$W/certs/kcslow.crt" -key "$W/certs/kcslow.key" -ca "$CA" \
  -to "https://$KCH" -delay-file "$W/slow.delay" 2>"$W/slowrelay.log" &
up=; for _ in $(seq 1 50); do curl -s -o /dev/null --cacert "$CA" "https://kcslow.rig.test:8443/" && up=1 && break; sleep 0.1; done
[ -n "$up" ] || { bad "slowrelay up" "$(cat "$W/slowrelay.log")"; exit 1; }
# holding: wait until the relay holds one more token answer than before.
held(){ grep -c "holding a token answer" "$W/slowrelay.log"; }
holding(){ for _ in $(seq 1 100); do [ "$(held)" -gt "$1" ] && return 0; sleep 0.1; done; return 1; }
slow_seed(){ printf '{"client_id":"agent-app","client_secret":"%s","refresh_token":"%s"}' "$KC_SECRET" "$(kc_login)" >"$S/KC_SLOW"; }
slow_rt(){ jq -r .refresh_token "$S/KC_SLOW"; }
slow_seed
printf '{"client_id":"agent-app","client_secret":"%s","refresh_token":"%s"}' "$KC_SECRET" "$(kc_login)" >"$S/KC_USER"
printf '{"client_id":"agent-app","client_secret":"%s"}' "$KC_SECRET" >"$S/KC_SVC"
kc_login >"$S/KC_RT"; printf '%s' "$KC_SECRET" >"$S/KC_CS"
printf '%s' "$REG_PASSWORD" >"$S/REG_PASS"
chmod 600 "$S"/*
# Hydra: a client allowed the JWT-bearer grant, and a trusted issuer whose
# key signs the assertions (a Google-style service-account key).
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/sa.pem" 2>/dev/null
nhex=$(openssl rsa -in "$W/sa.pem" -noout -modulus | cut -d= -f2)
n64=$(perl -e 'print pack("H*", $ARGV[0])' "$nhex" | base64 -w0 | tr '+/' '-_' | tr -d '=')
direct -o /dev/null -X POST "$HYA/admin/clients" -H 'Content-Type: application/json' -d '{"client_id":"sa-client","client_secret":"rig-sa-client-secret-77","grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],"scope":"openid cloud","token_endpoint_auth_method":"client_secret_post"}'
code=$(direct -o "$W/trust.out" -w '%{http_code}' -X POST "$HYA/admin/trust/grants/jwt-bearer/issuers" -H 'Content-Type: application/json' \
  -d "{\"issuer\":\"sa@rig.iam.example\",\"subject\":\"svc-1\",\"scope\":[\"openid\",\"cloud\"],\"expires_at\":\"2030-01-01T00:00:00Z\",\"jwk\":{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"rig-sa-1\",\"e\":\"AQAB\",\"n\":\"$n64\"}}")
[ "$code" = 201 ] || bad "Hydra trust issuer" "$code $(cat "$W/trust.out")"
jq -cn --rawfile k "$W/sa.pem" '{type:"service_account",client_email:"sa@rig.iam.example",private_key_id:"rig-sa-1",private_key:$k,client_id:"sa-client",client_secret:"rig-sa-client-secret-77"}' >"$S/HY_SA"

TOKEN_KC="$KC/token"
cat >"$W/config.json" <<EOF
{"listen": "127.0.0.1:3128", "store": "dir:$S", "extra_roots": ["$CA"],
 "secrets": [
  {"name": "KC_USER", "placeholder": "$P_USER", "hosts": ["$KCH"], "headers": ["Authorization"],
   "scope": ["/realms/rig/protocol/openid-connect/userinfo"],
   "oauth": {"token_url": "$TOKEN_KC", "grant": "refresh_token"}},
  {"name": "KC_SLOW", "placeholder": "$P_SLOW", "hosts": ["$KCH"], "headers": ["Authorization"],
   "scope": ["/realms/rig/protocol/openid-connect/userinfo"],
   "oauth": {"token_url": "https://kcslow.rig.test:8443/realms/rig/protocol/openid-connect/token", "grant": "refresh_token"}},
  {"name": "KC_SVC", "placeholder": "$P_SVC", "hosts": ["$KCH"], "headers": ["Authorization"],
   "scope": ["/realms/rig/protocol/openid-connect/userinfo"],
   "oauth": {"token_url": "$TOKEN_KC", "grant": "client_credentials", "scope": "openid"}},
  {"name": "KC_RT", "placeholder": "$P_RT", "hosts": ["$KCH"], "form": ["refresh_token"],
   "scope": ["/realms/rig/protocol/openid-connect/token"], "rotate": ["/refresh_token"]},
  {"name": "KC_CS", "placeholder": "$P_CS", "hosts": ["$KCH"], "form": ["client_secret"],
   "scope": ["/realms/rig/protocol/openid-connect/token"]},
  {"name": "KC_AT", "placeholder": "$P_AT", "hosts": ["$KCH"], "headers": ["Authorization"],
   "scope": ["/realms/rig/protocol/openid-connect/userinfo"],
   "issued_by": {"url": "$TOKEN_KC", "json": ["/access_token", "/id_token"]}},
  {"name": "HY_SA", "placeholder": "$P_SA", "hosts": ["hydra.rig.test:4444"], "headers": ["Authorization"],
   "scope": ["/userinfo"],
   "oauth": {"token_url": "$HY/oauth2/token", "grant": "jwt_bearer", "scope": "openid cloud", "subject": "svc-1",
             "params": {"scope": "openid cloud"}}},
  {"name": "REG_PASS", "placeholder": "$P_REG", "hosts": ["$AUTH"], "headers": ["Authorization"], "scope": ["/auth"]},
  {"name": "REG_TOKEN", "placeholder": "$P_REGT", "hosts": ["$REG"], "headers": ["Authorization"],
   "issued_by": {"url": "https://$AUTH/auth", "json": ["/token", "/access_token"]}}
 ]}
EOF
start_proxy

echo "== oauth refresh_token: the proxy renews, rotates and stores (Keycloak)"
rt0=$(jq -r .refresh_token "$S/KC_USER")
pcurl -H "Authorization: Bearer $P_USER" "$KC/userinfo"; c=$CODE
[ "$c" = 200 ] && body | grep -q '"preferred_username":"alice"' && ok "userinfo with the fixed placeholder: alice" || bad "managed userinfo" "$c $(body) $(tail -3 "$W/proxy.log")"
rt1=$(jq -r .refresh_token "$S/KC_USER")
[ "$rt1" != "$rt0" ] && ok "the rotated refresh token is in the store" || bad "store not rotated"
# Each restart drops the held access token: the next request renews (and
# Keycloak rotates) with what the store holds.
codes=""; for _ in 1 2 3 4 5; do stop_proxy; start_proxy; pcurl -H "Authorization: Bearer $P_USER" "$KC/userinfo"; codes="$codes $CODE"; done
[ "$codes" = " 200 200 200 200 200" ] && ok "5 restarts, each renewing with the last rotated token it stored" || bad "renewals across restarts" "$codes"
stop_proxy; start_proxy
renewals(){ grep -c '"rotated value stored","secret":"KC_USER"' "$W/proxy.log"; }
before=$(renewals)
# (wait names its jobs: a bare wait would wait for the proxy too)
jobs=(); for i in $(seq 1 10); do (n=$((1000+i)); pcurl -H "Authorization: Bearer $P_USER" "$KC/userinfo"; echo "$CODE" >"$W/par.$i") & jobs+=($!); done; wait "${jobs[@]}"
codes=$(cat "$W"/par.* | sort | uniq -c | tr -s ' ')
[ "$codes" = " 10 200" ] && [ $(($(renewals) - before)) = 1 ] && ok "10 parallel requests on a cold proxy: one renewal, all 200" || bad "parallel renewals" "$codes, $(($(renewals) - before)) renewals"
c=$(kc_refresh "$rt0"); [ "$c" = 400 ] && ok "the first refresh token is dead at Keycloak: the stored one was the login" || bad "old refresh token answers $c"
# That replay ended the login (above): sign in again for the crash test.
stop_proxy
printf '{"client_id":"agent-app","client_secret":"%s","refresh_token":"%s"}' "$KC_SECRET" "$(kc_login)" >"$S/KC_USER"
start_proxy

echo "== a stop while a renewal is in flight (12 times each)"
reseed(){ printf '{"client_id":"agent-app","client_secret":"%s","refresh_token":"%s"}' "$KC_SECRET" "$(kc_login)" >"$S/KC_USER"; }
# A fresh proxy holds no access token, so its first request renews (and
# Keycloak rotates); the signal lands 0-50 ms into that renewal.
midrenewal(){ # SIGNAL: sets lost and torn
  lost=0; torn=0
  for i in $(seq 1 12); do
    stop_proxy; start_proxy
    ( n=$((3000+i)); pcurl -H "Authorization: Bearer $P_USER" "$KC/userinfo" ) & J=$!
    sleep "0.0$((RANDOM % 6))"
    kill -"$1" "$PID"; wait "$PID" 2>/dev/null; PID=; wait "$J" 2>/dev/null
    jq -e '.refresh_token | length > 0' "$S/KC_USER" >/dev/null || torn=$((torn+1))
    start_proxy; pcurl -H "Authorization: Bearer $P_USER" "$KC/userinfo"
    if [ "$CODE" != 200 ]; then lost=$((lost+1)); stop_proxy; reseed; start_proxy; fi
  done
}
midrenewal TERM
[ "$lost/$torn" = 0/0 ] && ok "SIGTERM mid-renewal: the stop waits, the rotated token is stored, no login lost" || bad "SIGTERM mid-renewal: $lost logins lost, $torn torn stores"
midrenewal KILL
[ "$torn" = 0 ] && ok "kill -9 mid-renewal: the store is never torn (12 kills)" || bad "kill -9 left $torn torn stores"
echo "        kill -9 mid-renewal lost $lost of 12 logins: Keycloak had rotated, the answer died with the proxy (the window no write can close)"

echo "== stops that wait, flush and give up (a slow token endpoint, Keycloak has rotated)"
RC=
term_wait(){ kill -TERM "$PID"; wait "$PID"; RC=$?; PID=; }
logfrom(){ wc -l <"$W/proxy.log" | awk '{print $1+1}'; }
since(){ tail -n +"$1" "$W/proxy.log"; }
lineof(){ since "$1" | grep -n -m1 -- "$2" | cut -d: -f1; }
slowcall(){ pcurl -H "Authorization: Bearer $P_SLOW" "$KC/userinfo"; }
# 1. SIGTERM once the relay holds an answer it gives 25 s later (past
# launchd's default stop, under tokenTimeout): the stop waits for it,
# stores the rotated token, then exits 0. (The client's tunnel closes
# at the stop; the renewal runs on without it.)
stop_proxy; slow_seed; before=$(slow_rt); echo 25 >"$W/slow.delay"
start_proxy; L=$(logfrom); h=$(held)
( n=4000; slowcall; echo "$CODE" >"$W/slow.code" ) & J=$!
holding "$h" || bad "the relay never held the renewal's answer"
t0=$(date +%s); term_wait; t=$(( $(date +%s) - t0 )); wait "$J"
echo 0 >"$W/slow.delay"
if [ "$RC" = 0 ] && [ "$t" -ge 22 ] && [ "$(slow_rt)" != "$before" ] &&
   since "$L" | grep -q '"stopping: waiting for requests in flight"' && since "$L" | grep -q '"rotated value stored","secret":"KC_SLOW"'; then
  ok "SIGTERM while Keycloak's answer is held 25 s: the stop waited ${t}s for it, the rotated token is stored, exit 0"
else bad "a stop during a slow renewal" "exit $RC after ${t}s, client $(cat "$W/slow.code"), $(since "$L" | grep -c KC_SLOW) KC_SLOW log lines"; fi
start_proxy; slowcall
[ "$CODE" = 200 ] && ok "the token that stop stored is the live login" || bad "the stored token after the stop" "$CODE"
[ "$(kc_refresh "$before")" = 400 ] && ok "and Keycloak had rotated away the one sent (the answer was the only copy)" || bad "Keycloak didn't rotate"
# That replay ended the login.
stop_proxy; slow_seed
# 2. The store refuses the rotated token (kept in memory, the request
# still served); it takes writes again; a stop inside the 15 s retry
# interval writes it in Close's last flush.
before=$(slow_rt); start_proxy; L=$(logfrom); chmod 500 "$S"
slowcall; c=$CODE; sleep 0.5
nolog=$(since "$L" | grep -c '"rotated value not stored yet; kept in memory and retried.*"secret":"KC_SLOW"')
unchanged=$([ "$(slow_rt)" = "$before" ] && echo yes)
chmod 700 "$S"; term_wait
s1=$(lineof "$L" '"stopping: waiting'); s2=$(lineof "$L" '"rotated value stored","secret":"KC_SLOW"')
if [ "$c" = 200 ] && [ "$nolog" -ge 1 ] && [ "$unchanged" = yes ] && [ "$RC" = 0 ] && [ "$(slow_rt)" != "$before" ] &&
   [ -n "$s1" ] && [ -n "$s2" ] && [ "$s2" -gt "$s1" ]; then
  ok "a rotated token the store refused, then took at the stop: Close's last flush stored it, exit 0"
else bad "Close's last flush" "client $c, $nolog unstored lines, store unchanged '$unchanged', exit $RC, stop at line '$s1', stored at '$s2'"; fi
start_proxy; slowcall
[ "$CODE" = 200 ] && ok "the flushed token is the live login" || bad "the flushed token" "$CODE"
# 3. The store refuses it through the stop: exit 1, and the log names
# the login lost (Keycloak has rotated; the store holds the dead token).
stop_proxy; before=$(slow_rt); echo 3 >"$W/slow.delay"
start_proxy; L=$(logfrom); chmod 500 "$S"; h=$(held)
( n=4100; slowcall ) & J=$!
holding "$h" || bad "the relay never held the renewal's answer"
term_wait; wait "$J"; chmod 700 "$S"; echo 0 >"$W/slow.delay"
if [ "$RC" = 1 ] && [ "$(slow_rt)" = "$before" ] &&
   since "$L" | grep -q '"rotated values the store didn.t take: these logins are lost.*"secrets":"KC_SLOW"'; then
  ok "a rotation the store never took: exit 1, the log names KC_SLOW's login as lost"
else bad "exit 1 on a lost rotation" "exit $RC, store changed: $([ "$(slow_rt)" != "$before" ] && echo yes)"; fi
start_proxy; slowcall
[ "$CODE" = 503 ] && body | grep -q "KC_SLOW: token endpoint answered 400 (invalid_grant)" &&
  ok "and it is lost: Keycloak refuses the stored token (invalid_grant), as the log said" || bad "the lost login" "$CODE $(body | head -c 200)"
stop_proxy; slow_seed; start_proxy
echo "== oauth client_credentials (Azure-shaped, Keycloak)"
pcurl -H "Authorization: Bearer $P_SVC" "$KC/userinfo"; c=$CODE
[ "$c" = 200 ] && body | grep -q service-account-agent-app && ok "service-account userinfo with the fixed placeholder" || bad "client_credentials" "$c $(body)"

echo "== oauth jwt_bearer (a service-account key, RFC 7523, Ory Hydra)"
pcurl -H "Authorization: Bearer $P_SA" "$HY/userinfo"; c=$CODE
[ "$c" = 200 ] && body | grep -q '"aud":\["sa-client"\]' && ok "the proxy signed the assertion, Hydra issued a token, userinfo took it" || bad "jwt_bearer" "$c $(body) $(grep -h HY_SA "$W/proxy.log" | tail -1)"

echo "== client-driven refresh: rotate + issued_by (Keycloak)"
rtk=$(stored KC_RT)
pcurl -d grant_type=refresh_token -d client_id=agent-app -d "client_secret=$P_CS" -d "refresh_token=$P_RT" "$KC/token"; c=$CODE
at=$(body | jq -r .access_token); idt=$(body | jq -r .id_token)
[ "$c" = 200 ] && [ "$(body | jq -r .refresh_token)" = "$P_RT" ] && ok "the response carries the refresh token's placeholder" || bad "client-driven refresh" "$c $(body | head -c 300)"
case "$at/$idt" in minted-proxymanagedKC-AT-*/minted-proxymanagedKC-AT-*) ok "access_token and id_token minted";; *) bad "minted" "$at $idt";; esac
[ "$(stored KC_RT)" != "$rtk" ] && ok "the rotated value is stored" || bad "client-driven rotation not stored"
pcurl -H "Authorization: Bearer $at" "$KC/userinfo"; c=$CODE
[ "$c" = 200 ] && ok "the minted access token works at userinfo" || bad "minted access token" "$c"
jobs=(); for i in $(seq 1 8); do (n=$((2000+i)); pcurl -d grant_type=refresh_token -d client_id=agent-app -d "client_secret=$P_CS" -d "refresh_token=$P_RT" "$KC/token"; echo "$CODE" >"$W/cpar.$i") & jobs+=($!); done; wait "${jobs[@]}"
codes=$(cat "$W"/cpar.* | sort | uniq -c | tr -s ' ')
[ "$codes" = " 8 200" ] && ok "8 parallel client refreshes with one placeholder: all 200 (serialized)" || bad "parallel client refreshes" "$codes"
[ "$(kc_refresh "$(stored KC_RT)")" = 200 ] && jq -r .refresh_token "$W/refresh.out" >"$S/KC_RT" && ok "after them the stored refresh token is the live one" || bad "stored client refresh token is dead"
pcurl -d grant_type=client_credentials -d client_id=agent-app -d "client_secret=$P_CS" -d scope=openid "$KC/token"; c=$CODE
cat=$(body | jq -r .access_token)
pcurl -H "Authorization: Bearer $cat" "$KC/userinfo"; c2=$CODE
[ "$c/$c2" = 200/200 ] && ok "client-driven client_credentials: minted token works" || bad "client-driven client_credentials" "$c/$c2"

echo "== restart: minted placeholders are gone, the upstream says 401"
stop_proxy; start_proxy
pcurl -H "Authorization: Bearer $at" "$KC/userinfo"; c=$CODE
[ "$c" = 401 ] && ! grep -q "secret-proxy" "$OUT/$n.body" && ok "a forgotten minted placeholder gets Keycloak's 401, not a proxy refusal" || bad "forgotten minted placeholder" "$c $(body)"

echo "== registry token dance (crane, docker_auth, registry:2)"
export HTTPS_PROXY=http://127.0.0.1:3128 SSL_CERT_FILE=$B DOCKER_CONFIG=$W/docker
crane auth login "$REG" -u bob -p "$P_REG" >"$OUT/crane-login" 2>&1 && ok "crane auth login (stores the placeholder)" || bad "crane login" "$(cat "$OUT/crane-login")"
head -c 4096 /dev/urandom >"$W/blob"; tar -C "$W" -cf "$W/layer.tar" blob
crane append -f "$W/layer.tar" -t "$REG/rig/hello:1" >"$OUT/crane-push" 2>&1 && ok "crane push through the token dance" || bad "crane push" "$(cat "$OUT/crane-push")"
crane manifest "$REG/rig/hello:1" >"$OUT/crane-manifest" 2>&1 && ok "crane manifest" || bad "crane manifest" "$(cat "$OUT/crane-manifest")"
crane pull "$REG/rig/hello:1" "$W/pulled.tar" >"$OUT/crane-pull" 2>&1 && ok "crane pull" || bad "crane pull" "$(cat "$OUT/crane-pull")"
crane catalog "$REG" >"$OUT/crane-catalog" 2>&1 && grep -q rig/hello "$OUT/crane-catalog" && ok "crane catalog" || bad "crane catalog" "$(cat "$OUT/crane-catalog")"
# Token responses through the proxy, for the leak scan: crane's own view
# of one (it decodes and prints the token it got), and one raw, every
# field and header as the proxy sent it.
crane auth token --push "$REG/rig/hello" >"$OUT/crane-token" 2>&1 && grep -q "minted-proxymanagedREG-TOKEN-" "$OUT/crane-token" &&
  ok "crane auth token: the token crane got is a minted placeholder" || bad "crane auth token" "$(cat "$OUT/crane-token")"
pcurl -u "bob:$P_REG" "https://$AUTH/auth?service=rig-registry&scope=repository:rig/hello:pull,push"
[ "$CODE" = 200 ] && body | jq -r .token | grep -q '^minted-proxymanagedREG-TOKEN-' &&
  ok "the raw token response through the proxy carries minted placeholders" || bad "raw token response" "$CODE $(body | head -c 200)"
unset HTTPS_PROXY SSL_CERT_FILE
grep -q "$P_REG" <(base64 -d <<<"$(jq -r ".auths[\"$REG\"].auth" "$W/docker/config.json")") && ok "docker config holds the placeholder password" || bad "docker config"
grep -c '"inject"' "$W/proxy.log" | grep -qv '^0$' && grep -q '"secret":"REG_TOKEN"' "$W/proxy.log" && ok "the proxy swapped minted registry tokens (REG_TOKEN in its log)" || bad "no REG_TOKEN swap logged"

echo "== nothing real reached a client or a log"
stop_proxy
# Control: the scan's pattern catches a real registry token (the harness
# asks docker_auth itself), so a clean scan means none reached a client.
direct -u "bob:$REG_PASSWORD" "https://$AUTH/auth?service=rig-registry&scope=repository:rig/hello:pull" | grep -qE 'eyJ[A-Za-z0-9_-]{8,}' &&
  ok "control: the scan's pattern matches a real registry token" || bad "the leak scan's pattern misses a real registry token"
leaks=$(grep -lE 'eyJ[A-Za-z0-9_-]{8,}|ory_(at|rt)_' "$OUT"/* "$W/docker/config.json" 2>/dev/null)
[ -z "$leaks" ] && ok "no JWT or Hydra token in anything a client received ($(ls "$OUT" | wc -l) files)" || bad "real tokens reached a client" "$leaks"
for v in "$KC_SECRET" "$REG_PASSWORD" rig-sa-client-secret-77 "$(stored KC_RT)" "$(jq -r .refresh_token "$S/KC_USER")" "$(slow_rt)"; do
  if grep -qF -- "$v" "$W/proxy.log" "$W"/state/access*.log* 2>/dev/null || grep -rqF -- "$v" "$OUT"; then bad "a stored value leaked to a log or a client"; fi
done
grep -qE 'eyJ[A-Za-z0-9_-]{8,}' "$W/proxy.log" "$W"/state/access*.log* 2>/dev/null && bad "a token in the proxy's logs" || ok "no token or stored value in the proxy's logs"

echo
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
