#!/bin/bash
# SigV4 end to end in Docker (Docker Desktop on a Mac, or Linux): MinIO
# serves S3 over TLS; the proxy, built from this checkout, runs in a Linux
# container (where TCP_USER_TIMEOUT counts: the strict case of the 20 s
# upstream cut); real clients sign with placeholders only: aws-cli v2,
# boto3, rclone, aws-sdk-js v3, and minio-go's chunk signer. MinIO checks
# every signature, chunk signatures and trailers included.
#
#   deploy/sigv4-rig/rig.sh [keep]     # keep: leave containers and files
#   N=sp-sigv4-mine deploy/sigv4-rig/rig.sh   # its own names, beside another run
#
# Needs network for images (and pip/npm/go modules on the first run).
# The real credentials are random per run and never printed; the last
# step sweeps every log and client output for them.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
KEEP=${1:-}
N=${N:-sp-sigv4}
MINIO_IMG=${MINIO_IMG:-cgr.dev/chainguard/minio:latest}
AWSCLI_IMG=${AWSCLI_IMG:-amazon/aws-cli:latest}
PY_IMG=${PY_IMG:-python:3.13-slim}
RCLONE_IMG=${RCLONE_IMG:-rclone/rclone:latest}
NODE_IMG=${NODE_IMG:-node:24-slim}
GO_IMG=golang:$(awk '/^go /{print $2}' "$REPO/go.mod")
STALL=${STALL:-25}
W=$(mktemp -d "${TMPDIR:-/tmp}/sp-sigv4.XXXXXX"); chmod 755 "$W"
# pip, npm and Go caches: named volumes (secret-proxy-rigcache-*), not host folders,
# since Docker Desktop holds a host file handle per file a bind mount serves.
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $(echo "$2" | tail -c 600)"; return 0; }
# expect NAME WANT-SUBSTRING OUTPUT
# (every client's output lands in out/clients.log, which the sweep reads)
expect(){ printf '%s\n' "$3" >> "$W/out/clients.log"; case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $3";; esac; }
# refused NAME REASON OUTPUT: a 403 the proxy gave, for REASON (its log says)
refused(){ printf '%s\n' "$3" >> "$W/out/clients.log"
  case "$3" in *403*|*"secret-proxy: refused"*) ;; *) bad "$1" "no 403: $3"; return;; esac
  local f n; f="$W/seen.$(printf %s "$2" | tr -cd 'a-z')"; n=$(docker logs $N-proxy 2>&1 | grep -c "$2")
  if [ "$n" -gt "$(cat "$f" 2>/dev/null || echo 0)" ]; then ok "$1"; else bad "$1" "the proxy logged no refusal for '$2': $3"; fi
  echo "$n" > "$f"; }
MODES=""
sum(){ if command -v sha256sum >/dev/null; then sha256sum | cut -c1-64; else shasum -a 256 | cut -c1-64; fi; }
cleanup(){
  docker rm -f $N-minio $N-proxy >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1
  if [ -z "$KEEP" ]; then rm -rf "$W"; else echo "kept: $W (docker rm -f $N-minio $N-proxy; docker network rm $N)"; fi
}
trap cleanup EXIT
rnd(){ head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "$1"; }

# Real credentials (MinIO's root user) and the placeholders clients get.
KID=RIGREAL$(rnd 13); SEC="rig/REAL+$(rnd 30)"
PK=AKIAproxymanagedRIG0001; PS=proxymanaged-rig-secret-00000000000
TPK=AKIAproxymanagedRIGTMP1; TPS=proxymanaged-rig-tmpsecret-0000000; TPT=proxymanaged-rig-tmptoken-00000000
EP=https://s3.rig:9000
mkdir -p "$W/certs/CAs" "$W/state" "$W/data" "$W/out" "$W/rig"
cp "$HERE"/boto3_test.py "$HERE"/sdkjs.mjs "$W/rig/"

echo "== build the proxy (linux/$(docker info -f '{{.Architecture}}'))"
arch=$(docker info -f '{{.Architecture}}'); case $arch in aarch64|arm64) arch=arm64;; *) arch=amd64;; esac
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/state/secret-proxy" ./cmd/secret-proxy) || exit 1
(cd "$HERE/chunkclient" && docker run --rm -v "$PWD:/src:ro" -v "$W/rig:/out" -v secret-proxy-rigcache-gomod:/go/pkg/mod -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-modcacherw "$GO_IMG" go build -o /out/chunkclient .) || exit 1

echo "== certificates, network, MinIO"
(cd "$W/certs" && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout ca.key -out CAs/rig-ca.pem -days 2 \
   -subj "/CN=sp-sigv4-rig" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null &&
 openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout private.key -out srv.csr -subj "/CN=s3.rig" 2>/dev/null &&
 printf "subjectAltName=DNS:s3.rig,DNS:*.s3.rig\nextendedKeyUsage=serverAuth\n" > srv.ext &&
 openssl x509 -req -sha256 -in srv.csr -CA CAs/rig-ca.pem -CAkey ca.key -CAcreateserial -out public.crt -days 2 -extfile srv.ext 2>/dev/null &&
 chmod 644 ./*.crt ./*.key CAs/*.pem) || { echo "openssl failed"; exit 1; }
cp "$W/certs/CAs/rig-ca.pem" "$W/state/rig-ca.pem"
docker network create $N >/dev/null || exit 1
docker run -d --name $N-minio --network $N --network-alias s3.rig --network-alias rigbkt.s3.rig \
  -e MINIO_ROOT_USER="$KID" -e MINIO_ROOT_PASSWORD="$SEC" -e MINIO_DOMAIN=s3.rig \
  --tmpfs /data:uid=65532,size=2g -v "$W/certs:/certs:ro" "$MINIO_IMG" server /data --address :9000 --certs-dir /certs >/dev/null || exit 1
# MinIO up before anything talks to it (one run found it gone: every check
# then failed on DNS, not on the proxy)
for _ in $(seq 60); do docker logs $N-minio 2>&1 | grep -q 'API:' && break; sleep 0.5; done
if [ "$(docker inspect -f '{{.State.Running}}' $N-minio 2>/dev/null)" != true ] || ! docker logs $N-minio 2>&1 | grep -q 'API:'; then
  echo "MinIO didn't start:"; docker logs $N-minio 2>&1 | grep -iv 'root' | tail -20; exit 1
fi

echo "== the proxy"
cat > "$W/state/config.json" <<EOF
{"listen": "0.0.0.0:3128", "store": "dir:/state/store", "extra_roots": ["/state/rig-ca.pem"], "no_proxy": [],
 "secrets": [
  {"name": "AWS_ACCESS_KEY_ID", "placeholder": "$PK", "hosts": ["s3.rig:9000", "*.s3.rig:9000"],
   "sigv4": {"secret_key": "AWS_SECRET_ACCESS_KEY"}},
  {"name": "AWS_SECRET_ACCESS_KEY", "placeholder": "$PS", "hosts": ["s3.rig:9000", "*.s3.rig:9000"]},
  {"name": "TMP_ACCESS_KEY_ID", "placeholder": "$TPK", "hosts": ["s3.rig:9000", "*.s3.rig:9000"],
   "sigv4": {"secret_key": "TMP_SECRET_ACCESS_KEY", "region": "us-east-1", "service": "s3"}},
  {"name": "TMP_SECRET_ACCESS_KEY", "placeholder": "$TPS", "hosts": ["s3.rig:9000", "*.s3.rig:9000"]},
  {"name": "TMP_SESSION_TOKEN", "placeholder": "$TPT", "hosts": ["s3.rig:9000", "*.s3.rig:9000"],
   "headers": ["X-Amz-Security-Token"], "query": ["X-Amz-Security-Token"]}
 ]}
EOF
U="$(id -u):$(id -g)"
sp(){ docker run --rm -i --user "$U" -v "$W/state:/state" "$GO_IMG" /state/secret-proxy -state /state "$@"; }
printf %s "$KID" | sp set AWS_ACCESS_KEY_ID >/dev/null && printf %s "$SEC" | sp set AWS_SECRET_ACCESS_KEY >/dev/null || exit 1
# assume_role: `add` writes the pair (the long-term key, MinIO's root
# here); the session policy denies one prefix, so a request that lands
# there proves the session signed, not the long-term key.
printf '%s\n%s\n' "$KID" "$SEC" | sp add -host 's3.rig:9000,*.s3.rig:9000' -sigv4 STS_SECRET_ACCESS_KEY -service s3 \
  -assume-role arn:aws:iam::000000000000:role/rig -sts https://s3.rig:9000/ STS_ACCESS_KEY_ID > "$W/out/add.log" 2>&1 || { cat "$W/out/add.log"; exit 1; }
python3 - "$W/state/config.json" <<'PY' || exit 1
import json, sys
c = json.load(open(sys.argv[1]))
for s in c["secrets"]:
    if s["name"] == "STS_ACCESS_KEY_ID":
        s["sigv4"]["assume_role"].update(duration_seconds=900, policy={"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:*"], "Resource": ["arn:aws:s3:::*"]},
            {"Effect": "Deny", "Action": ["s3:PutObject"], "Resource": ["arn:aws:s3:::rigbkt/denied/*"]}]})
json.dump(c, open(sys.argv[1], "w"), indent=1)
PY
SPK=$(python3 -c 'import json,sys;print({s["name"]:s.get("placeholder","") for s in json.load(open(sys.argv[1]))["secrets"]}["STS_ACCESS_KEY_ID"])' "$W/state/config.json")
SPS=$(python3 -c 'import json,sys;print({s["name"]:s.get("placeholder","") for s in json.load(open(sys.argv[1]))["secrets"]}["STS_SECRET_ACCESS_KEY"])' "$W/state/config.json")
docker run -d --name $N-proxy --network $N --network-alias proxy.rig --user "$U" -v "$W/state:/state" \
  "$GO_IMG" /state/secret-proxy -state /state serve >/dev/null || exit 1
for _ in $(seq 50); do [ -s "$W/state/bundle.pem" ] && break; sleep 0.2; done
sleep 1

# Every client: the placeholders, HTTPS_PROXY, the proxy's bundle; nothing real.
CENV=(--network "$N" -v "$W/state/bundle.pem:/bundle.pem:ro" -v "$W/data:/data" -v "$W/rig:/rig"
  -e HTTPS_PROXY=http://proxy.rig:3128 -e https_proxy=http://proxy.rig:3128 -e NO_PROXY= -e no_proxy=
  -e AWS_ACCESS_KEY_ID="$PK" -e AWS_SECRET_ACCESS_KEY="$PS" -e AWS_REGION=us-east-1 -e AWS_EC2_METADATA_DISABLED=true
  -e AWS_CA_BUNDLE=/bundle.pem -e SSL_CERT_FILE=/bundle.pem -e REQUESTS_CA_BUNDLE=/bundle.pem -e NODE_EXTRA_CA_CERTS=/bundle.pem
  -e ENDPOINT="$EP" -e BUCKET=rigbkt -e STALL="$STALL")
TMPENV=(-e AWS_ACCESS_KEY_ID="$TPK" -e AWS_SECRET_ACCESS_KEY="$TPS" -e AWS_SESSION_TOKEN="$TPT")
aws(){ docker run --rm "${CENV[@]}" -e AWS_CONFIG_FILE=/rig/awsconfig "$@"; }
cat > "$W/rig/awsconfig" <<EOF
[default]
s3 =
  max_bandwidth = 8MB/s
  multipart_chunksize = 16MB
EOF
for _ in $(seq 60); do
  out=$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 ls 2>&1) && break; sleep 1
done
echo "== versions: $(docker run --rm "$MINIO_IMG" --version | head -1) | $(docker run --rm "$AWSCLI_IMG" --version) | $(docker run --rm "$RCLONE_IMG" version | head -1)"

echo "== aws-cli v2"
expect "mb (path style)" "make_bucket: rigbkt" "$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 mb s3://rigbkt 2>&1)"
head -c 300 /dev/urandom > "$W/data/small"; head -c $((240<<20)) /dev/urandom > "$W/data/big"
expect "cp small" "upload:" "$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/cli/small 2>&1)"
t0=$(date +%s)
out=$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/big s3://rigbkt/cli/big --no-progress 2>&1); t=$(( $(date +%s) - t0 ))
expect "cp 240 MiB multipart at 8 MB/s ($t s, over the 20 s upstream timers)" "upload:" "$out"
[ "$t" -gt 25 ] && ok "the upload ran long enough to matter (${t}s)" || bad "upload too fast to test the timers (${t}s)"
out=$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 cp s3://rigbkt/cli/big /data/big.back --no-progress 2>&1)
[ "$(sum < "$W/data/big")" = "$(sum < "$W/data/big.back")" ] && ok "download matches" || bad "download differs" "$out"
expect "ls" "small" "$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/cli/ 2>&1)"
aws "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/cli/small2 --debug > "$W/out/awscli-debug.log" 2>&1
mode=$(grep -o "'X-Amz-Content-SHA256': b'[A-Z0-9a-z-]*" "$W/out/awscli-debug.log" | sort -u | sed "s/.*b'//" | tr '\n' ' ')
echo "        aws-cli x-amz-content-sha256 modes: $mode"; MODES="$MODES $mode"
url=$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 presign s3://rigbkt/cli/small --expires-in 300 2>&1)
case $url in *X-Amz-Credential=$PK*) ok "presign uses the placeholder";; *) bad "presign" "$url";; esac
got=$(docker run --rm "${CENV[@]}" --entrypoint curl "$AWSCLI_IMG" -sS --cacert /bundle.pem "$url" 2>&1 | sum)
[ "$got" = "$(sum < "$W/data/small")" ] && ok "presigned GET via curl" || bad "presigned GET via curl" "$got"
printf '[default]\ns3 =\n  addressing_style = virtual\n' > "$W/rig/awsconfig-virtual"
expect "virtual-hosted style (rigbkt.s3.rig)" "upload:" "$(docker run --rm "${CENV[@]}" -e AWS_CONFIG_FILE=/rig/awsconfig-virtual "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/cli/virtual 2>&1)"
out=$(docker run --rm "${CENV[@]}" -e AWS_SECRET_ACCESS_KEY=not-the-placeholder-000000 "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt 2>&1)
refused "signed with another secret: refused by the proxy" "doesn't verify" "$out"

echo "== STS through the proxy (a non-S3 API: no payload hash declared, the proxy hashes the body)"
sts=$(aws "$AWSCLI_IMG" --endpoint-url $EP sts assume-role --role-arn arn:xxx:xxx:xxx:xxxx --role-session-name rig --output text \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' 2>&1)
read -r TKID TSEC TTOK <<< "$sts"
if [ -n "${TTOK:-}" ]; then ok "assume-role"; else bad "assume-role" "$sts"; fi
printf %s "${TKID:-x}" | sp set TMP_ACCESS_KEY_ID >/dev/null; printf %s "${TSEC:-x}" | sp set TMP_SECRET_ACCESS_KEY >/dev/null
printf %s "${TTOK:-x}" | sp set TMP_SESSION_TOKEN >/dev/null
expect "session token: cp" "upload:" "$(aws "${TMPENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/tmp/small 2>&1)"
expect "session token: ls" "small" "$(aws "${TMPENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/tmp/ 2>&1)"
url=$(aws "${TMPENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 presign s3://rigbkt/tmp/small 2>&1)
got=$(docker run --rm "${CENV[@]}" --entrypoint curl "$AWSCLI_IMG" -sS --cacert /bundle.pem "$url" 2>&1 | sum)
[ "$got" = "$(sum < "$W/data/small")" ] && ok "session token: presigned GET (token in the query)" || bad "session token presigned" "$got"
expect "session token binding pins s3/us-east-1: sts refused" "binding signs only s3/us-east-1" \
  "$(aws "${TMPENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP sts get-caller-identity 2>&1)"

echo "== assume_role: the proxy gets and renews temporary credentials from MinIO's STS"
STSENV=(-e AWS_ACCESS_KEY_ID="$SPK" -e AWS_SECRET_ACCESS_KEY="$SPS")
renewals(){ docker logs $N-proxy 2>&1 | grep -c '"msg":"STS session renewed","secret":"STS_ACCESS_KEY_ID"'; }
storesum(){ cat "$W/state/store/STS_ACCESS_KEY_ID" "$W/state/store/STS_SECRET_ACCESS_KEY" | sum; }
store0=$(storesum)
case "$SPK$SPS" in *proxymanaged*proxymanaged*) ok "add -sigv4 -assume-role wrote both entries";; *) bad "add -sigv4" "$(cat "$W/out/add.log")";; esac
expect "sts: cp (header signature, token added)" "upload:" "$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/sts/small 2>&1)"
expect "sts: ls" "small" "$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/sts/ 2>&1)"
url=$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 presign s3://rigbkt/sts/small 2>&1)
got=$(docker run --rm "${CENV[@]}" --entrypoint curl "$AWSCLI_IMG" -sS --cacert /bundle.pem "$url" 2>&1 | sum)
[ "$got" = "$(sum < "$W/data/small")" ] && ok "sts: presigned GET (token added to the query)" || bad "sts presigned" "$got"
expect "sts: chunk-signed" "status 200" "$(docker run --rm "${CENV[@]}" "${STSENV[@]}" "$GO_IMG" /rig/chunkclient -mib 8 $EP/rigbkt/sts/chunk 2>&1)"
out=$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/denied/x 2>&1); printf '%s\n' "$out" >> "$W/out/clients.log"
case $out in *AccessDenied*) ok "sts: the session policy's denied prefix is refused by MinIO (the session signed)";; *) bad "sts: denied prefix" "$out";; esac
expect "the long-term key may write there (the discriminator holds)" "upload:" "$(aws "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/denied/x 2>&1)"
refused "sts: a client's own session token is refused" "adds the session token itself" \
  "$(aws "${STSENV[@]}" -e AWS_SESSION_TOKEN=client-token-0000000000 "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/sts/ 2>&1)"
[ "$(renewals)" = 1 ] && ok "one AssumeRole for all of the above" || bad "AssumeRole count $(renewals), want 1"
# A cold proxy: parallel requests share one AssumeRole.
docker restart $N-proxy >/dev/null; sleep 2; r0=$(renewals)
pids=(); for i in 1 2 3 4 5 6; do (aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/sts/ > "$W/sts.par.$i" 2>&1) & pids+=($!); done; wait "${pids[@]}"
cat "$W"/sts.par.* >> "$W/out/clients.log"
[ "$(grep -l small "$W"/sts.par.* | wc -l | tr -d ' ')" = 6 ] && [ $(( $(renewals) - r0 )) = 1 ] && ok "6 parallel cold requests: all served, one AssumeRole" || bad "parallel cold" "$(( $(renewals) - r0 )) renewals; $(cat "$W"/sts.par.* | tail -3)"
# A denial (the session policy's) keeps a session younger than 15 min: a
# dead-session error renews it (unit-tested; expiry below).
sleep 31; r0=$(renewals)
out=$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/denied/y 2>&1); printf '%s\n' "$out" >> "$W/out/clients.log"
expect "sts: after an AccessDenied the session still works" "upload:" "$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 cp /data/small s3://rigbkt/sts/after 2>&1)"
[ $(( $(renewals) - r0 )) = 0 ] && ok "no AssumeRole for a denial" || bad "a denial renewed the session: $(( $(renewals) - r0 ))"
if [ -n "${STS_EXPIRY:-}" ]; then
  # duration_seconds 900: renewed 60 s before the end. Slow: opt in.
  echo "        waiting 14.5 min for the session to come due"; sleep 870; r0=$(renewals)
  expect "sts: past the renewal point, a request works" "small" "$(aws "${STSENV[@]}" "$AWSCLI_IMG" --endpoint-url $EP s3 ls s3://rigbkt/sts/ 2>&1)"
  [ $(( $(renewals) - r0 )) = 1 ] && ok "renewed on its own when due (no error first)" || bad "renewal when due: $(( $(renewals) - r0 ))"
fi
[ "$(storesum)" = "$store0" ] && ok "the store's long-term pair is unchanged" || bad "the store changed"

echo "== check: a HEAD on the bucket, signed with the placeholders"
# BAD_*: the real key id with a wrong secret, for the failing case.
python3 - "$W/state/config.json" <<'PY' || exit 1
import json, sys
c = json.load(open(sys.argv[1]))
hosts = ["s3.rig:9000", "*.s3.rig:9000"]
c["secrets"] += [
    {"name": "BAD_ACCESS_KEY_ID", "placeholder": "AKIAproxymanagedRIGBAD1", "hosts": hosts, "sigv4": {"secret_key": "BAD_SECRET_ACCESS_KEY"}},
    {"name": "BAD_SECRET_ACCESS_KEY", "placeholder": "proxymanaged-rig-badsecret-0000000", "hosts": hosts}]
for s in c["secrets"]:
    if s["name"] in ("AWS_ACCESS_KEY_ID", "TMP_ACCESS_KEY_ID", "STS_ACCESS_KEY_ID", "BAD_ACCESS_KEY_ID"):
        s.update(check_url="https://s3.rig:9000/rigbkt", check_method="HEAD")
json.dump(c, open(sys.argv[1], "w"), indent=1)
PY
printf %s "$KID" | sp set BAD_ACCESS_KEY_ID >/dev/null && printf %s "wrong/secret+$(rnd 20)" | sp set BAD_SECRET_ACCESS_KEY >/dev/null || bad "set BAD_*"
sleep 3 # the proxy reloads the config within 2 s
spcheck(){ docker exec $N-proxy /state/secret-proxy -state /state check "$1" 2>&1; }
expect "check AWS_ACCESS_KEY_ID: 200, swapped" "AWS_ACCESS_KEY_ID: 200 OK, the proxy swapped" "$(spcheck AWS_ACCESS_KEY_ID)"
out=$(spcheck AWS_SECRET_ACCESS_KEY)
expect "check AWS_SECRET_ACCESS_KEY: checks its pair" "signs for AWS_ACCESS_KEY_ID: checking the pair" "$out"
expect "check AWS_SECRET_ACCESS_KEY: 200, swapped" "AWS_ACCESS_KEY_ID: 200 OK, the proxy swapped" "$out"
expect "check TMP_ACCESS_KEY_ID: the session token's placeholder goes too" "TMP_ACCESS_KEY_ID: 200 OK, the proxy swapped" "$(spcheck TMP_ACCESS_KEY_ID)"
expect "check STS_ACCESS_KEY_ID: signed with the proxy's STS session" "STS_ACCESS_KEY_ID: 200 OK, the proxy swapped" "$(spcheck STS_ACCESS_KEY_ID)"
out=$(spcheck BAD_ACCESS_KEY_ID)
expect "check with a wrong stored secret: 403 from MinIO" "BAD_ACCESS_KEY_ID: 403 Forbidden, the proxy swapped" "$out"
expect "check with a wrong stored secret: names both halves to set" "set BAD_SECRET_ACCESS_KEY" "$out"

echo "== boto3"
docker run --rm -v secret-proxy-rigcache-pip:/root/.cache/pip "$PY_IMG" true
out=$(docker run --rm "${CENV[@]}" -v secret-proxy-rigcache-pip:/root/.cache/pip "$PY_IMG" sh -c \
  'env -u HTTPS_PROXY -u https_proxy pip install -q --root-user-action=ignore boto3 >/dev/null 2>&1; python -c "import boto3;print(\"     boto3\",boto3.__version__)"; python /rig/boto3_test.py' 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
echo "$out" | grep -v '^\(ok\|FAIL\)'
MODES="$MODES $(echo "$out" | grep -o "modes: .*" | tr -d "[]',")"
while read -r line; do case $line in ok*) ok "${line#ok   }";; FAIL*) bad "${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"
echo "$out" | grep -q '^ok' || bad "boto3 ran nothing" "$out"
out=$(docker run --rm "${CENV[@]}" "${TMPENV[@]}" -v secret-proxy-rigcache-pip:/root/.cache/pip "$PY_IMG" sh -c \
  'env -u HTTPS_PROXY -u https_proxy pip install -q --root-user-action=ignore boto3 >/dev/null 2>&1; python /rig/boto3_test.py "presigned PUT and GET" "nasty key"' 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
while read -r line; do case $line in ok*) ok "session token: ${line#ok   }";; FAIL*) bad "session token: ${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"

echo "== rclone"
head -c $((96<<20)) /dev/urandom > "$W/data/rc"
RC=(-e RCLONE_CONFIG_RIG_TYPE=s3 -e RCLONE_CONFIG_RIG_PROVIDER=Minio -e RCLONE_CONFIG_RIG_ENDPOINT="$EP" -e RCLONE_CONFIG_RIG_REGION=us-east-1
    -e RCLONE_CONFIG_RIG_ACCESS_KEY_ID="$PK" -e RCLONE_CONFIG_RIG_SECRET_ACCESS_KEY="$PS")
out=$(docker run --rm "${CENV[@]}" "${RC[@]}" "$RCLONE_IMG" copyto /data/rc rig:rigbkt/rclone/rc --s3-chunk-size 16M --s3-upload-cutoff 16M -vv --dump headers 2>&1)
echo "$out" > "$W/out/rclone.log"
case $out in *"Copied (new)"*) ok "copyto 96 MiB multipart";; *) bad "rclone copyto" "$(echo "$out" | grep -i error | head -3)";; esac
mode=$(echo "$out" | grep -io 'x-amz-content-sha256: [A-Za-z0-9-]*' | awk '{print $2}' | sed 's/^[0-9a-f]\{64\}$/<hex>/' | sort -u | tr '\n' ' ')
echo "        rclone x-amz-content-sha256 modes: $mode"; MODES="$MODES $mode"
got=$(docker run --rm "${CENV[@]}" "${RC[@]}" --entrypoint sh "$RCLONE_IMG" -c 'rclone cat rig:rigbkt/rclone/rc 2>/dev/null | sha256sum' 2>&1 | cut -c1-64)
[ "$got" = "$(sum < "$W/data/rc")" ] && ok "cat matches" || bad "rclone cat" "$got"
expect "lsl" "rc" "$(docker run --rm "${CENV[@]}" "${RC[@]}" "$RCLONE_IMG" lsl rig:rigbkt/rclone 2>&1)"

echo "== aws-sdk-js v3"
docker run --rm -v "$W/rig:/rig" -v secret-proxy-rigcache-npm:/root/.npm -w /rig "$NODE_IMG" sh -c 'npm init -y >/dev/null && npm i -s @aws-sdk/client-s3 @aws-sdk/lib-storage >/dev/null 2>&1; node -p "\"     sdk-js \" + require(\"@aws-sdk/client-s3/package.json\").version"'
out=$(docker run --rm "${CENV[@]}" -e NODE_USE_ENV_PROXY=1 -w /rig "$NODE_IMG" node sdkjs.mjs 2>&1)
printf '%s\n' "$out" >> "$W/out/clients.log"
echo "$out" | grep -v '^\(ok\|FAIL\)'
MODES="$MODES $(echo "$out" | grep -o "modes: .*" | tr -d ',')"
while read -r line; do case $line in ok*) ok "${line#ok   }";; FAIL*) bad "${line#FAIL }";; esac; done <<< "$(echo "$out" | grep '^\(ok\|FAIL\)')"
echo "$out" | grep -q '^ok' || bad "sdk-js ran nothing" "$out"

echo "== minio-go chunk signatures (aws-chunked)"
cc(){ docker run --rm "${CENV[@]}" -e AWS_ACCESS_KEY_ID=$PK -e AWS_SECRET_ACCESS_KEY=$PS "$GO_IMG" /rig/chunkclient "$@" 2>&1; }
out=$(cc -mib 32 $EP/rigbkt/chunk/signed); MODES="$MODES $(echo "$out" | grep -o 'STREAMING[A-Z0-9-]*')"
expect "STREAMING-AWS4-HMAC-SHA256-PAYLOAD, 32 MiB" "status 200" "$out"
out=$(cc -trailer -mib 32 $EP/rigbkt/chunk/trailer); MODES="$MODES $(echo "$out" | grep -o 'STREAMING[A-Z0-9-]*')"
expect "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER (CRC32C), 32 MiB" "status 200" "$out"
t0=$(date +%s); out=$(cc -mib 30 -rate 1 $EP/rigbkt/chunk/slow); t=$(( $(date +%s) - t0 ))
expect "one chunk-signed PUT trickling at 1 MiB/s for ${t} s (one upstream request past the 20 s timers)" "status 200" "$out"
[ "$t" -gt 25 ] || bad "the slow PUT was too fast to test the timers (${t}s)"
out=$(cc -mib 16 -stall-after 4 -stall "${STALL}s" $EP/rigbkt/chunk/stalled)
expect "chunk-signed body stalls ${STALL} s mid-upload (over the 20 s timers)" "status 200" "$out"
expect "session token: chunk-signed" "status 200" \
  "$(docker run --rm "${CENV[@]}" "${TMPENV[@]}" "$GO_IMG" /rig/chunkclient -mib 8 $EP/rigbkt/chunk/tmp 2>&1)"
out=$(docker run --rm "${CENV[@]}" -e AWS_ACCESS_KEY_ID=$PK -e AWS_SECRET_ACCESS_KEY=wrong-secret-000000000 "$GO_IMG" /rig/chunkclient -mib 1 $EP/rigbkt/chunk/x 2>&1)
refused "chunk-signed with another secret: refused by the proxy" "doesn't verify" "$out"

for m in '<hex>' UNSIGNED-PAYLOAD STREAMING-UNSIGNED-PAYLOAD-TRAILER STREAMING-AWS4-HMAC-SHA256-PAYLOAD STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER; do
  case " $MODES " in *" $m "*) ok "payload mode exercised: $m";; *) bad "no client sent payload mode $m (clients changed their defaults?)" "$MODES";; esac
done

echo "== sweep: no real value in the proxy's logs or anything a client saw"
docker logs $N-proxy > "$W/out/proxy.log" 2>&1
cat "$W/state"/access*.log > "$W/out/access.log" 2>/dev/null
leaks=0
for v in "$KID" "$SEC" "${TKID:-}" "${TSEC:-}" "${TTOK:-}"; do
  [ -n "$v" ] || continue
  # raw, percent-encoded, and both as S3's hex byte dumps
  forms=$(python3 -c 'import sys,urllib.parse as u;e=u.quote(sys.argv[1],safe="")
for f in (e, sys.argv[1].encode().hex(" "), e.encode().hex(" ")): print(f)' "$v")
  for f in "$W/out"/*.log; do
    if printf '%s\n%s\n' "$v" "$forms" | grep -qF -f /dev/stdin "$f"; then leaks=$((leaks+1)); echo "        a real value in $(basename "$f")"; fi
  done
done
# The proxy's sessions: the harness never sees them, so by shape (MinIO's
# session tokens are JWTs; the manual assume-role above never prints).
case ${TTOK:-} in eyJ*) ;; *) bad "MinIO's session tokens are no longer JWTs: the shape sweep below is blind";; esac
if grep -lE 'eyJ[A-Za-z0-9_-]{20,}' "$W/out"/*.log; then leaks=$((leaks+1)); echo "        a session token in the files above"; fi
[ $leaks = 0 ] && ok "no real value in the proxy log, the access log or any client output ($(ls "$W/out" | tr '\n' ' '))" || bad "real values leaked ($leaks)"
grep -q '"msg":"inject"' "$W/out/proxy.log" && ok "the proxy logged its injections" || bad "no inject lines in the proxy log"
echo "   (the STS response itself carries the temporary credentials: an API that returns secrets is a documented limit)"

echo
echo "pass $pass, fail $fail"
[ $fail = 0 ]
