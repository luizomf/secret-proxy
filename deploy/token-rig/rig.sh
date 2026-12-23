#!/bin/bash
# Proves the token features (oauth, issued_by, rotate) end to end against
# real servers in Docker: Keycloak (refresh-token rotation with reuse
# refused, client credentials), Ory Hydra (RFC 7523 JWT-bearer with a
# service-account key), docker_auth + registry:2 (the registry token
# dance, driven by crane). Docker only; nothing leaves the machine but
# image pulls. KEEP=1 leaves the containers and the work dir for a look.
#
#   deploy/token-rig/rig.sh        (or: just token-rig)
set -euo pipefail
# Its stop scenarios make the store unwritable, which root ignores.
[ "$(id -u)" != 0 ] || { echo "token rig: run it as a user, not root"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sp-token-rig.XXXXXX")
RUNAS="$(id -u):$(id -g)"
REG_PASSWORD=rig-registry-pass-$RANDOM$RANDOM
export WORK SRC RUNAS
dc(){ docker compose -f "$HERE/compose.yaml" --project-directory "$HERE" "$@"; }
cleanup(){
  if [ "${KEEP:-}" = 1 ]; then echo "kept: $WORK (dc down: docker compose -p sp-token-rig down)"; return; fi
  dc --profile run down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
dc --profile run build --build-arg GO="$(awk '/^go /{print $2}' "$SRC/go.mod")" runner >/dev/null
# The Go caches: named volumes shared with just check-linux, not a host
# folder (Docker Desktop holds a host file handle per file a bind mount
# serves). compose.yaml marks them external, so down -v keeps them.
for v in secret-proxy-linux-gocache secret-proxy-linux-gomod; do docker volume create "$v" >/dev/null; done
docker run --rm --entrypoint chown -v secret-proxy-linux-gocache:/cache/build -v secret-proxy-linux-gomod:/cache/mod sp-token-rig-runner "$RUNAS" /cache/build /cache/mod
docker run --rm --user "$RUNAS" -v "$WORK:/work" -v "$HERE:/rig:ro" --entrypoint bash sp-token-rig-runner /rig/certs.sh
hash=$(docker run --rm httpd:2.4-alpine htpasswd -nbB bob "$REG_PASSWORD" | cut -d: -f2- | tr -d '\r\n')
sed "s|@HASH@|$hash|" "$HERE/auth_config.yml.in" >"$WORK/auth_config.yml"
dc up -d keycloak hydra auth registry >/dev/null 2>&1
dc --profile run run --rm -e REG_PASSWORD="$REG_PASSWORD" -e KEEP="${KEEP:-}" runner
