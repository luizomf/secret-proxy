#!/bin/sh
# Runs inside the demo's container (Dockerfile; `just demo` starts it):
# two fake sites on loopback, a throwaway proxy and a key made up on the
# spot. Records demo.tape and writes the gif to stdout.
set -eu
exec 3>&1 1>&2 # stdout is the gif's; everything else goes to stderr

# The container's /etc/hosts points both names at loopback.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
	-sha256 -nodes -days 1 -subj /CN=demo -addext 'subjectAltName=DNS:api.acme.example,DNS:evil.example' \
	-keyout /tmp/site.key -out /tmp/site.pem 2>/dev/null
key=$(openssl rand -hex 16)
REAL_KEY=$key node /demo/sites.js &

state=$HOME/.local/state/secret-proxy
mkdir -p "$state"
printf '{"store": "dir:%s/store", "extra_roots": ["/tmp/site.pem"], "secrets": []}\n' "$state" >"$state/config.json"
chmod 600 "$state/config.json"
printf %s "$key" | secret-proxy add -host api.acme.example -check https://api.acme.example/me ACME_API_KEY
secret-proxy serve >/tmp/proxy.log 2>&1 &

mkdir -p app/node_modules
cd app
cp /demo/app.js .
cp /demo/is-odd-or-evil.js node_modules/
secret-proxy env | sed -n "s/^export \(ACME_API_KEY\)='\(.*\)'\$/\1=\2/p" >.env
echo suppress-connect-headers >"$HOME/.curlrc" # curl -i shows the API's answer, not the proxy's CONNECT too

tries=0
until secret-proxy check ACME_API_KEY; do
	tries=$((tries + 1))
	[ "$tries" -lt 25 ] || exit 1
	sleep 0.2
done
vhs /demo/demo.tape
cat /tmp/demo.gif >&3
