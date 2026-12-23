#!/bin/sh
# A ~30 s demo of secret-proxy, for asciinema or a screen recorder:
#
#   asciinema rec -c 'docs/demo.sh EXAMPLE_API_KEY https://api.example.com/v1/me' demo.cast
#
# It shows that the shell holds only a placeholder, that a real request
# still works through the proxy, and that `secret-proxy doctor` is green.
#
#   docs/demo.sh NAME URL [HEADER]
#     NAME    a key already added (secret-proxy add NAME), in an opted-in shell
#     URL     a cheap authenticated GET on one of its hosts (its check_url)
#     HEADER  the header that carries it; default Authorization ("Bearer ...")
#
# SECRET_PROXY overrides the command, e.g. to try it against a test state:
#   SECRET_PROXY="secret-proxy -state DIR -config DIR/config.json" docs/demo.sh ...
#
# It refuses to start unless $NAME holds exactly the placeholder that
# `secret-proxy env` exports: a recording must never show a real key.
set -eu

usage='usage: docs/demo.sh NAME URL [HEADER]'
name=${1:?$usage}
url=${2:?$usage}
header=${3:-Authorization}
sp=${SECRET_PROXY:-secret-proxy}

case $name in
'' | [0-9]* | *[!A-Za-z0-9_]*)
	echo "demo: NAME must be a variable name" >&2
	exit 2
	;;
esac
case $url in
https://*) ;;
*)
	echo "demo: URL must start with https://" >&2
	exit 2
	;;
esac
case $url in
*[\'\"\\\`\$]* | *' '*)
	echo "demo: URL must not hold quotes, spaces, \\, \` or \$" >&2
	exit 2
	;;
esac
case $header in
'' | *[!A-Za-z0-9-]*)
	echo "demo: HEADER must be a header name" >&2
	exit 2
	;;
esac

want=$($sp env | sed -n "s/^export $name='\(.*\)'\$/\1/p")
eval "got=\${$name:-}"
if [ -z "$want" ] || [ "$got" != "$want" ]; then
	echo "demo: \$$name is not its placeholder in this shell; run: eval \"\$($sp env)\"" >&2
	exit 1
fi

# type_out prints a prompt and the command a character at a time, then
# runs it.
type_out() {
	printf '\n$ '
	printf '%s\n' "$1" | fold -w1 | while IFS= read -r c; do
		printf '%s' "${c:- }"
		sleep 0.03
	done
	printf '\n'
	sleep 0.4
	eval "$1" || true
	sleep 1.5
}

if [ "$header" = Authorization ]; then
	auth="Authorization: Bearer \$$name"
else
	auth="$header: \$$name"
fi

clear 2>/dev/null || true
printf '# The shell only holds a placeholder:'
type_out "echo \$$name"
printf '\n# A real request still works: the proxy swaps in the key on the way out.'
type_out "curl -sS -o /dev/null -w '%{http_code}\\n' -H \"$auth\" '$url'"
printf '\n# And everything checks out:'
type_out "$sp doctor"
