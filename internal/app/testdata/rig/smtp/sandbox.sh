#!/bin/sh
# A sandbox (no network) sending mail through smtp-relay, whose socket
# `secret-proxy bridge` serves on 127.0.0.1:2525. No client holds a
# password. Prints PASS or FAIL per check.
set -u
check() { n=$1; shift; if "$@" >/tmp/out 2>&1; then echo "PASS $n"; else echo "FAIL $n"; sed 's/^/    /' /tmp/out; fi; }

python3 /rig/send.py

printf 'From: X <x@bots.rig.invalid>\r\nTo: you@example.org\r\nSubject: rig curl wildcard\r\n\r\nsent by curl\r\n' > /tmp/m
check "curl as x@bots.rig.invalid (a *@ sender)" curl -sS --fail smtp://127.0.0.1:2525 \
  --mail-from x@bots.rig.invalid --mail-rcpt you@example.org -T /tmp/m

cd /tmp && git init -q repo && cd repo && git config user.name 'Rig Bot' && git config user.email bot@rig.invalid
echo a > a && git add a && git commit -q -m 'rig git send-email'
check "git send-email" git send-email --to=you@example.org --from='Rig Bot <bot@rig.invalid>' \
  --smtp-server=127.0.0.1 --smtp-server-port=2525 --smtp-encryption=none --smtp-domain=sandbox --confirm=never --quiet -1
