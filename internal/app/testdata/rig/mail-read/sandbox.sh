#!/bin/sh
# A sandbox (no network) reading mail through imap-relay and pop3-relay,
# whose sockets two nested `secret-proxy bridge`s serve on 127.0.0.1:1143
# and :1110. No client holds a password. Prints PASS or FAIL per check.
set -u
check() { n=$1; shift; if "$@" >/tmp/out 2>&1; then echo "PASS $n"; else echo "FAIL $n"; sed 's/^/    /' /tmp/out; fi; }

python3 /rig/read.py

# curl: AUTHENTICATE PLAIN (IMAP) and AUTH PLAIN (POP3) with SASL-IR.
check "curl imap:// FETCH" sh -c 'curl -sS --fail "imap://127.0.0.1:1143/INBOX;MAILINDEX=1" -u MAIL_BOT:x | grep -q rig-read-marker'
check "curl pop3:// RETR" sh -c 'curl -sS --fail pop3://127.0.0.1:1110/1 -u MAIL_TLS:x | grep -q rig-read-marker'
check "curl imap:// refuses an unknown account" sh -c '! curl -sS --fail "imap://127.0.0.1:1143/INBOX;MAILINDEX=1" -u nobody:x'
