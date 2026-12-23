#!/bin/sh
# A sandbox (no network): public keys only, and the relay's socket
# ($1: main or extra) as its gpg-agent, through an Assuan redirect file.
# Prints PASS or FAIL per check.
set -u
export GNUPGHOME=/tmp/g
mkdir -m 700 "$GNUPGHOME"
. /relay/keys
gpg --batch --import /relay/pub.asc 2>/dev/null
echo "$FPR:6:" | gpg --batch --import-ownertrust 2>/dev/null
gpgconf --kill gpg-agent 2>/dev/null
sock=$(gpgconf --list-dirs agent-socket)
rm -f "$sock"
printf '%%Assuan%%\nsocket=/relay/%s.sock\n' "$1" > "$sock"
echo no-autostart >> "$GNUPGHOME/gpg.conf"
echo "client: $(gpg --version | head -1)"

check() { n=$1; shift; if "$@" >/tmp/out 2>&1; then echo "PASS $n"; else echo "FAIL $n"; sed 's/^/    /' /tmp/out; fi; }
refuse() { n=$1; shift; if "$@" >/tmp/out 2>&1; then echo "FAIL $n (succeeded)"; sed 's/^/    /' /tmp/out; else echo "PASS $n"; fi; }

git config --global user.name 'Rig Bot'
git config --global user.email bot@rig.invalid
git config --global user.signingkey "$FPR"
git config --global init.defaultBranch main
cd /tmp && git init -q repo && cd repo && echo a > a && git add a
check "git commit -S" git commit -q -S -m one
check "git verify-commit" git verify-commit HEAD
check "git tag -s" git tag -s v1 -m v1
check "git verify-tag" git verify-tag v1
check "signed by the granted subkey" sh -c "git verify-commit --raw HEAD 2>&1 | grep -q 'VALIDSIG $SIGN_FPR'"
echo hello > /tmp/f
check "detached signature" gpg --batch -u "$FPR" --detach-sign -a -o /tmp/f.asc /tmp/f
check "verify it" gpg --batch --verify /tmp/f.asc /tmp/f
check "clearsign" sh -c 'echo hi | gpg --batch --clearsign | gpg --batch --verify'
echo 'the plaintext' | gpg --batch --trust-model always -e -a -r "$ENC_FPR!" > /tmp/c.asc 2>/dev/null
check "decrypt (cv25519)" sh -c "gpg --batch -d /tmp/c.asc 2>/dev/null | grep -qx 'the plaintext'"
head -c 300000 /dev/urandom | base64 > /tmp/big
gpg --batch --trust-model always -e -r "$RSA_FPR!" -o /tmp/big.gpg /tmp/big 2>/dev/null
check "decrypt (RSA 4096)" sh -c "gpg --batch -d /tmp/big.gpg 2>/dev/null | cmp -s - /tmp/big"
check "gpg -K: secrets for the granted subkeys only" sh -c \
  "gpg -K | grep -c '^sec#' | grep -qx 1 && gpg -K | grep -c '^ssb ' | grep -qx 3 && gpg -K | grep -c '^ssb#' | grep -qx 2"

refuse "sign with the ungranted subkey" gpg --batch -u "$OTHER_SIGN_FPR!" --detach-sign -o /tmp/x /tmp/f
echo x | gpg --batch --trust-model always -e -r "$OTHER_ENC_FPR!" > /tmp/c2.gpg 2>/dev/null
refuse "decrypt for the ungranted subkey" gpg --batch -d /tmp/c2.gpg
refuse "certify with the primary (add a user id)" gpg --batch --quick-add-uid "$FPR" 'Evil <evil@rig.invalid>'
refuse "export the secret keys" sh -c "gpg --batch --export-secret-keys '$FPR' | grep -q ."
refuse "change a passphrase" gpg --batch --passwd "$FPR"
for c in "EXPORT_KEY $SIGN_GRIP" "KEYWRAP_KEY --export" "PRESET_PASSPHRASE $SIGN_GRIP -1 41" "SCD SERIALNO" \
         "DELETE_KEY $SIGN_GRIP" "GENKEY" "GETINFO std_session_env" "SIGKEY $OTHER_SIGN_GRIP" "SIGKEY $PRIMARY_GRIP" \
         "OPTION pinentry-mode=loopback"; do
  check "agent refuses $c" sh -c "gpg-connect-agent --no-autostart '$c' /bye 2>&1 | grep -q '^ERR'"
done
