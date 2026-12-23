#!/bin/sh
# gpg-host: a dedicated gpg-agent holding a primary key (certify only)
# and five subkeys, and two `secret-proxy gpg-relay`s in front of it, one
# on its standard socket and one on its extra socket. Each grants the
# first signing subkey for signing, and the first cv25519 and the RSA
# encryption subkeys for decrypting; the second ones are not granted. The public keys and the
# fingerprints go to the shared volume for the sandboxes.
set -eu
B=/opt/bin/secret-proxy
export GNUPGHOME=/tmp/dedicated
mkdir -m 700 "$GNUPGHOME"
q() { gpg --batch --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
q --quick-gen-key 'Rig Bot <bot@rig.invalid>' ed25519 cert never
FPR=$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
q --quick-add-key "$FPR" ed25519 sign never
q --quick-add-key "$FPR" cv25519 encr never
q --quick-add-key "$FPR" ed25519 sign never
q --quick-add-key "$FPR" cv25519 encr never
q --quick-add-key "$FPR" rsa4096 encr never
# sec, then ssb 1-4 in order: fingerprint and keygrip of each
gpg -K --with-colons --with-keygrip | awk -F: '
  /^(sec|ssb)/ { n++ } /^fpr/ { f[n] = $10 } /^grp/ { g[n] = $10 }
  END { printf "FPR=%s\nSIGN_FPR=%s\nSIGN_GRIP=%s\nENC_FPR=%s\nENC_GRIP=%s\nOTHER_SIGN_FPR=%s\nOTHER_SIGN_GRIP=%s\nOTHER_ENC_FPR=%s\nOTHER_ENC_GRIP=%s\nRSA_FPR=%s\nRSA_GRIP=%s\nPRIMARY_GRIP=%s\n",
        f[1], f[2], g[2], f[3], g[3], f[4], g[4], f[5], g[5], f[6], g[6], g[1] }' > /tmp/keys
. /tmp/keys
gpg --export -a "$FPR" > /relay/pub.asc
cp /tmp/keys /relay/keys; cp /tmp/keys /out/gpg-keys
gpg-connect-agent /bye >/dev/null 2>&1

# Your own agent as -agent: refused.
mkdir -m 700 ~/.gnupg; env -u GNUPGHOME gpg-connect-agent /bye >/dev/null 2>&1 || true
if out=$(env -u GNUPGHOME $B gpg-relay -listen /tmp/own.sock -agent "$(env -u GNUPGHOME gpgconf --list-dirs agent-socket)" -sign "$SIGN_GRIP" 2>&1); then
  echo "FAIL own agent accepted" > /out/gpg-host.txt
else
  case $out in *"your own gpg-agent"*) echo "PASS own agent refused" > /out/gpg-host.txt;; *) echo "FAIL own agent: $out" > /out/gpg-host.txt;; esac
fi

for kind in main extra; do
  sock=agent-socket; [ $kind = extra ] && sock=agent-extra-socket
  $B gpg-relay -listen /relay/$kind.sock -agent "$(gpgconf --list-dirs $sock)" -name rig-$kind \
    -sign "$SIGN_GRIP" -decrypt "$ENC_GRIP" -decrypt "$RSA_GRIP" -log /out/gpg-relay-$kind.log &
done
for _ in $(seq 50); do [ -S /relay/main.sock ] && [ -S /relay/extra.sock ] && break; sleep 0.1; done
touch /out/gpg-ready
wait
