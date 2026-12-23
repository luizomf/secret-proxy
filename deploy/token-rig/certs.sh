#!/bin/bash
# The rig's throwaway CA, a TLS leaf per server, and docker_auth's token
# signing key. Runs in the runner image (rig.sh); writes /work/certs.
set -eu
mkdir -p /work/certs && cd /work/certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=sp-token-rig-ca \
  -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
for h in keycloak kcslow hydra auth registry; do
  openssl req -newkey rsa:2048 -nodes -keyout $h.key -out $h.csr -subj /CN=$h.rig.test 2>/dev/null
  printf 'subjectAltName=DNS:%s.rig.test\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:false\n' $h >$h.ext
  openssl x509 -req -sha256 -in $h.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $h.crt -days 2 -extfile $h.ext 2>/dev/null
done
openssl req -x509 -newkey rsa:2048 -nodes -keyout token.key -out token.crt -days 2 -subj /CN=rig-token-signer 2>/dev/null
chmod 644 ./*.key # test keys; the servers run as other users
