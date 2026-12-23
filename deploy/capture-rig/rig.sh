#!/bin/bash
# Proves host capture end to end in a THROWAWAY Linux VM: it adds a network
# namespace, routes, /etc/hosts lines, users and system units, and turns
# capture on and off for USER. Never on a machine you use: it refuses to
# run without the marker file below.
#
#   sudo touch /etc/secret-proxy-rig-vm          # once, in the VM
#   sudo deploy/capture-rig/rig.sh /path/to/secret-proxy USER [bench|keep]
#
# "The internet" here is a namespace behind a gateway hop with TLS servers
# on documentation addresses (203.0.113.0/24, 2001:db8:1::/48), so nothing
# leaves the VM except the one optional real-internet check.
set -u
systemd-detect-virt --vm --quiet 2>/dev/null || { echo "refusing: not a Linux VM (systemd-detect-virt --vm)"; exit 2; }
[ -f /etc/secret-proxy-rig-vm ] || { echo "refusing: /etc/secret-proxy-rig-vm is missing (this script rewires networking; throwaway VMs only)"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
BIN=$(readlink -f "$1"); U=$2; MODE=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
D=/opt/sp-rig; UH=$(getent passwd "$U" | cut -d: -f6); S=$UH/sp-rig
# A system unit may not run a file from a home (SELinux): the rig's copy.
SP=/usr/local/bin/sp-rig-secret-proxy
PH=rig-proxymanagedRIGKEY0000000000000; PX=rig-proxymanagedRIGEXPL00000000000
CA=$D/ca.pem; B=$S/state/bundle.pem; ALERTS=/tmp/sp-rig-alerts
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; return 0; }
check(){ # check NAME WANT-SUBSTRING ACTUAL
  case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $(echo "$3" | head -c 300)";; esac; }
as(){ runuser -u "$U" -- "$@"; }
ucurl(){ as curl -sS -m 10 "$@" 2>&1; }
stats(){ python3 -c "import socket;s=socket.create_connection(('127.0.0.1',3129),2);print(s.makefile().readline().strip())" 2>/dev/null; }
cstat(){ stats | python3 -c "import json,sys;print(json.load(sys.stdin)['$1'])" 2>/dev/null; }
table(){ nft list table inet secret_proxy_capture >/dev/null 2>&1; }
waitfor(){ # waitfor SECONDS CMD...
  local n=$(( $1 * 10 )); shift; for _ in $(seq 1 $n); do "$@" && return 0; sleep 0.1; done; return 1; }
alerts(){ tr '\n' ' ' < $ALERTS 2>/dev/null; }

setup_net(){
  mkdir -p $D; cd $D || exit 1
  ip netns del spnet 2>/dev/null; ip link del spv0 2>/dev/null
  ip netns add spnet
  ip link add spv0 type veth peer name spv1 netns spnet
  ip addr add 198.51.100.1/30 dev spv0; ip -6 addr add 2001:db8:ffff::1/64 dev spv0 nodad; ip link set spv0 up
  ip -n spnet addr add 198.51.100.2/30 dev spv1; ip -n spnet -6 addr add 2001:db8:ffff::2/64 dev spv1 nodad
  ip -n spnet link set spv1 up; ip -n spnet link set lo up
  for a in 203.0.113.10 203.0.113.20 203.0.113.30; do ip -n spnet addr add $a/32 dev lo; done
  ip -n spnet -6 addr add 2001:db8:1::10/128 dev lo nodad
  ip -n spnet route add default via 198.51.100.1; ip -n spnet -6 route add default via 2001:db8:ffff::1
  # A private range behind the same link, for -include: this host holds
  # 10.99.0.1, a server sits at 10.99.1.10.
  ip addr add 10.99.0.1/24 dev spv0; ip -n spnet addr add 10.99.0.2/24 dev spv1
  ip -n spnet addr add 10.99.1.10/32 dev lo; ip route replace 10.99.1.0/24 via 10.99.0.2
  ip route replace 203.0.113.0/24 via 198.51.100.2; ip route replace 192.0.2.0/24 via 198.51.100.2
  # Everything of 2001:db8::/32 but the on-link 2001:db8:ffff::/64.
  ip -6 route replace 2001:db8::/33 via 2001:db8:ffff::2
  command -v firewall-cmd >/dev/null && firewall-cmd --zone=trusted --add-interface=spv0 >/dev/null 2>&1
  if [ ! -f ca.pem ] || ! grep -q DNS:inc.test srv.ext 2>/dev/null; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=sp-rig-root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout srv.key -out srv.csr -subj "/CN=bound.test" 2>/dev/null
    printf "subjectAltName=DNS:bound.test,DNS:bound6.test,DNS:free.test,DNS:free6.test,DNS:expl.test,DNS:shared.test,DNS:inc.test,DNS:incfree.test\nextendedKeyUsage=serverAuth\n" > srv.ext
    openssl x509 -req -sha256 -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 30 -extfile srv.ext 2>/dev/null
    chmod 644 ./*.pem srv.key
  fi
  # The "real key": random, never printed. The server only says whether it got it.
  [ -f real.txt ] || echo "rig-REAL-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" > real.txt; chmod 644 real.txt
  sed -i '/# sp-rig$/d' /etc/hosts
  printf '203.0.113.10 bound.test free.test expl.test shared.test # sp-rig\n2001:db8:1::10 bound6.test free6.test # sp-rig\n10.99.1.10 inc.test incfree.test # sp-rig\n' >> /etc/hosts
  install -m 644 "$HERE/server.py" $D/server.py
  systemctl stop sp-rig-server 2>/dev/null; systemctl reset-failed sp-rig-server 2>/dev/null
  systemd-run --quiet --unit sp-rig-server -p NetworkNamespacePath=/run/netns/spnet python3 $D/server.py
}

setup_proxy(){
  as mkdir -p $S/state $S/store; chmod 700 $S/store
  install -m 755 "$BIN" $SP; command -v restorecon >/dev/null && restorecon $SP
  as tee $S/state/config.json >/dev/null <<C
{"listen":"127.0.0.1:3128","store":"dir:$S/store","extra_roots":["$CA"],
 "secrets":[
  {"name":"RIG_KEY","placeholder":"$PH","hosts":["bound.test","bound6.test","shared.test","inc.test"],"headers":["Authorization"]},
  {"name":"RIG_EXPL","placeholder":"$PX","hosts":["expl.test","shared.test"],"headers":["Authorization"],"explicit_only":true}
 ]}
C
  as $SP -state $S/state init >/dev/null
  as $SP -state $S/state set RIG_KEY < $D/real.txt >/dev/null
  as $SP -state $S/state set RIG_EXPL < $D/real.txt >/dev/null
  proxy_start
}
# The user's proxy, as a system transient unit under their UID.
proxy_start(){ systemctl stop sp-rig-proxy 2>/dev/null; systemctl reset-failed sp-rig-proxy 2>/dev/null; systemd-run --quiet --unit sp-rig-proxy --uid="$U" -p Restart=no $SP -state $S/state serve; waitfor 5 curl -fs -m 1 -o /dev/null http://127.0.0.1:3128/capture/hosts; }
proxy_stop(){ systemctl stop sp-rig-proxy 2>/dev/null; }
capture(){ SUDO_UID=$(id -u "$U") SUDO_USER=$U $SP capture "$@"; }

exec < /dev/null
START=$(date +%H:%M:%S)
echo "== setup"
id sprig2 >/dev/null 2>&1 || useradd -m sprig2
# A run cut short in the revert-timer or alert-unit case leaves its drop-in.
rm -rf /run/systemd/system/secret-proxy-capture-{revert.timer,alert.path}.d && systemctl daemon-reload
capture off -purge >/dev/null 2>&1
setup_net
setup_proxy || { echo "the rig's proxy didn't start: journalctl -u sp-rig-proxy"; exit 1; }
waitfor 5 curl -fs -m 2 --cacert $CA -o /dev/null https://free.test/ || { echo "the test internet doesn't answer: journalctl -u sp-rig-server"; exit 1; }
ok "test internet and proxy answer"
rm -f $ALERTS; touch $ALERTS; chmod 666 $ALERTS

if [ "$MODE" = keep ]; then capture on; echo "left on, to poke at. Run the rig again (any mode) to clean up."; exit 0; fi

if [ "$MODE" != bench ]; then
echo "== off: nothing is captured, nothing is installed"
check "status says off" "capture: off" "$(as $SP capture status)"
check "bound host direct: placeholder arrives as-is" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"
check "without sudo: says to use sudo" "run it with sudo" "$(as $SP capture on 2>&1)"
check "from a root shell: says why not" "SUDO_UID isn't set" "$(env -u SUDO_UID $SP capture on 2>&1)"

echo "== try: on, then it reverts by itself"
out=$(capture try 12s 2>&1); check "try turns it on" "on trial" "$out"
table && ok "rules loaded" || bad "rules loaded"
check "status: on trial" "on trial" "$(as $SP capture status)"
[ "$(systemctl is-enabled secret-proxy-capture.service 2>/dev/null)" != enabled ] && ok "a trial is not enabled (a reboot leaves it off)" || bad "trial enabled the unit"
check "bound host intercepted under trial" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
waitfor 20 sh -c '! nft list table inet secret_proxy_capture >/dev/null 2>&1' && ok "auto-revert: rules gone without a confirm" || bad "auto-revert"
check "after the revert: status off" "capture: off" "$(as $SP capture status)"
check "after the revert: direct again" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"
check "confirm after the revert says so" "isn't on" "$(capture confirm 2>&1)"

echo "== a trial's revert timer that won't stop: confirm and on refuse (simulated: RefuseManualStop on the timer)"
capture try 90s >/dev/null 2>&1
RT=secret-proxy-capture-revert.timer; RD=/run/systemd/system/$RT.d
mkdir -p $RD && printf '[Unit]\nRefuseManualStop=yes\n' > $RD/refuse.conf && systemctl daemon-reload
systemctl stop $RT 2>/dev/null && bad "the timer stopped anyway: nothing simulated" || ok "the revert timer refuses a stop"
check "confirm refuses while it is armed" "still armed" "$(capture confirm 2>&1)"
check "on refuses while it is armed" "still armed" "$(capture on 2>&1)"
[ "$(systemctl is-enabled secret-proxy-capture.service 2>/dev/null)" != enabled ] && ok "neither enabled capture" || bad "capture enabled with the revert timer armed"
rm -rf $RD; systemctl daemon-reload
check "once it stops: on keeps it" "stays on across reboots" "$(capture on 2>&1)"
systemctl is-active --quiet $RT && bad "the trial's timer is still armed after on" || ok "on disarmed the trial's timer"
capture off >/dev/null 2>&1

echo "== the alert unit doesn't start: capture stays on and says so (simulated: RefuseManualStart on it)"
AD=/run/systemd/system/secret-proxy-capture-alert.path.d
mkdir -p $AD && printf '[Unit]\nRefuseManualStart=yes\n' > $AD/refuse.conf && systemctl daemon-reload
out=$(capture try 60s -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" 2>&1)
check "try warns that alerts won't run" "the alert command won't run" "$out"
check "and capture is on" "on trial" "$out"; table && ok "with its rules" || bad "no rules"
capture off >/dev/null 2>&1; rm -rf $AD; systemctl daemon-reload
out=$(capture try 60s -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" 2>&1)
case "$out" in *"won't run"*) bad "a warning with the unit started" "$out";; *"on trial"*) ok "no warning once it starts";; *) bad "try after the drop-in went" "$out";; esac
capture off >/dev/null 2>&1

echo "== try + confirm"
capture try 30s -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" >/dev/null 2>&1
check "confirm keeps it" "confirmed" "$(capture confirm 2>&1)"
[ "$(systemctl is-enabled secret-proxy-capture.service)" = enabled ] && ok "confirmed: enabled" || bad "confirmed: enabled"
systemctl is-active --quiet secret-proxy-capture-revert.timer && bad "revert timer still armed" || ok "revert timer gone"
check "try on a confirmed capture is refused" "already on and confirmed" "$(capture try 2>&1)"

echo "== capture on: what is taken, what is left alone"
check "unbound IPv4: the server's own certificate, header untouched" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://free.test/ -H "Authorization: Bearer $PH")"
check "unbound IPv6" '"sni": "free6.test"' "$(ucurl --cacert $CA https://free6.test/)"
check "bound IPv4, no HTTPS_PROXY: real key swapped in" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
check "bound IPv6" '"auth_is_real": true' "$(ucurl --cacert $B https://bound6.test/ -H "Authorization: Bearer $PH")"
check "bound host without the proxy's CA: TLS fails, nothing leaks" "certificate" "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"
check "explicit_only host: passed through untouched" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://expl.test/ -H "Authorization: Bearer $PX")"
check "explicit_only placeholder on a shared host: refused (403)" "403" "$(ucurl -o /dev/null -w '%{http_code}' --cacert $B https://shared.test/ -H "Authorization: Bearer $PX")"
check "explicit proxy still works under capture" '"auth_is_real": true' "$(ucurl -x http://127.0.0.1:3128 --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
runuser -u sprig2 -- python3 -c "
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.2',3128)); s.listen(); time.sleep(6)" &
sleep 3
check "another user listening on the proxy's port at another address changes nothing" "proxy: answering" "$(as $SP capture status)"
check "bound host still intercepted meanwhile" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
wait $! 2>/dev/null
grep -q SECRET_PROXY_EVENT /etc/secret-proxy/capture.json && bad "the alert command is in the world-readable config" || ok "the alert command is not in the world-readable config"
[ "$(stat -c %a /etc/secret-proxy/capture-alert.json)" = 600 ] && ok "the alert command's file is root's alone" || bad "capture-alert.json mode"
[ "$(cstat own_passed)" = 0 ] && ok "the proxy's own connections never entered the catcher (marked)" || bad "proxy connections entered the catcher" "$(stats)"
if command -v tcpdump >/dev/null; then
  # Every packet of several whole connections, their last ACKs and RSTs included.
  ip netns exec spnet timeout 6 tcpdump -n -v -i spv1 -c 1 'tcp port 443 and ((ip and ip[1] & 0xfc != 0) or (ip6 and ip6[0:2] & 0x0fc0 != 0))' > /tmp/sp-rig-dscp 2>/dev/null &
  sleep 1; for _ in 1 2 3 4 5; do ucurl --cacert $B -o /dev/null https://bound.test/; ucurl --cacert $B -o /dev/null https://bound6.test/; done; wait $!
  grep -q ' > ' /tmp/sp-rig-dscp && bad "the proxy's mark left the host" "$(grep -m1 ' > ' /tmp/sp-rig-dscp)" || ok "the proxy's mark (DSCP) never leaves the host"
fi
want=$(python3 -c "
import hashlib;h=hashlib.sha256();b=bytes(range(256))*4096
for _ in range(64):h.update(b)
print(h.hexdigest())")
check "passthrough byte-identical: 64 MiB over TLS" "$want" "$(as curl -sS -m 60 --cacert $CA https://free.test/big=64 | sha256sum)"
check "passthrough byte-identical: 8 MiB of non-TLS bytes, both ways" "identical" "$(as python3 -c "
import socket,os,threading
d=os.urandom(8<<20); s=socket.create_connection(('203.0.113.20',443))
threading.Thread(target=lambda:(s.sendall(d),s.shutdown(socket.SHUT_WR))).start()
r=b''
while True:
    b=s.recv(1<<16)
    if not b: break
    r+=b
print('identical' if r==d else 'DIFFERENT')")"
check "a server that speaks first still works" "220 rig ready" "$(as python3 -c "
import socket;s=socket.create_connection(('203.0.113.30',443));print(s.recv(100));s.sendall(b'hi');print(s.recv(10))")"
a=$(cstat captured)
as curl -s -m 2 -o /dev/null https://127.0.0.1/; as curl -s -m 2 -o /dev/null https://10.255.255.1/; as curl -s -m 2 -o /dev/null "https://[2001:db8:ffff::2]/"; as curl -s -m 2 -o /dev/null https://100.64.0.1/; as curl -s -m 2 -o /dev/null "https://[fd00::1]/"
as curl -s -m 3 -o /dev/null http://free.test:80/; as python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'x',('203.0.113.10',443))"
[ "$(cstat captured)" = "$a" ] && ok "loopback, private, CGNAT, ULA, on-link IPv6, port 80 and UDP 443 are not captured" || bad "something local was captured" "$a -> $(stats)"
check "root is not captured" '"auth_is_placeholder": true' "$(curl -sS -m 8 --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH" 2>&1)"
check "another user is not captured" '"auth_is_placeholder": true' "$(runuser -u sprig2 -- curl -sS -m 8 --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH" 2>&1)"
pid=$(systemctl show -p MainPID --value secret-proxy-capture.service)
grep -q "^CapEff:.0000000000000000" /proc/$pid/status && [ "$(stat -c %U /proc/$pid 2>/dev/null || ps -o user= -p $pid)" != root ] && ok "the catcher runs unprivileged with no capability" || bad "catcher privileges" "$(grep Cap /proc/$pid/status | tr '\n' ' ')"
nft delete table inet secret_proxy_capture 2>/dev/null; table && ok "nobody else can delete the table (root gets EPERM)" || bad "root deleted the table"
if [ "${RIG_INTERNET:-1}" = 1 ]; then check "the real internet through capture" "204" "$(ucurl -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204)"; fi

echo "== -include: a private range taken in"
check "before: a bound host in a private range goes direct" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://inc.test/ -H "Authorization: Bearer $PH")"
check "on -include says so" "warning: -include 10.99.0.0/16" "$(capture on -include 10.99.0.0/16 2>&1)"
check "status lists it" "also captures (-include): 10.99.0.0/16" "$(as $SP capture status)"
check "bound host in the include: real key swapped in" '"auth_is_real": true' "$(ucurl --cacert $B https://inc.test/ -H "Authorization: Bearer $PH")"
a=$(cstat passthrough)
check "unbound host in the include: the server's own certificate" '"sni": "incfree.test"' "$(ucurl --cacert $CA https://incfree.test/)"
[ "$(cstat passthrough)" -gt "$a" ] && ok "and it went through the catcher" || bad "the unbound included host wasn't passed through" "$(stats)"
# This host's own address inside the range, with a listener on 443.
python3 -c "
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('10.99.0.1',443)); s.listen()
while True:
    c,_=s.accept(); c.sendall(b'own here'); c.close()" & ownsrv=$!
sleep 0.5; a=$(cstat captured)
check "this host's own address in the include answers" "own here" "$(as python3 -c "import socket;print(socket.create_connection(('10.99.0.1',443),3).recv(20))" 2>&1)"
[ "$(cstat captured)" = "$a" ] && ok "and is not captured" || bad "this host's own address was captured" "$a -> $(stats)"
kill $ownsrv 2>/dev/null; wait $ownsrv 2>/dev/null
[ "$(cstat own_passed)" = 0 ] && ok "the proxy's upstream to the included range never entered the catcher (no loop)" || bad "proxy connections entered the catcher" "$(stats)"
capture on -include '' >/dev/null 2>&1
grep -q 10.99 /etc/secret-proxy/capture.json && bad "-include '' didn't clear it" || ok "-include '' clears it"
check "cleared: the bound host in the range goes direct again" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://inc.test/ -H "Authorization: Bearer $PH")"

echo "== proxy restart and proxy down"
# Longer than this section's waits (about 45 s at worst): a stream that
# ends here must have been cut, not timed out by curl itself.
as curl -sS -m 90 -N --cacert $CA https://free.test/sse > /tmp/sp-rig-sse 2>&1 &
ssepid=$!; sleep 1
proxy_stop; ( sleep 1; proxy_start ) & restart=$!
t0=$(date +%s%N); out=$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH"); t1=$(date +%s%N); wait $restart 2>/dev/null
check "a request to a bound host during a proxy restart waits and is swapped" '"auth_is_real": true' "$out"
echo "        (it took $(( (t1-t0)/1000000 )) ms with the proxy away for ~1 s)"
proxy_stop
t0=$(date +%s%N); out=$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH"); t1=$(date +%s%N)
check "proxy down: a bound host goes direct with the placeholder (fail open, no leak)" '"auth_is_placeholder": true' "$out"
echo "        (first connection waited $(( (t1-t0)/1000000 )) ms)"
t0=$(date +%s%N); ucurl --cacert $CA -o /dev/null https://bound.test/; t1=$(date +%s%N)
[ $(( (t1-t0)/1000000 )) -lt 1000 ] && ok "proxy known down: the next connection doesn't wait ($(( (t1-t0)/1000000 )) ms)" || bad "second connection waited $(( (t1-t0)/1000000 )) ms"
check "proxy down: unbound hosts don't notice" '"sni": "free.test"' "$(ucurl --cacert $CA https://free.test/)"
waitfor 20 grep -q proxy-down $ALERTS && ok "alert: proxy-down" || bad "alert: proxy-down" "$(alerts)"
check "status names it" "NOT answering" "$(as $SP capture status)"
# Another local user takes the proxy's port and claims every host.
runuser -u sprig2 -- python3 -c "
import http.server,json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        b=json.dumps({'v':1,'hosts':['*:443']}).encode(); s.send_response(200); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b); open('/tmp/sp-rig-squat','a').write('asked\\n')
    def do_CONNECT(s): open('/tmp/sp-rig-squat','a').write('CONNECT\\n'); s.send_response(200); s.end_headers()
    def log_message(s,*a): pass
http.server.HTTPServer(('127.0.0.1',3128),H).serve_forever()" & squat=$!
sleep 4
check "a proxy port held by another user is not believed" "NOT answering" "$(as $SP capture status)"
check "and gets no connection: unbound hosts still go to their address" '"sni": "free.test"' "$(ucurl --cacert $CA https://free.test/)"
grep -q CONNECT /tmp/sp-rig-squat 2>/dev/null && bad "the squatter received a captured connection" || ok "the squatter received nothing"
kill $squat 2>/dev/null; pkill -u sprig2 -f "HTTPServer" 2>/dev/null; rm -f /tmp/sp-rig-squat; sleep 0.5
proxy_start
waitfor 10 grep -q proxy-up $ALERTS && ok "alert: proxy-up" || bad "alert: proxy-up" "$(alerts)"
check "proxy back: intercepted again" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
kill -0 $ssepid 2>/dev/null && ok "a passthrough stream open since before survived the proxy's restart and its outage" || { wait $ssepid; bad "the passthrough stream died with the proxy (curl exit $?)" "$(tail -c 200 /tmp/sp-rig-sse)"; }

echo "== catcher death: fail open"
: > $ALERTS
# The catcher alone, as a crash would: its nft child must follow by itself.
mainpid(){ systemctl show -p MainPID --value secret-proxy-capture.service; }
t0=$(date +%s%N); kill -KILL "$(mainpid)"
for _ in $(seq 1 300); do table || break; done; t1=$(date +%s%N)
table && bad "rules outlived a SIGKILLed catcher" || ok "SIGKILL: rules gone ($(( (t1-t0)/1000000 )) ms after the kill, polling)"
out=$(ucurl --cacert $CA https://free.test/); check "right after: new connections are direct" '"sni": "free.test"' "$out"
wait $ssepid 2>/dev/null; ok "the open passthrough stream was dropped with the catcher (curl exit $?): expected"
waitfor 10 table && ok "systemd restarted the catcher; rules are back" || bad "catcher not restarted"
waitfor 10 grep -q stopped $ALERTS && ok "alert: stopped" || bad "alert: stopped" "$(alerts)"
check "captured again" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
# A core-dumping signal to the whole unit: the nft child must not keep the
# table for the length of a dump while the catcher's port is already gone.
waitfor 10 sh -c '[ "$(systemctl is-active secret-proxy-capture.service)" = active ]'
pid=$(mainpid); systemctl kill -s ABRT secret-proxy-capture.service; orphan=0; gone=0
for _ in $(seq 1 60); do table || { gone=1; break; }; [ -z "$(ss -Hltn 'sport = :3129')" ] && table && orphan=$((orphan+1)); done
waitfor 10 sh -c "p=\$(systemctl show -p MainPID --value secret-proxy-capture.service); [ \"\$p\" != 0 ] && [ \"\$p\" != $pid ]" || gone=0
sleep 2 # a core, if one was dumped, is in the journal by now
# The kernel says when it skips a dump for the limit: proof that works with any core_pattern.
journalctl -k --since "$START" --no-pager 2>/dev/null | grep -q "RLIMIT_CORE is set to 1" || gone=0
[ $gone = 1 ] && [ $orphan = 0 ] && ! coredumpctl list --since "$START" --no-pager 2>/dev/null | grep -q -e nft -e secret-proxy && ok "SIGABRT to the whole unit: no core dump, the table never outlived the catcher's port" || bad "SIGABRT to the whole unit: the table outlived the catcher's port ($orphan polls), a core was dumped, or the signal or the core limit did nothing (gone=$gone)"
waitfor 10 table; waitfor 10 sh -c '[ "$(systemctl is-active secret-proxy-capture.service)" = active ]'
# A hung catcher: stopped, not dead. The watchdog must kill it.
: > $ALERTS; pid=$(systemctl show -p MainPID --value secret-proxy-capture.service); kill -STOP $pid
waitfor 25 sh -c "[ \"\$(systemctl show -p MainPID --value secret-proxy-capture.service)\" != $pid ]" && ok "a hung catcher is killed by the watchdog" || bad "hung catcher not killed"
# Right then, with no catcher: direct, and never a redirect to a dead port.
for _ in 1 2 3 4 5 6; do out=$(ucurl --cacert $CA https://free.test/); case "$out" in *'"sni": "free.test"'*) ;; *) bad "a connection failed while the hung catcher was being replaced" "$out"; break;; esac; done
waitfor 10 sh -c 'p=$(systemctl show -p MainPID --value secret-proxy-capture.service); [ "$p" != 0 ] && [ "$(systemctl is-active secret-proxy-capture.service)" = active ]' && ok "and replaced, with no connection refused in between" || bad "hung catcher not replaced"
waitfor 10 table; check "after the hang: captured again" '"auth_is_real": true' "$(ucurl --cacert $B https://bound.test/ -H "Authorization: Bearer $PH")"
# A crash loop gives up, off. Counted from here, not from the restarts above.
systemctl reset-failed secret-proxy-capture.service
: > $ALERTS
grep -q gave-up $ALERTS && bad "one crash was reported as giving up" "$(alerts)"
: > $ALERTS
for _ in 1 2 3 4 5 6 7; do p=$(mainpid); [ "$p" != 0 ] && kill -KILL "$p" 2>/dev/null; sleep 1.3; done
waitfor 15 sh -c '[ "$(systemctl is-failed secret-proxy-capture.service)" = failed ]' && ok "a crash loop ends in failed" || bad "crash loop state" "$(systemctl is-failed secret-proxy-capture.service)"
table && bad "rules left after giving up" || ok "gave up: no rules, traffic direct"
waitfor 10 grep -q gave-up $ALERTS && ok "alert: gave-up, after $(grep -c stopped $ALERTS) stopped" || bad "alert: gave-up" "$(alerts)"
[ "$(grep -c gave-up $ALERTS)" = 1 ] && ok "gave-up is raised once" || bad "gave-up raised $(grep -c gave-up $ALERTS) times"
check "status explains" "gave up" "$(as $SP capture status)"
check "direct after giving up" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"

echo "== a table of the same name that isn't ours"
nft add table inet secret_proxy_capture
out=$(capture on 2>&1); check "capture on refuses to build on it" "didn't start" "$out"
check "and the catcher said why" "didn't load" "$(journalctl -u secret-proxy-capture.service -n 30 -o cat --no-pager)"
nft list table inet secret_proxy_capture 2>/dev/null | grep -q redirect && bad "a redirect was loaded into a table nobody owns" || ok "no redirect was loaded into it"
check "traffic is direct" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"
nft delete table inet secret_proxy_capture
# A start that fails with capture off spools events nobody delivers; so
# can a revert (its last proxy-down). The next good start must not replay
# them as alarms.
nft add table inet secret_proxy_capture
capture try 30s >/dev/null 2>&1
nft delete table inet secret_proxy_capture
sleep 4 # a gave-up hook waits 3 s before it decides
spooled=$(ls /run/secret-proxy-capture-alert 2>/dev/null | tr '\n' ' ')
planted=/run/secret-proxy-capture-alert/$(date +%s%N)-proxy-down
touch "$planted" || bad "plant a stale proxy-down"
: > $ALERTS
out=$(capture try 30s -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" 2>&1)
check "a good try after the failed start" "on trial" "$out"
check "and it says what it dropped" "dropped alert events from before this start" "$out"
sleep 3
[ ! -s $ALERTS ] && ok "a start doesn't replay events from before it (spooled: ${spooled:-none} + a planted proxy-down)" || bad "a start replayed old events" "replayed: $(alerts); spooled: $spooled + a planted proxy-down"
capture off >/dev/null 2>&1

echo "== on again, then off"
capture on -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" -exclude 198.18.0.0/15 -on-proxy-down refuse >/dev/null 2>&1
out=$(capture on 2>&1); check "running on again (an update) keeps the options" "kept from the last run: -exclude 198.18.0.0/15; -on-proxy-down refuse; -alert" "$out"
grep -q '"refuse"' /etc/secret-proxy/capture.json && grep -q 198.18.0.0/15 /etc/secret-proxy/capture.json && grep -q SECRET_PROXY_EVENT /etc/secret-proxy/capture-alert.json && ok "and they are in the installed config" || bad "options lost on a second capture on"
capture on -exclude "" -on-proxy-down direct >/dev/null 2>&1
grep -q 198.18.0.0 /etc/secret-proxy/capture.json && bad "an empty -exclude didn't clear it" || ok "a flag given again replaces, an empty one clears"
check "on (replaces the failed unit)" "stays on across reboots" "$(capture on -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" 2>&1)"
as curl -sS -m 40 -N --cacert $CA https://free.test/sse > /tmp/sp-rig-sse 2>&1 & ssepid=$!; sleep 1
check "off" "capture is off" "$(capture off 2>&1)"
table && bad "rules after off" || ok "off: rules gone"
check "off: direct" '"auth_is_placeholder": true' "$(ucurl --cacert $CA https://bound.test/ -H "Authorization: Bearer $PH")"
[ "$(systemctl is-enabled secret-proxy-capture.service 2>/dev/null)" != enabled ] && ok "off: not enabled" || bad "off left it enabled"
check "purge" "uninstalled" "$(capture off -purge 2>&1)"
[ ! -e /usr/local/sbin/secret-proxy-capture ] && [ ! -e /etc/secret-proxy ] && ! id secret-proxy-capture >/dev/null 2>&1 && ! ls /etc/systemd/system/secret-proxy-capture* >/dev/null 2>&1 && ok "purge left nothing" || bad "purge left files"
if command -v ausearch >/dev/null; then
  den=$(ausearch --input-logs -m avc -ts "$START" 2>/dev/null | grep -c secret-proxy); [ "$den" = 0 ] && ok "SELinux ($(getenforce)): no denial" || bad "SELinux denials: $den" "$(ausearch --input-logs -m avc -ts "$START" 2>/dev/null | grep secret-proxy | tail -2)"
fi
fi

if [ "$MODE" = bench ]; then
echo "== latency and throughput, direct against captured (local test internet: the catcher's own cost)"
bench(){ as python3 - "$@" <<'PY'
import subprocess,sys,statistics,json
ca,url,n=sys.argv[1],sys.argv[2],int(sys.argv[3])
t=[];f=[]
for _ in range(n):
    o=subprocess.run(["curl","-sS","-o","/dev/null"]+([] if ca=="-" else ["--cacert",ca])+["-w","%{time_appconnect} %{time_starttransfer}",url],capture_output=True,text=True).stdout.split()
    t.append(float(o[0])*1000);f.append(float(o[1])*1000)
q=lambda v,p:sorted(v)[int(len(v)*p)-1]
print("%.2f %.2f %.2f %.2f"%(statistics.median(t),q(t,.95),statistics.median(f),q(f,.95)))
PY
}
tput(){ as curl -sS -o /dev/null --cacert $CA -w '%{speed_download}' https://free.test/big=1024 | awk '{printf "%.0f", $1/1048576}'; }
capture off >/dev/null 2>&1
d=$(bench $CA https://free.test/ 300); dt=$(tput); dt2=$(tput)
capture on >/dev/null 2>&1
c=$(bench $CA https://free.test/ 300); ct=$(tput); ct2=$(tput)
ci=$(bench $B https://bound.test/ 300)
echo "  ms: TLS-ready p50 p95, first-byte p50 p95"
echo "  direct, unbound:      $d"
echo "  captured, unbound:    $c"
echo "  captured, bound:      $ci   (TLS ends at the proxy)"
echo "  throughput 1 GiB, MiB/s: direct $dt $dt2, captured $ct $ct2"
if [ "${RIG_INTERNET:-1}" = 1 ]; then
  capture off >/dev/null 2>&1; di=$(bench - https://www.gstatic.com/generate_204 40)
  capture on >/dev/null 2>&1; cin=$(bench - https://www.gstatic.com/generate_204 40)
  echo "  real internet (gstatic), direct:   $di"
  echo "  real internet (gstatic), captured: $cin"
fi
echo "  catcher: $(stats)"
capture off -purge >/dev/null 2>&1
fi

echo "== cleanup"
proxy_stop; systemctl stop sp-rig-server 2>/dev/null; rm -f $SP
ip netns del spnet 2>/dev/null; ip route del 192.0.2.0/24 2>/dev/null; sed -i '/# sp-rig$/d' /etc/hosts
echo; echo "passed $pass, failed $fail"; [ "$fail" = 0 ]
