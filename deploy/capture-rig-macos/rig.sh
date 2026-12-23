#!/bin/bash
# Proves macOS host capture end to end in a THROWAWAY macOS VM: it loads pf
# rules, installs a launch daemon and a hidden user, turns pf off and on,
# kills processes, and turns capture on and off for USER. Never on a Mac
# you use: it refuses to run outside a VM or without the marker file.
#
#   sudo touch /etc/secret-proxy-rig-vm                     # once, in the VM
#   sudo deploy/capture-rig-macos/rig.sh GATED DEFAULT USER [keep]
#
# Over ssh run it detached (its network-change step drops the session):
#   sudo nohup deploy/capture-rig-macos/rig.sh GATED DEFAULT USER > /tmp/rig.log 2>&1 &
#
# GATED is a build with -tags capturemac (just build-capture-mac), DEFAULT
# a plain one (it must refuse). "The internet" is the real one: example.com
# unbound, httpbingo.org bound (it echoes headers), both dual-stack. The
# secret is a random throwaway; the proxy says when it swapped (an inject
# line in its log) and the echo shows the placeholder when it didn't.
# A tailnet for -include is a utun this script opens: it hands each TCP
# packet back with its addresses swapped, so a TLS server on this host's
# own utun address answers as the far end, behind an interface that isn't
# the default route's.
set -u
[ "$(sysctl -n kern.hv_vmm_present 2>/dev/null)" = 1 ] || { echo "refusing: not a VM (kern.hv_vmm_present)"; exit 2; }
[ -f /etc/secret-proxy-rig-vm ] || { echo "refusing: /etc/secret-proxy-rig-vm is missing (this script rewires pf; throwaway VMs only)"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ $# -ge 3 ] || { echo "usage: sudo $0 GATED-BINARY DEFAULT-BINARY USER [keep]"; exit 2; }
U=$3; MODE=${4:-}
UH=$(dscl . -read "/Users/$U" NFSHomeDirectory | awk '{print $2}'); S=$UH/sp-rig
D=/usr/local/sp-rig; SP=$D/secret-proxy; SP0=$D/secret-proxy-default
mkdir -p $D; install -m 755 "$1" $SP; install -m 755 "$2" $SP0
A=com.apple/900.secret-proxy-capture; RA=com.apple/100.sp-rig
PH=rig-proxymanagedRIGKEY0000000000000
ALERTS=/tmp/sp-rig-alerts; B=$S/state/bundle.pem; PLOG=$S/proxy.log
FREE=https://example.com/; BOUND=https://httpbingo.org/headers
# The tailnet: this host's utun addresses, the far end's, and their ranges.
T4=100.100.0.2; P4=100.100.0.1; T6=fd7a:115c:a1e0::2; P6=fd7a:115c:a1e0::1
# Another far end, no include probe's address (each range's last but one:
# with T4 cut out, P4 is 100.100.0.0/31's), for a more specific route.
I4=100.100.0.5
TNET="100.64.0.0/10,fd7a:115c:a1e0::/48"; CA=$D/ca.pem
pass=0; fail=0
ok(){ pass=$((pass+1)); echo "  ok    $1"; }
bad(){ fail=$((fail+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; return 0; }
check(){ case "$3" in *"$2"*) ok "$1";; *) bad "$1" "want '$2' in: $(echo "$3" | head -c 300)";; esac; }
as(){ sudo -u "$U" -H "$@"; }
ucurl(){ as curl -sS -m 10 "$@" 2>&1; }
stats(){ python3 -c "import socket;s=socket.create_connection(('127.0.0.1',3129),2);print(s.makefile().readline().strip())" 2>/dev/null; }
cstat(){ stats | python3 -c "import json,sys;print(json.load(sys.stdin)['$1'])" 2>/dev/null; }
loaded(){ pfctl -a $A -s nat 2>/dev/null | grep -q rdr; }
waitfor(){ local n=$(( $1 * 10 )); shift; for _ in $(seq 1 $n); do "$@" && return 0; sleep 0.1; done; return 1; }
alerts(){ tr '\n' ' ' < $ALERTS 2>/dev/null; }
injects(){ grep -c '"inject"' $PLOG 2>/dev/null; }
# swapped LABEL CURL-ARGS: the request reached the proxy and was swapped
# (to $BOUND, or to $URL when set)
# (an inject line; the echo can't tell, since the proxy writes the
# placeholder back over a real value echoed in a body).
swapped(){ local l=$1; shift; local n0; n0=$(injects); local out; out=$(ucurl -o /dev/null -w '%{http_code}' --cacert $B -H "Authorization: Bearer $PH" "$@" "${URL:-$BOUND}")
  if [ "$(injects)" -gt "$n0" ] && [ "$out" = 200 ]; then ok "$l"; else bad "$l" "status $out, injects $n0 -> $(injects)"; fi; }
# direct LABEL CURL-ARGS: it went straight to the host, placeholder and all.
direct(){ local l=$1; shift; local n0; n0=$(injects); local out; out=$(ucurl -H "Authorization: Bearer $PH" "$@" "${URL:-$BOUND}")
  if [ "$(injects)" = "$n0" ] && [[ "$out" == *"$PH"* ]]; then ok "$l"; else bad "$l" "injects $n0 -> $(injects): $(echo "$out" | head -c 150)"; fi; }
capture(){ SUDO_UID=$(id -u "$U") SUDO_USER=$U $SP capture "$@"; }
job(){ launchctl print system/local.secret-proxy-capture >/dev/null 2>&1; }
supid(){ pgrep -f "secret-proxy-capture capture supervise" | head -1; }
catpid(){ pgrep -f "secret-proxy-capture capture serve" | head -1; }
has6(){ route -n get -inet6 2606:4700::1 >/dev/null 2>&1; }

proxy_start(){
  as sh -c "nohup $SP -state $S/state serve >>$PLOG 2>&1 &"
  waitfor 5 curl -fs -m 1 -o /dev/null http://127.0.0.1:3128/capture/hosts; }
tailnet_up(){
  if [ ! -f $D/srv.pem ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout $D/ca.key -out $CA -days 30 -subj "/CN=sp-rig-root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -keyout $D/srv.key -out $D/srv.csr -subj "/CN=inc.test" 2>/dev/null
    printf "subjectAltName=DNS:inc.test,DNS:inc6.test,DNS:incfree.test\nextendedKeyUsage=serverAuth\n" > $D/srv.ext
    openssl x509 -req -sha256 -in $D/srv.csr -CA $CA -CAkey $D/ca.key -CAcreateserial -out $D/srv.pem -days 30 -extfile $D/srv.ext 2>/dev/null
    chmod 644 $D/*.pem
  fi
  tailnet_down; rm -f $D/utun
  nohup python3 -c '
import socket,sys
s=socket.socket(socket.PF_SYSTEM,socket.SOCK_DGRAM,socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control") # unit 0: the next free utun
open(sys.argv[1],"w").write(s.getsockopt(socket.SYSPROTO_CONTROL,2,16).rstrip(b"\0").decode()) # UTUN_OPT_IFNAME
while True:
    p=bytearray(s.recv(65536)); ip=p[4:]
    if ip[0]>>4==4 and ip[9]==6: ip[12:16],ip[16:20]=ip[16:20],ip[12:16]
    elif ip[0]>>4==6 and ip[6]==6: ip[8:24],ip[24:40]=ip[24:40],ip[8:24]
    else: continue
    s.send(p[:4]+ip)' $D/utun >/dev/null 2>&1 &
  waitfor 5 test -s $D/utun || return 1; UT=$(cat $D/utun)
  # As a tailnet client sets its utun up: its own address, a route for the range.
  ifconfig "$UT" inet $T4 $T4 up; route -q -n add -net 100.64.0.0/10 -interface "$UT" >/dev/null
  ifconfig "$UT" inet6 $T6 prefixlen 128; route -q -n add -inet6 fd7a:115c:a1e0::/48 -interface "$UT" >/dev/null
  sed -i '' '/# sp-rig$/d' /etc/hosts
  printf "$P4 inc.test incfree.test # sp-rig\n$I4 inc2.test # sp-rig\n$P6 inc6.test # sp-rig\n" >> /etc/hosts
  nohup python3 -c '
import http.server,ssl,socket,json,socketserver,sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(s,*a): pass
    def do_GET(s):
        b=json.dumps({"authorization":s.headers.get("Authorization",""),"peer":s.client_address[0]}).encode()+b"\n"
        s.send_response(200); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
class S(socketserver.ThreadingMixIn,http.server.HTTPServer):
    address_family=socket.AF_INET6; daemon_threads=True
    def server_bind(s): s.socket.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); super().server_bind()
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1]+"/srv.pem",sys.argv[1]+"/srv.key")
v=S(("::",443),H); v.socket=c.wrap_socket(v.socket,server_side=True); v.serve_forever()' $D >/dev/null 2>&1 &
  waitfor 5 sh -c "curl -fs -m 2 --cacert $CA -o /dev/null https://incfree.test/"; }
tailnet_down(){ pkill -f "com.apple.net.utun_control"; pkill -f "IPV6_V6ONLY"; sed -i '' '/# sp-rig$/d' /etc/hosts; }
listener(){ lsof -nP -iTCP:3128 -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $3}' | sort -u; }
proxy_stop(){ pkill -u "$U" -f "$SP -state $S/state serve"; waitfor 10 sh -c '[ -z "$(lsof -nP -iTCP:3128 -sTCP:LISTEN 2>/dev/null)" ]'; }

exec < /dev/null
cd /tmp || exit 1 # nobody, the squatter below, can't read the caller's directory
echo "== setup"
capture off -purge >/dev/null 2>&1; pfctl -a $RA -F all >/dev/null 2>&1
# A run cut short in the pf cases leaves pf on, the table limit or its own main ruleset.
echo "set limit table-entries 200000" | pfctl -mO -f - 2>/dev/null; pfctl -f /etc/pf.conf 2>/dev/null; pfctl -d >/dev/null 2>&1
PFWAS=$(pfctl -s info 2>/dev/null | awk '/^Status:/{print $2}') # after a leftover capture (keep) is off
proxy_stop 2>/dev/null
as mkdir -p $S/state $S/store; chmod 700 $S/store
as tee $S/state/config.json >/dev/null <<C
{"listen":"127.0.0.1:3128","store":"dir:$S/store","extra_roots":["$CA"],
 "secrets":[{"name":"RIG_KEY","placeholder":"$PH","hosts":["httpbingo.org","inc.test","inc2.test","inc6.test"],"headers":["Authorization"]}]}
C
tailnet_up || { echo "the rig's tailnet (utun) didn't come up"; exit 1; }
as $SP -state $S/state init >/dev/null 2>&1
head -c 18 /dev/urandom | base64 | tr -d '/+=' | sed 's/^/rig-REAL-/' | as $SP -state $S/state set RIG_KEY >/dev/null
proxy_start || { echo "the rig's proxy didn't start: $PLOG"; exit 1; }
check "the internet answers (direct)" "200" "$(ucurl -o /dev/null -w '%{http_code}' $FREE)"
route -n get $P4 | grep -q "interface: $UT" && route -n get -inet6 $P6 | grep -q "interface: $UT" && ok "the tailnet routes by $UT, not the default route" || bad "tailnet route" "$(route -n get $P4 | grep interface)"
URL=https://inc.test/ direct "the tailnet answers over IPv4 (direct)" --cacert $CA
URL=https://inc6.test/ direct "and over IPv6" --cacert $CA
has6 && V6=captured || V6=no-route
echo "  (IPv6 route: $V6)"
rm -f $ALERTS; touch $ALERTS; chmod 666 $ALERTS

echo "== the default build refuses"
check "default build: try refuses with the gate" "-tags capturemac" "$(SUDO_UID=$(id -u "$U") $SP0 capture try 2>&1)"
check "default build: on refuses" "-tags capturemac" "$(SUDO_UID=$(id -u "$U") $SP0 capture on 2>&1)"
loaded && bad "the default build loaded rules" || ok "and loaded nothing"
check "default build: status works" "capture: off" "$(as $SP0 capture status)"

if [ "$MODE" = keep ]; then capture on -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS"; echo "left on, to poke at. Run the rig again to clean up."; exit 0; fi

echo "== off: nothing captured"
check "status says off" "capture: off" "$(as $SP capture status)"
direct "bound host direct: the placeholder arrives as-is"
check "without sudo: says to use sudo" "run it with sudo" "$(as $SP capture on 2>&1)"
check "from a root shell: says why not" "SUDO_UID isn't set" "$(env -u SUDO_UID $SP capture on 2>&1)"

echo "== try: on, then it reverts by itself"
# Under umask 077, over a config directory an earlier run left 0700: the
# catcher still reads its config.
[ -d /etc/secret-proxy ] && chmod 700 /etc/secret-proxy
out=$(umask 077; capture try 25s 2>&1); check "try turns it on (umask 077)" "on trial" "$out"
check "both families verdicts" "IPv4: captured, IPv6: $V6" "$out"
loaded && ok "rules loaded" || bad "rules loaded"
check "status: on trial" "on trial" "$(as $SP capture status)"
[ -e /Library/LaunchDaemons/local.secret-proxy-capture.plist ] && bad "a trial wrote the boot-time plist" || ok "a trial isn't in /Library/LaunchDaemons (a reboot leaves it off)"
swapped "bound IPv4 swapped under trial" -4
waitfor 40 sh -c "! pfctl -a $A -s nat 2>/dev/null | grep -q rdr" && ok "auto-revert: rules gone without a confirm" || bad "auto-revert"
waitfor 5 sh -c '! pgrep -f "secret-proxy-capture capture supervise" >/dev/null' && ok "and the daemon is gone (exit 0: launchd doesn't restart it)" || bad "daemon still runs after the trial"
check "after the revert: status off" "capture: off" "$(as $SP capture status)"
direct "after the revert: direct again"
check "confirm after the revert says so" "no capture try to confirm" "$(capture confirm 2>&1)"

echo "== try + confirm"
capture try 60s -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" >/dev/null 2>&1
check "confirm keeps it" "confirmed" "$(capture confirm 2>&1)"
[ -e /Library/LaunchDaemons/local.secret-proxy-capture.plist ] && [ ! -e /var/run/local.secret-proxy-capture.plist ] && ok "confirmed: boot-time plist, no trial plist" || bad "confirmed: plists"
check "try on a confirmed capture is refused" "already on and confirmed" "$(capture try 2>&1)"
waitfor 20 loaded || bad "rules back after confirm"
waitfor 30 sh -c "$SP capture status | grep -q 'IPv4: captured'"

echo "== what is taken, what is left alone"
swapped "bound IPv4, no HTTPS_PROXY: swapped" -4
if [ $V6 = captured ]; then swapped "bound IPv6: swapped" -6; fi
a=$(cstat passthrough)
check "unbound IPv4 passes through" "200" "$(ucurl -4 -o /dev/null -w '%{http_code}' $FREE)"
if [ $V6 = captured ]; then check "unbound IPv6 passes through" "200" "$(ucurl -6 -o /dev/null -w '%{http_code}' $FREE)"; fi
[ "$(cstat passthrough)" -gt "$a" ] && ok "the catcher counted them" || bad "passthrough not counted" "$(stats)"
# github.com has no HTTP/3: a host that has (example.com) goes over QUIC,
# UDP, which capture never takes (measured: nscurl to it adds nothing).
a=$(cstat captured); as nscurl -o /dev/null https://github.com/ >/dev/null 2>&1; b=$(cstat captured)
[ "$b" -gt "$a" ] && ok "a Network.framework client (nscurl) over TCP is captured" || bad "nscurl over TCP was not captured ($a -> $b)"
pfctl -a $A -s rules 2>/dev/null | grep route-to | grep -q " on en0 " && ok "route-to only on the default route's interface (en0)" || bad "route-to interface" "$(pfctl -a $A -s rules 2>/dev/null | grep route-to)"
check "bound host without the proxy's CA: TLS fails, nothing leaks" "certificate" "$(ucurl -H "Authorization: Bearer $PH" $BOUND)"
check "explicit proxy still works under capture" "200" "$(ucurl -x http://127.0.0.1:3128 --cacert $B -o /dev/null -w '%{http_code}' $BOUND)"
a=$(cstat captured)
curl -sS -m 8 -o /dev/null $FREE; sudo -u nobody curl -sS -m 8 -o /dev/null $FREE 2>/dev/null
as curl -s -m 2 -o /dev/null https://127.0.0.1/; as curl -s -m 2 -o /dev/null https://10.255.255.1/; as curl -s -m 3 -o /dev/null http://example.com/
[ "$(cstat captured)" = "$a" ] && ok "root, nobody, loopback, private and port 80 are not captured" || bad "something else was captured" "$a -> $(stats)"
own=$(ipconfig getifaddr en0 2>/dev/null)
if [ -n "$own" ]; then a=$(cstat captured); as curl -s -m 2 -o /dev/null "https://$own/"; [ "$(cstat captured)" = "$a" ] && ok "this host's own address ($own) is not captured" || bad "own address captured"; fi
cu=$(id -u _secret-proxy-capture 2>/dev/null)
[ -n "$cu" ] && [ "$cu" -lt 500 ] && [ "$(dscl . -read /Users/_secret-proxy-capture IsHidden 2>/dev/null | awk '{print $2}')" = 1 ] && ok "the catcher's own hidden user ($cu)" || bad "catcher user" "$cu"
[ "$(ps -o user= -p "$(catpid)" | tr -d ' ')" = _secret-proxy-capture ] && ok "the catcher runs as it" || bad "catcher runs as $(ps -o user= -p "$(catpid)")"
[ "$(stat -f '%Su %Lp' /Library/PrivilegedHelperTools/secret-proxy-capture)" = "root 755" ] && ok "the daemon's binary is root's, under a root-only path" || bad "binary owner/mode"
grep -q SECRET_PROXY_EVENT /etc/secret-proxy/capture.json && bad "the alert command is in the world-readable config" || ok "the alert command is not in the world-readable config"
[ "$(stat -f %Lp /etc/secret-proxy/capture-alert.json)" = 600 ] && ok "the alert command's file is root's alone" || bad "capture-alert.json mode"
pfctl -a $A -s rules 2>/dev/null | grep -q tos && bad "a tos bypass rule is loaded" || ok "no tos bypass rule"

# doctor before any -include: the tailnet's IPv4 host can be included,
# its IPv6 host can't (macOS takes IPv6 only by the default route).
doc=$(as $SP -state $S/state doctor 2>&1)
l=$(echo "$doc" | grep "swap RIG_KEY for inc.test:")
[[ "$l" == *"capture on -include 100.100.0.1/32"* ]] && ok "doctor before -include: the tailnet's IPv4 host gets the -include command" || bad "doctor before -include: inc.test" "$l"
l=$(echo "$doc" | grep "swap RIG_KEY for inc6.test:")
[[ "$l" == *HTTPS_PROXY* && "$l" != *"capture on -include"* ]] && ok "doctor before -include: the tailnet's IPv6 host gets HTTPS_PROXY alone" || bad "doctor before -include: inc6.test" "$l"
echo "== -include: a tailnet on $UT, which isn't the default route"
check "on -include says so" "warning: -include 100.64.0.0/10" "$(capture on -include $TNET 2>&1)"
waitfor 30 sh -c "$SP capture status | grep -q 'IPv4: captured'"
check "status lists it" "also captures (-include)" "$(as $SP capture status)"
# doctor: the tailnet's IPv6 host isn't taken (IPv6 only by the default
# route), so an -include can't help it; its IPv4 host is taken.
doc=$(as $SP -state $S/state doctor 2>&1)
l=$(echo "$doc" | grep "swap RIG_KEY for inc6.test:")
case "$l" in *"another interface"*HTTPS_PROXY*) [[ "$l" == *"capture on -include"* ]] && bad "doctor names -include for the tailnet's IPv6 host" "$l" || ok "doctor: the tailnet's IPv6 host gets HTTPS_PROXY, not -include";;
  *) bad "doctor: the tailnet's IPv6 host" "$l";; esac
echo "$doc" | grep -q "swap RIG_KEY for inc.test:" && bad "doctor warns for the tailnet's IPv4 host, which is taken" "$(echo "$doc" | grep 'inc.test:')" || ok "doctor: quiet for the tailnet's IPv4 host"
a=$(cstat own_passed)
URL=https://inc.test/ swapped "bound host on the tailnet, IPv4: swapped" -4
[ "$(cstat own_passed)" -gt "$a" ] && ok "the proxy's own upstream there was handed back, no loop" || bad "the proxy's upstream wasn't handed back" "$(stats)"
# Only meaningful while IPv6 is captured at all (an IPv6 default route).
if [ $V6 = captured ]; then URL=https://inc6.test/ direct "bound host on the tailnet, IPv6: direct (only the default route's IPv6 is taken)" -6 --cacert $CA
else echo "  skip  tailnet IPv6 (no IPv6 default route, nothing to compare)"; fi
a=$(cstat passthrough)
check "unbound host on the tailnet passes through" '"authorization": ""' "$(ucurl --cacert $CA https://incfree.test/)"
[ "$(cstat passthrough)" -gt "$a" ] && ok "through the catcher" || bad "the unbound tailnet host wasn't passed through" "$(stats)"
a=$(cstat captured)
curl -sS -m 8 --cacert $CA -o /dev/null https://incfree.test/; sudo -u nobody curl -sS -m 8 --cacert $CA -o /dev/null https://incfree.test/
[ "$(cstat captured)" = "$a" ] && ok "root and nobody reaching the tailnet are not captured" || bad "another user's tailnet connection was captured" "$a -> $(stats)"
check "this host's own tailnet address answers" "200" "$(ucurl -k -o /dev/null -w '%{http_code}' https://$T4/)"
[ "$(cstat captured)" = "$a" ] && ok "and is not captured" || bad "this host's own tailnet address was captured" "$a -> $(stats)"
pfctl -a $A -s rules 2>/dev/null | grep -q "on $UT route-to (lo0 127.0.0.1) inet .* to <sp_incl4> port = 443 user = $(id -u "$U")" && ok "the tailnet's rule: on $UT, the include table only" || bad "include rule" "$(pfctl -a $A -s rules 2>/dev/null | grep route-to)"
PROBERULE="on $UT route-to (lo0 127.0.0.1) inet .* to <sp_inclprobe> port = 443 user = $(id -u "$U") group = $(id -g _secret-proxy-capture)"
pfctl -a $A -s rules 2>/dev/null | grep -q "$PROBERULE" && ok "the include probe's rule: the catcher's group only" || bad "include probe rule" "$(pfctl -a $A -s rules 2>/dev/null | grep route-to)"
PA=$(pfctl -a $A -t sp_inclprobe -T show 2>/dev/null | tr -d ' ' | head -1)
case "$PA" in 100.*) ok "the include probe's address is on the tailnet ($PA)";; *) bad "include probe address" "$PA";; esac
waitfor 30 sh -c "$SP capture status | grep -q 'include off the default route: captured'" && ok "status: the include probe passes" || bad "status: include probe" "$(as $SP capture status)"
check "status names the interface the included ranges are taken on" "include off the default route: captured on $UT" "$(as $SP capture status)"
# doctor reads where the include rule is: a more specific route inside the
# range, by another utun the include probe never dials, goes direct.
nohup python3 -c '
import socket,sys,time
s=socket.socket(socket.PF_SYSTEM,socket.SOCK_DGRAM,socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
open(sys.argv[1],"w").write(s.getsockopt(socket.SYSPROTO_CONTROL,2,16).rstrip(b"\0").decode())
time.sleep(3600)' $D/utun2 >/dev/null 2>&1 &
U2PID=$!
if waitfor 5 test -s $D/utun2; then
  UT2=$(cat $D/utun2); ifconfig "$UT2" inet 100.100.9.2 100.100.9.2 up; route -q -n add -host $I4 -interface "$UT2" >/dev/null
  sleep 3 # the daemon reloads on the route change: the include rule stays on $UT alone
  pfctl -a $A -s rules 2>/dev/null | grep -q "on $UT2 " && bad "the include rule went on $UT2: the case tests nothing" "$(pfctl -a $A -s rules 2>/dev/null | grep route-to)" || ok "the include rule stays off $UT2"
  l=$(as $SP -state $S/state doctor 2>&1 | grep "swap RIG_KEY for inc2.test:")
  [[ "$l" == *"by $UT2"*"doesn't take the included ranges on"*HTTPS_PROXY* && "$l" != *"capture on -include"* ]] && ok "doctor: an included host routed by an interface the include rule isn't on gets HTTPS_PROXY" || bad "doctor: inc2.test by $UT2" "$l"
  # In pf's states, not the catcher's counters: those also count whatever
  # USER's own session sends meanwhile.
  redirected(){ pfctl -s states 2>/dev/null | grep -F "$1:443" | grep -q "127.0.0.1:3129"; }
  ucurl -o /dev/null --cacert $B https://inc.test/ >/dev/null
  redirected $P4 && ok "pf's states show a redirected connection (by $UT)" || bad "pf's states don't show a redirected connection: the next case tests nothing" "$(pfctl -s states 2>/dev/null | grep -F $P4)"
  ucurl -m 3 -o /dev/null --cacert $CA https://inc2.test/ >/dev/null
  redirected $I4 && bad "the connection by $UT2 was captured" "$(pfctl -s states 2>/dev/null | grep -F $I4)" || ok "and none by $UT2: doctor is right"
  as $SP -state $S/state doctor 2>&1 | grep -q "swap RIG_KEY for inc.test:" && bad "doctor warns for inc.test, still on $UT" || ok "doctor: quiet for inc.test meanwhile"
  route -q -n delete -host $I4 >/dev/null
  as $SP -state $S/state doctor 2>&1 | grep -q "swap RIG_KEY for inc2.test:" && bad "doctor still warns for inc2.test once its route is back on $UT" || ok "doctor: quiet for inc2.test once the route is back"
else bad "a second utun for the more specific route didn't come up"; fi
kill $U2PID 2>/dev/null; rm -f $D/utun2
echo "== the tailnet's captured path breaks: it goes direct, no hang (simulated: the catcher's SYNs from this host's tailnet address dropped)"
: > $ALERTS
echo "block drop in quick on lo0 inet proto tcp from $T4 to 127.0.0.1 port 3129" | pfctl -a $RA -f - 2>/dev/null
waitfor 45 grep -q include-direct $ALERTS && ok "alert: include-direct" || bad "alert: include-direct" "$(alerts)"
out=$(as $SP capture status); check "status: the include path direct" "include off the default route: direct" "$out"; check "status: IPv4 still captured" "IPv4: captured" "$out"
pfctl -a $A -s rules 2>/dev/null | grep -q "to <sp_incl4>" && bad "the tailnet's rule outlived the include probe's failure" || ok "the tailnet's rule is gone"
pfctl -a $A -s rules 2>/dev/null | grep -q "$PROBERULE" && ok "the include probe's rule stays, to see the path come back" || bad "the include probe's rule is gone"
l=$(as $SP -state $S/state doctor 2>&1 | grep "swap RIG_KEY for inc.test:")
[[ "$l" == *"probe finds that path broken"*HTTPS_PROXY* && "$l" != *"capture on -include"* ]] && ok "doctor: the included tailnet host gone direct gets HTTPS_PROXY" || bad "doctor while the include path is direct: inc.test" "$l"
# The reflector answers any tailnet address with the local TLS server.
a=$(cstat captured)
check "a plain connection to the probe's address goes out (not the probe's group)" "200" "$(ucurl -k -o /dev/null -w '%{http_code}' "https://$PA/")"
[ "$(cstat captured)" = "$a" ] && ok "and isn't captured" || bad "a plain connection to the probe's address was captured" "$a -> $(stats)"
t0=$(python3 -c 'import time;print(time.time())')
URL=https://inc.test/ direct "bound host on the tailnet: direct with the placeholder, not a hang" -4 --cacert $CA
ms=$(python3 -c "import time;print(int((time.time()-$t0)*1000))"); [ "$ms" -lt 5000 ] && ok "and at once ($ms ms)" || bad "the tailnet took $ms ms"
swapped "bound host by the default route: still swapped" -4
pfctl -a $RA -F all >/dev/null 2>&1
waitfor 60 grep -q include-back $ALERTS && ok "alert: include-back once the path works" || bad "alert: include-back" "$(alerts)"
URL=https://inc.test/ swapped "bound host on the tailnet: swapped again" -4
as $SP -state $S/state doctor 2>&1 | grep -q "swap RIG_KEY for inc.test:" && bad "doctor still warns for inc.test after include-back" || ok "doctor: quiet for inc.test after include-back"
: > $ALERTS
echo "== the probe takes IPv4 out: the tailnet goes direct too (simulated: the catcher's IPv4 SYNs dropped)"
: > $ALERTS
echo "block drop in quick on lo0 inet proto tcp from ! 127.0.0.0/8 to 127.0.0.1 port 3129" | pfctl -a $RA -f - 2>/dev/null
waitfor 45 grep -q ipv4-direct $ALERTS && ok "alert: ipv4-direct" || bad "alert: ipv4-direct" "$(alerts)"
pfctl -a $A -s rules 2>/dev/null | grep -q sp_incl4 && bad "the tailnet's rule outlived IPv4's take-out" || ok "the tailnet's rule is gone"
URL=https://inc.test/ direct "bound host on the tailnet: direct, placeholder" -4 --cacert $CA
# With IPv6 still captured, capture counts as on: doctor names the bound
# host's IPv4 address, on the default route, which goes direct.
if [ $V6 = captured ]; then
  direct "bound host over IPv4: direct, placeholder" -4
  l=$(as $SP -state $S/state doctor 2>&1 | grep "swap RIG_KEY for httpbingo.org:")
  [[ "$l" == *"sends IPv4 direct"*HTTPS_PROXY* ]] && ok "doctor: IPv4 direct while IPv6 is captured: the bound host's IPv4 gets HTTPS_PROXY" || bad "doctor while IPv4 is direct: httpbingo.org" "$l"
else
  echo "  skip  doctor while IPv4 is direct: IPv6 isn't captured here, so capture is off then"
fi
pfctl -a $RA -F all >/dev/null 2>&1
waitfor 60 grep -q ipv4-back $ALERTS && ok "alert: ipv4-back" || bad "alert: ipv4-back" "$(alerts)"
URL=https://inc.test/ swapped "bound host on the tailnet: swapped again" -4
as $SP -state $S/state doctor 2>&1 | grep -q "swap RIG_KEY for httpbingo.org:" && bad "doctor still warns for httpbingo.org after ipv4-back" || ok "doctor: quiet for httpbingo.org after ipv4-back"
capture on -include '' >/dev/null 2>&1
grep -q 100.64 /etc/secret-proxy/capture.json && bad "-include '' didn't clear it" || ok "-include '' clears it"
waitfor 30 sh -c "$SP capture status | grep -q 'IPv4: captured'"
URL=https://inc.test/ direct "cleared: the tailnet goes direct" -4 --cacert $CA
: > $ALERTS

echo "== network change under capture (en0 down/up, DHCP renew)"
# en0 is the guest's only link: a driver (ssh) would lose its session, so run
# the rig detached (nohup) when it reaches this step. Sleep/wake can't be run
# here: a guest refuses `pmset sleepnow` (error 0xe00002e2); a Parallels
# suspend/resume from the host is the closest, by hand.
netok(){ waitfor 30 sh -c "$SP capture status | grep -q 'IPv4: captured'" && { [ $V6 != captured ] || waitfor 30 sh -c "$SP capture status | grep -q 'IPv6: captured'"; } && ok "$1: status captured" || bad "$1: status" "$(as $SP capture status)"
  loaded && ok "$1: rules loaded" || bad "$1: rules"; swapped "$1: bound IPv4 swapped" -4
  if [ $V6 = captured ]; then swapped "$1: bound IPv6 swapped" -6; fi; }
: > $ALERTS
trap '' HUP # a dead ssh session must not leave en0 down
ifconfig en0 down; sleep 4; ifconfig en0 up
waitfor 60 sh -c 'route -n get default >/dev/null 2>&1'; sleep 5
netok "after en0 down/up"
ipconfig set en0 DHCP; sleep 8
netok "after DHCP renew"
[ -s $ALERTS ] && bad "network change raised an alert" "$(alerts)" || ok "no alert from the network change"
: > $ALERTS

echo "== proxy down, and a squatter on its port"
proxy_stop
direct "proxy down: a bound host goes direct with the placeholder" --cacert $B
waitfor 25 grep -q proxy-down $ALERTS && ok "alert: proxy-down (run as $U in its session)" || bad "alert: proxy-down" "$(alerts)"
check "status names it" "NOT answering" "$(as $SP capture status)"
sudo -u nobody python3 -c "
import http.server,json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        b=json.dumps({'v':1,'hosts':['*:443']}).encode(); s.send_response(200); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_CONNECT(s): open('/tmp/sp-rig-squat','a').write('CONNECT\\n'); s.send_response(200); s.end_headers()
    def log_message(s,*a): pass
# macOS refuses another uid's bind while the proxy's TIME_WAIT sockets
# last (up to 30 s): retry until it gets the port.
import time
for _ in range(90):
    try:
        srv=http.server.HTTPServer(('127.0.0.1',3128),H); break
    except OSError: time.sleep(0.5)
srv.serve_forever()" & squat=$!
waitfor 50 sh -c '[ "$(lsof -nP -iTCP:3128 -sTCP:LISTEN 2>/dev/null | awk "NR>1{print \$3}")" = nobody ]' && ok "nobody holds the proxy's port" || bad "the squatter didn't get the port" "$(listener)"
sleep 3
check "a proxy port held by another user is not believed" "NOT answering" "$(as $SP capture status)"
check "and gets nothing: unbound hosts still go to their address" "200" "$(ucurl -o /dev/null -w '%{http_code}' $FREE)"
[ -e /tmp/sp-rig-squat ] && bad "the squatter received a captured connection" || ok "the squatter received nothing"
kill $squat 2>/dev/null; pkill -u nobody -f HTTPServer 2>/dev/null; rm -f /tmp/sp-rig-squat; sleep 0.5
proxy_start
waitfor 15 grep -q proxy-up $ALERTS && ok "alert: proxy-up" || bad "alert: proxy-up" "$(alerts)"
swapped "proxy back: swapped again" -4

if [ $V6 = captured ]; then
echo "== IPv6's captured path breaks (simulated: catcher's IPv6 SYNs dropped, as behind an exit node)"
: > $ALERTS
echo "block drop in quick on lo0 inet6 proto tcp from ! ::1 to ::1 port 3129" | pfctl -a $RA -f - 2>/dev/null
waitfor 45 grep -q ipv6-direct $ALERTS && ok "alert: ipv6-direct" || bad "alert: ipv6-direct" "$(alerts)"
check "status: IPv6 direct, IPv4 captured" "IPv4: captured, IPv6: direct" "$(as $SP capture status)"
pfctl -a $A -s rules 2>/dev/null | grep inet6 | grep route-to | grep -q 2001:db8::1 && ok "IPv6 route-to narrowed to the probe's address" || bad "IPv6 rules" "$(pfctl -a $A -s rules 2>/dev/null | grep inet6)"
t0=$(python3 -c 'import time;print(time.time())')
check "IPv6 443 goes direct and works" "200" "$(ucurl -6 -o /dev/null -w '%{http_code}' $FREE)"
echo "        ($(python3 -c "import time;print(int((time.time()-$t0)*1000))") ms)"
direct "bound IPv6 direct: placeholder (his rule: proxy path down = direct)" -6 --cacert $B
swapped "bound IPv4 still swapped" -4
pfctl -a $RA -F all >/dev/null 2>&1
waitfor 60 grep -q ipv6-back $ALERTS && ok "alert: ipv6-back once the path works" || bad "alert: ipv6-back" "$(alerts)"
swapped "bound IPv6 swapped again" -6
fi

echo "== pf turned off on purpose: not fought"
CLOG=/var/log/secret-proxy-capture.log
# once ALERT: it came, and just once.
once(){ [ "$(grep -c "^$1\$" $ALERTS)" = 1 ] && ok "one $1 alert" || bad "one $1 alert" "$(alerts)"; }
: > $ALERTS; l0=$(wc -l < $CLOG)
pfctl -d >/dev/null 2>&1
waitfor 20 grep -q rules-lost $ALERTS && ok "alert: rules-lost" || bad "alert: rules-lost" "$(alerts)"
sleep 12
pfctl -s info | grep -q "Status: Disabled" && ok "pf left disabled (not re-enabled behind the admin's back)" || bad "pf was re-enabled"
check "status says not in effect" "NOT IN EFFECT" "$(as $SP capture status)"
tok=$(pfctl -E 2>&1 | awk '/Token/{print $3}')
waitfor 20 grep -q rules-back $ALERTS && ok "alert: rules-back once pf is on again" || bad "alert: rules-back" "$(alerts)"
swapped "captured again" -4
once rules-lost; once rules-back
# Emptied on purpose, so nothing is "lost" from the anchor on the way back.
tail -n +"$((l0+1))" $CLOG | grep -q "the anchor lost its rules" && bad "the recovery loaded the rules twice" "$(tail -n +"$((l0+1))" $CLOG | grep 'the anchor lost')" || ok "the recovery loaded the rules once"

echo "== pf comes back, but the rules don't load: still lost until they do (pf's own table limit too low for them)"
: > $ALERTS
pfctl -d >/dev/null 2>&1
waitfor 20 grep -q rules-lost $ALERTS && ok "alert: rules-lost" || bad "alert: rules-lost" "$(alerts)"
lim=$(pfctl -s memory 2>/dev/null | awk '/^table-entries/{print $4}')
echo "set limit table-entries 1" | pfctl -mO -f - 2>/dev/null
tok2=$(pfctl -E 2>&1 | awk '/Token/{print $3}')
# As if a flush had failed: rules left in the anchor don't come back to life.
# "from ! 127.0.0.0/8" as capture's own: without it pf swallows the
# watchdog's connections to the catcher's port too.
echo "rdr on lo0 inet proto tcp from ! 127.0.0.0/8 to 192.0.2.1 port 443 -> 127.0.0.1 port 3129" | pfctl -a $A -f - 2>/dev/null
loaded && ok "rules left in the anchor" || bad "no rules left in the anchor: nothing simulated"
sleep 12 # a check every 10 s: one or two fail (three start the catcher over)
[ -n "$lim" ] && pfctl -s info 2>/dev/null | grep -q "Status: Enabled" && ! loaded && ok "pf is on again and the anchor is empty" || bad "pf off, or rules in the anchor" "$(pfctl -a $A -s nat 2>/dev/null)"
grep -q rules-back $ALERTS && bad "rules-back while the rules aren't in" "$(alerts)" || ok "no rules-back yet"
check "status still says not in effect" "NOT IN EFFECT" "$(as $SP capture status)"
direct "meanwhile direct: placeholder" -4 --cacert $B
echo "set limit table-entries $lim" | pfctl -mO -f - 2>/dev/null
waitfor 20 grep -q rules-back $ALERTS && ok "alert: rules-back once they load" || bad "alert: rules-back" "$(alerts)"
swapped "captured again" -4
once rules-lost; once rules-back

echo "== another main ruleset, then Apple's again"
: > $ALERTS
echo "pass all" | pfctl -f - 2>/dev/null
waitfor 20 grep -q rules-lost $ALERTS && ok "alert: rules-lost" || bad "alert: rules-lost" "$(alerts)"
check "status says not in effect" "NOT IN EFFECT" "$(as $SP capture status)"
direct "meanwhile direct: placeholder" -4 --cacert $B
pfctl -f /etc/pf.conf 2>/dev/null
waitfor 20 grep -q rules-back $ALERTS && ok "alert: rules-back" || bad "alert: rules-back" "$(alerts)"
# The probes may see the break before the pf check does, and take the
# families out: they come back by their own rounds.
waitfor 60 sh -c "$SP capture status | grep -q 'IPv4: captured'" && ok "status: IPv4 captured" || bad "status after the ruleset came back" "$(as $SP capture status)"
if [ $V6 = captured ]; then waitfor 60 sh -c "$SP capture status | grep -q 'IPv6: captured'" && ok "status: IPv6 captured" || bad "status after the ruleset came back: IPv6" "$(as $SP capture status)"; fi
swapped "captured again" -4
once rules-lost; once rules-back
for t in "$tok" "$tok2"; do [ -n "$t" ] && pfctl -X "$t" >/dev/null 2>&1; done

echo "== deaths: fail open"
: > $ALERTS
p=$(catpid); t0=$(python3 -c 'import time;print(time.time())'); kill -KILL "$p"
waitfor 5 sh -c "! pfctl -a $A -s nat 2>/dev/null | grep -q rdr" && ok "catcher SIGKILL: rules gone in $(python3 -c "import time;print(int((time.time()-$t0)*1000))") ms (polling pfctl)" || bad "rules outlived the catcher"
waitfor 10 loaded && ok "catcher restarted, rules back" || bad "catcher not restarted"
waitfor 10 grep -q stopped $ALERTS && ok "alert: stopped" || bad "alert: stopped" "$(alerts)"
l0=$(wc -l < /var/log/secret-proxy-capture.log)
p=$(supid); t0=$(python3 -c 'import time;print(time.time())'); kill -KILL "$p"
waitfor 5 sh -c "! pfctl -a $A -s nat 2>/dev/null | grep -q rdr" && ok "supervisor SIGKILL: the flusher emptied the anchor in $(python3 -c "import time;print(int((time.time()-$t0)*1000))") ms" || bad "rules outlived the supervisor"
tail -n +"$((l0+1))" /var/log/secret-proxy-capture.log | grep -q "flusher: the supervisor is gone: anchor emptied" && ok "and it was the flusher (it outlived the job)" || bad "the flusher didn't flush: launchd's restart did"
waitfor 15 sh -c "pfctl -a $A -s nat 2>/dev/null | grep -q rdr" && ok "launchd restarted the job, rules back" || bad "job not restarted"
waitfor 20 sh -c "$SP capture status | grep -q 'IPv4: captured'"
p=$(supid); t0=$(python3 -c 'import time;print(time.time())'); kill -STOP "$p"
waitfor 8 sh -c "! pfctl -a $A -s nat 2>/dev/null | grep -q rdr" && ok "supervisor stopped: no beat, anchor emptied in $(python3 -c "import time;print(int((time.time()-$t0)*1000))") ms" || bad "a stopped supervisor kept the rules"
check "meanwhile direct" "200" "$(ucurl -o /dev/null -w '%{http_code}' $FREE)"
kill -CONT "$p"
waitfor 25 loaded && ok "resumed: rules back" || bad "rules not back after SIGCONT"
waitfor 20 sh -c "$SP capture status | grep -q 'IPv4: captured'"
swapped "captured again" -4

echo "== crash loop: gives up, off"
: > $ALERTS
for _ in 1 2 3 4 5 6; do waitfor 8 sh -c 'pgrep -f "secret-proxy-capture capture serve" >/dev/null' && kill -KILL "$(catpid)" 2>/dev/null; sleep 1; done
waitfor 15 grep -q gave-up $ALERTS && ok "alert: gave-up, after $(grep -c stopped $ALERTS) stopped" || bad "alert: gave-up" "$(alerts)"
waitfor 10 sh -c '! pgrep -f "secret-proxy-capture capture supervise" >/dev/null' && ok "the job stays down" || bad "the job still runs"
loaded && bad "rules left after giving up" || ok "gave up: no rules"
direct "direct after giving up" --cacert $B
check "status: off" "capture: off" "$(as $SP capture status)"

echo "== on again (keeps options), then off"
capture on -alert "echo \$SECRET_PROXY_EVENT >> $ALERTS" -exclude 198.18.0.0/15 >/dev/null 2>&1
out=$(capture on 2>&1); check "on again" "stays on across reboots" "$out"
grep -q 198.18.0.0/15 /etc/secret-proxy/capture.json && grep -q SECRET_PROXY_EVENT /etc/secret-proxy/capture-alert.json && ok "and keeps -exclude and -alert" || bad "options lost"
swapped "on: swapped" -4
: > $ALERTS
check "off" "capture is off" "$(capture off 2>&1)"
loaded && bad "rules after off" || ok "off: rules gone"
job && bad "off left the job" || ok "off: job gone"
[ ! -e /Library/LaunchDaemons/local.secret-proxy-capture.plist ] && ok "off: boot-time plist gone" || bad "plist left"
sleep 2; grep -q stopped $ALERTS && bad "off raised a stopped alert" "$(alerts)" || ok "off is not an alert"
direct "off: direct" --cacert $B
[ "$(pfctl -s info 2>/dev/null | awk '/^Status:/{print $2}')" = "$PFWAS" ] && ok "pf left as found ($PFWAS)" || bad "pf status changed: was $PFWAS"
check "purge" "uninstalled" "$(capture off -purge 2>&1)"
[ ! -e /Library/PrivilegedHelperTools/secret-proxy-capture ] && [ ! -e /etc/secret-proxy ] && ! id _secret-proxy-capture >/dev/null 2>&1 && ok "purge left nothing" || bad "purge left something"

echo "== cleanup"
proxy_stop; tailnet_down; pfctl -a $RA -F all >/dev/null 2>&1; rm -rf "$S" $D $ALERTS
echo; echo "passed $pass, failed $fail"; [ "$fail" = 0 ]
