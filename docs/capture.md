# Host capture (Linux)

Part of the [secret-proxy docs](README.md).

Opting in works for programs that honour `HTTPS_PROXY`. Capture is for the
rest (GUI apps, services, tools that ignore the variable): every program of
your user goes through the proxy, with nothing to configure in any of them.
It is off until you turn it on.

```sh
sudo secret-proxy capture try
sudo secret-proxy capture confirm
sudo secret-proxy capture off
secret-proxy capture status
```

`try` turns it on for 5 minutes, then off by itself; `confirm` keeps it,
also across reboots; `off` goes direct again at once. `capture on` is `try`
and `confirm` in one step. `try` arms its revert in systemd before anything
changes, so it fires even if your terminal or SSH session dies; a reboot
during a trial also comes back off.

**What it does.** A generated nftables table redirects your user's TCP 443
connections toward non-local addresses to a second small process, the
catcher, which runs under its own system user from a root-owned copy of the
binary and holds no secret and no key. (It drops its own capabilities once
the table is loaded; what it keeps is the pipe into the `nft` process that
owns the table.) It reads each connection's TLS ClientHello:

- the name is one of your bound hosts: the connection goes to your proxy,
  which swaps placeholders exactly as for an opted-in program;
- anything else (another name, no name, not TLS, a protocol where the server
  speaks first): it goes to the address the program dialed, byte for byte.
  Never to the name in the hello, so a lying name reroutes nothing.

**What stays outside, by construction:** other users (root and system
services included), every port but 443, UDP (QUIC, DNS, WireGuard), and
every destination that is this host, loopback, private (RFC 1918), CGNAT
(`100.64.0.0/10`, tailnets), link-local, ULA, multicast, or on the LAN's own
IPv6 prefix. `-exclude CIDR` adds more. IPv4 and IPv6 are both covered (on
a host with no IPv6 loopback, IPv4 only; `capture status` says so).

**A server on the LAN or the tailnet** (a key bound to a NAS, a router, a
`10.x` or `100.x` host) is outside too, so capture never swaps for it.
`-include CIDR` takes such a range in: your TCP 443 there goes through the
catcher like the internet's, a bound host gets the swap, the rest passes
through untouched. It takes private, CGNAT, ULA, IPv4 link-local and the
LAN's IPv6 prefix, repeated or as a comma list:

```sh
sudo secret-proxy capture on -include 192.168.1.0/24,100.64.0.0/10
```

(On macOS an included IPv6 range is captured only where it leaves by the
default route: below.)

- `-exclude` wins where both match: `-include 10.0.0.0/8 -exclude
  10.9.0.0/16` captures all of `10/8` but `10.9/16`.
- This host's own addresses stay outside, inside an included range too.
- Never loopback, `0.0.0.0/8`, multicast, reserved or IPv6 link-local
  (`fe80::/10`): the proxy and the catcher live on loopback, and the
  catcher keeps no zone to dial a link-local address back. `capture on`
  refuses a range that touches them.
- Every start with includes says so on stderr, and `capture status` lists
  them. For a range that isn't local, they say `-include` changes nothing.
- Set once, it stays: an include is kept by every later `capture on` or
  `try`, after a `capture off` or a reverted trial too, like `-exclude`.
  `-include ''` clears it (`capture off -purge` forgets it too).
- The VM rigs prove an included IPv4 range on both systems; an IPv6 range
  and an `-exclude` inside an include so far only by unit tests.
- Still only TLS on port 443 with the host's name in the clear: a server
  on another port, or a binding to a bare address (no name in the hello),
  is not swapped under capture. Use `HTTPS_PROXY` for those. While
  capture is on, `doctor` warns for each bound host it can't take (off
  443, a bare address, a LAN or tailnet address outside `-include`, and
  on macOS an address reached off the default route that `-include`
  can't take) and names the opt-in that reaches it.

**It fails open, and says so.** The table belongs to the catcher: the kernel
removes it the moment the catcher exits, however it exits, and traffic is
direct again. A catcher that hangs is killed by its watchdog (within 10 s;
until then its connections wait); one that keeps
crashing gives up after 5 tries in two minutes and stays off. If your proxy is
unreachable, connections to bound hosts wait up to 3 seconds (a restart),
then go out untouched: the placeholder reaches the API, a `401`, no leak
(`-on-proxy-down refuse` resets them instead, once the catcher has learned
the bound hosts from the proxy: after a reboot with the proxy down it knows
none, and everything passes). Each of these raises an event
for `-alert CMD`, run as you with `SECRET_PROXY_EVENT` set to `proxy-down`,
`proxy-up`, `stopped` or `gave-up` (the command is kept in a file only root
reads; it runs with a minimal environment plus your session bus):

```sh
sudo secret-proxy capture on -alert 'notify-send "secret-proxy capture: $SECRET_PROXY_EVENT"'
```

**Before you turn it on:**

- Every program of yours that reaches a *bound* host now gets the proxy's
  certificate there, so it must trust the proxy's CA, or it fails TLS on
  that host only (never a leak). Shells opted in with `secret-proxy env`
  already do. For a host your browser also visits, bind the key with
  `"explicit_only": true` (`add -explicit-only`): capture then leaves that
  host alone and only programs using `HTTPS_PROXY` get the swap.
- Only TLS over TCP with the host's name in the clear is recognized. A
  program that reaches a bound host over HTTP/3 (UDP), with Encrypted
  ClientHello or with no SNI passes through untouched: the placeholder
  arrives and the API answers `401`.
- A restart of your proxy doesn't touch connections that pass through: they
  never enter it. A restart of the catcher drops the connections it carries;
  it only restarts when you run `capture on` again (to update it) or it
  crashes.
- The catcher is a frozen copy: after updating secret-proxy, run `sudo
  secret-proxy capture on` again to update it too. It keeps the options of
  the last run (`-alert`, `-exclude`, `-include`, `-on-proxy-down`) and
  says which; give one again to change it, empty to clear it.
- A redirected `connect()` always succeeds, so a program doesn't fall back
  from a dead IPv6 address to IPv4 as fast as it would, and a TCP health
  check on port 443 always passes. Connections leave with the catcher's
  user, so firewall or VPN rules keyed on your UID don't see them. Rootless
  containers of yours are captured too.
- The catcher believes a proxy only on a port your user holds, and reads
  the LAN's IPv6 prefix when it starts (after roaming to another network,
  hosts on the new LAN's public prefix are captured like the internet, which
  only costs them the peek). Its counters (how many connections, not where
  to) are readable by any local user: `secret-proxy capture status`.
- Capture is coverage, not a boundary: any program of yours can still reach
  the internet around it. For a boundary, use a [sandbox](sandbox.md#sandbox-mode).

Proven end to end by `deploy/capture-rig/rig.sh` in a throwaway VM. Needs
systemd and nftables. macOS: experimental, below.

## Host capture on macOS (experimental, off in the default build)

The same commands, flags and alert hook, with pf instead of nftables. The
default build refuses `capture try|on` (`off` and `status` always work);
`just build-capture-mac` makes a build that can turn it on. Use it on a
throwaway Mac first: `deploy/capture-rig-macos/rig.sh` proves it in a VM.

What differs from Linux:

- A root launch daemon (`local.secret-proxy-capture`) loads the rules into
  the pf anchor `com.apple/900.secret-proxy-capture`, which the stock
  `/etc/pf.conf` already evaluates: that file is never edited. It enables
  pf with a reference of its own and gives it back on `off`, so pf ends as
  it was. The catcher runs as its own hidden user (`_secret-proxy-capture`);
  the daemon's binary lives in `/Library/PrivilegedHelperTools`. `try`'s
  job sits in `/var/run`, which a reboot wipes.
- pf rules have no owner process, so failing open is done by hand: the
  catcher exiting empties the anchor at once; the daemon dying or stopping
  for 3 s has a root child empty it; launchd restarts the job. Only if all
  of that is gone and launchd doesn't restart it do the rules stay, until
  `capture off` or a reboot.
- A probe connection per family, as you, every 15 s and on network changes.
  A family whose captured path breaks (measured: IPv6 behind a Tailscale
  exit node, where the catcher's replies leave by the tunnel) loses its
  redirect and its 443 goes direct, with an alert; it comes back when the
  probe passes again. `capture status` shows each family. While the other
  family is captured, capture still counts as on, and `doctor` names
  `HTTPS_PROXY` for a bound host of the family that went direct.
- Capture takes only what leaves by the interface the default route uses,
  per family, the path the probe checks. Destinations a split-tunnel VPN
  routes elsewhere go direct (a bound host there gets the placeholder: a
  `401`). An included IPv4 range is the exception: it is captured on
  the other interfaces it leaves by too (proven for a tailnet's utun),
  with the replies pinned to loopback, the fix that also holds when the
  default route is a tunnel. Included IPv6 has no such fix: only what leaves by
  the default route. For a bound host there, `doctor` names `HTTPS_PROXY`
  instead of `-include`.
- A second probe checks that path off the default route, and capture
  takes an included range only on the interfaces it checks: it asks the
  route of one address per included range, and dials one per interface
  found. A route it doesn't find (a more specific one inside a range)
  goes direct, with the placeholder; `capture status` names the
  interfaces it takes them on (or none found). If the path breaks, the
  included ranges go direct off the default route, with an
  `include-direct` alert, and come back with `include-back`; `capture
  status` shows it. `doctor` reads the same state: for a bound host in
  an included range that leaves by an interface not on that list, or
  while the path is broken, it names `HTTPS_PROXY`.
  The probe runs with the catcher's group, from a port the daemon picks,
  and sends nothing: the catcher, told that connection is the probe's,
  answers first. A pf rule of its own keeps its addresses redirected for
  it alone, so it sees the path come back. If the rules vanish while it
  dials (pf turned off, say), a real host at its address can get a TCP
  handshake from it, never data. A family taken out by its own probe, or
  one with no default route, takes its included ranges with it.
- The catcher dials the original address again with no interface of its
  own: a program bound to one interface (the same subnet on two
  interfaces, an included `169.254/16`) may leave by another route.
- pf turned off (`pfctl -d`) or a main ruleset without `com.apple/*` is not
  fought: capture is out of effect, with an alert, until pf is back.
- Extra events for `-alert`: `rules-lost`, `rules-back`, `ipv4-direct`,
  `ipv4-back`, `ipv6-direct`, `ipv6-back`, `include-direct`,
  `include-back`, `flush-failed` (the anchor
  couldn't be emptied: look at once). The command runs as you in your login
  session (`launchctl asuser`), with `SECRET_PROXY_HOST` set to the Bonjour name
  (`scutil --get LocalHostName`, no `.local`; the kernel name, which follows
  the network, is only the fallback). There
  `osascript -e 'display notification ...'` or `say` reach you. `off` and shutdowns are not alerts.
- No DSCP bypass: the proxy's own upstream connections pass through the
  catcher and are handed back.
- Programs on Network.framework (URLSession, `nscurl`) are captured like
  any other over TCP; HTTP/3 (QUIC, UDP) goes direct, as on Linux, and
  Apple's stack uses it wherever a host offers it.
- Untested so far: sleep and wake, Wi-Fi roaming, a second logged-in user,
  Safari.
