# Install

Part of the [secret-proxy docs](README.md).

Building needs Go 1.27, which any Go 1.21+ fetches by itself
(`GOTOOLCHAIN=auto CGO_ENABLED=0 go build -o secret-proxy ./cmd/secret-proxy`; some distro
packages default to `GOTOOLCHAIN=local` and refuse instead). Then
`secret-proxy setup` does the rest, and is safe to run again:

1. Creates the state dir and a config with no secrets yet.
2. Creates the proxy's CA and `bundle.pem`.
3. Copies the binary to `~/.local/bin`, unless it already runs from `PATH`.
4. Installs and loads the background service: a LaunchAgent on macOS (the
   login Keychain is readable only from the GUI session), a systemd user unit
   on Linux. Both come from
   [internal/app/units/](../internal/app/units/), built into the binary.
5. On a terminal, asks (`[y/N]`) to append `eval "$(secret-proxy env)"` to
   `~/.zshrc` (or `~/.bashrc`; `~/.bash_profile` on macOS), once, with a
   `PATH` line for `~/.local/bin` when it's missing. Anything but `y`, or no
   terminal, leaves the file alone and prints the lines and the command
   that appends them: `setup -rc` (for an agent or a script). It gets here
   only once the proxy answers: with it down, new terminals would have no
   HTTPS, so setup says how to start it and to run setup again.

`--dry-run` prints the plan and changes nothing. The store defaults to
`keychain` on macOS and `systemd-creds` on Linux;
`setup -store dir:~/.config/secret-proxy/secrets` keeps plain files (mode 600)
instead. Then `secret-proxy add NAME` for each key, and `secret-proxy doctor`.

With `-state` or `-config` pointing elsewhere than the default, setup does
steps 1 and 2 only, and a new config there needs `-store`: there is one
background service, binary and rc line per user, and they stay the default
install's. `-service` does steps 3 to 5 for that state anyway, replacing the
default install's service. A state dir's CA serves one config (the one
recorded in `config-path` there, or its `config.json`): setup and init
refuse another, since its hosts would replace the CA's.

**Linux:** the state directory is `$XDG_STATE_HOME/secret-proxy` or
`~/.local/state/secret-proxy`. The `systemd-creds` store needs systemd 256+
(`systemd-creds --user`); tested on Fedora 44 with systemd 259. On
an older one (Ubuntu 24.04 has 255) a new config gets the `dir:` store,
and setup warns when a config names `systemd-creds` there. With
`systemd-creds`, each value is a file in `~/.config/secret-proxy/creds`, encrypted with the host
key for your user under the name `secret-proxy_NAME`. The proxy decrypts it
when a request needs it (`/usr/bin/systemd-creds --user decrypt`, about
10 ms) and caches it for a minute, like a Keychain lookup. The unit has no
credential lines, so nothing in that folder can keep the proxy from
starting, and a value stored while it runs is used within a minute. A
missing or undecryptable file fails only that secret (`503`); `doctor`
decrypts each one to check.

**Without systemd** (a container, WSL without systemd, a minimal server,
or a shell with no systemd user session: `su`, `sudo -u`, `docker exec`):
there is no background service, and no `systemd-creds` for the store.
setup says so and does the rest; where systemd isn't running at all it
picks the `dir:` store itself. Start the proxy yourself (or under your
own supervisor); it runs until you stop it:

```sh
./secret-proxy setup -store dir:~/.config/secret-proxy/secrets
```

(`-store` is for where systemd runs but not for you.) Then start the proxy,
and run setup again for your shell's line:

```sh
~/.local/bin/secret-proxy serve -log ~/.local/state/secret-proxy.log &
~/.local/bin/secret-proxy setup
```

`-log` rotates that file at 10 MiB, like the macOS LaunchAgent's log.
`doctor` shows `➖ no systemd here` instead of a service check. While a
config has no secrets yet, `setup -store` switches its store. To stop:
kill that `serve`.

**Developers on macOS:** `just install-mac` runs the tests, builds, installs
`~/.local/bin/secret-proxy`, creates the CA and loads the same LaunchAgent. It
wants the config written first (start from
[examples/config.json](../examples/config.json)).

## A Keychain that doesn't print: `keychain-acl`

With the `keychain` store, anything running as you can print a key:
`security find-generic-password -s NAME -w`. The `keychain-acl` store closes
that: its items answer only a small signed helper, `secret-proxy-keychain`,
and the helper answers only a signed `secret-proxy`. `security ... -w` raises
a password dialog instead of printing (answer **Deny**: "Always Allow" opens
that item to `security` for good), and the helper refuses a shell. It
needs no Apple Developer ID; each Mac mints its own self-signed identity.

In the GUI session, one line at a time:

```sh
just helper-install
just install-mac
just helper-selftest
secret-proxy migrate-store keychain-acl
secret-proxy doctor
```

`helper-install` makes the identity and the helper, once per Mac;
`install-mac` signs the proxy from now on; the self-test raises no dialog;
`migrate-store` copies the values and switches the config, which the running
proxy follows within 2 s. Once it all works, delete the old copies:

```sh
secret-proxy migrate-store -drop keychain
```

- **Why a helper:** macOS ties a Keychain item to the exact build of a
  self-signed program (its code hash), so a rebuilt proxy would lose its own
  items. The helper is installed once and left alone; the proxy is rebuilt and
  signed freely (`just build` signs when the identity exists). The helper's
  build is kept beside the signing identity and reinstalled from there if
  the installed copy goes missing. A new build (`FORCE=1 just
  helper-install`) can't read the old one's items: see [Rebuilding the
  helper](#rebuilding-the-helper).
- **A proxy built without signing** (`go build`, a downloaded binary) is
  refused by the helper: requests to bound hosts get a `503` until you run
  `just install-mac`. Other stores don't care. So is a running proxy whose
  file on disk was replaced by another build: restart it (`install-mac`
  does).
- **Any value up to 64 KiB.** The `keychain` store holds printable ASCII
  only, up to about 3.9 KB (its `security -i` line); a password with an
  accent, or a long key, goes here. A `dir:` store takes it too, but as a
  plaintext file (mode 600): a fallback, not the fix.
- **No child processes on macOS:** the helper answers its parent, so
  `secret-proxy bridge CMD` refuses to run CMD there (bridge is for Linux
  sandboxes).
- **What it stops:** accidents: a habitual `security ... -w`, an agent
  debugging a 401. **What it doesn't:** code running as you that sets out to
  get a key. The signing identity
  (`~/Library/Application Support/secret-proxy/signing/`) can sign a program
  the helper answers, and a deliberate program can use it.
- Items are `secret-proxy:NAME` in the login Keychain. Deleting one never
  prompts: `security delete-generic-password -a "$USER" -s secret-proxy:NAME`.
- Run `migrate-store` from the GUI session (a terminal on the Mac, or its
  tmux): the login Keychain is locked outside it, and `keychain-acl`
  refuses to write there (a failed write could lose the stored value).
  It writes only with no SSH variables (`SSH_CONNECTION`, `SSH_TTY`) and
  `launchctl managername` saying `Aqua`, so cron, a `su -` inside an SSH
  session and a tmux started over SSH are refused too: use a new Terminal
  window. `set` and `add` work from anywhere, through the running proxy
  (next section).

### Rebuilding the helper

Each Mac builds and signs its own helper, so a helper change reaches a Mac
only by a rebuild there, and the new build can't read the old one's items.
It never deletes them either: `set` replaces only a value it can read, and
fails, changing nothing, on an item it can't (an older build's, or any item
outside the GUI session, where the Keychain refuses every read the same
way). So the values move out through another store while the old helper can
still read them, and come back once the new one is in. In the GUI session,
from the source repo, stop at the first step that fails:

1. Get the new helper source, then move the values out. The old helper reads
   them, the config switches to `keychain`, and `doctor` makes a real request:

   ```sh
   git pull
   secret-proxy migrate-store keychain && secret-proxy doctor
   ```

2. Only if that ended with no ❌: the old helper deletes its own items, the
   new build is signed and tested, and its first act is to add fresh items.
   Paste it whole: each `&&` stops the rest when a step fails.

   ```sh
   secret-proxy migrate-store -drop keychain-acl &&
     FORCE=1 just helper-install &&
     just helper-selftest &&
     secret-proxy migrate-store keychain-acl &&
     secret-proxy doctor
   ```

3. Once a real request works, delete the copies `security` can print:

   ```sh
   secret-proxy migrate-store -drop keychain
   ```

The proxy needs no restart: it runs the helper per request, and the new
build answers it, since the signing identity stays. `FORCE=1` keeps the
build it replaces, the one the old items answer, beside the new one as
`secret-proxy-keychain.replaced-TIME` (it prints the name).

- **Before you start,** check that the `keychain` store holds nothing
  under these names (`security find-generic-password -a "$USER" -s NAME`,
  no `-w`): `migrate-store keychain` overwrites such an item and the last
  `-drop` deletes it. While the values sit there, `security ... -w` prints
  them, so keep the window short.
- **A secret that rotates by itself** (`oauth`, `rotate`) may change
  between the copy and the `-drop`, which then leaves that one in the old
  store and says so. The value in the config's store is almost always the
  newer: run `secret-proxy check NAME`, and on a 200 delete the other as
  the message says. If it fails, the old store may have the newer one (it
  rotated in the 2 s before the proxy followed the switch): sign in again,
  store the new value with `secret-proxy set NAME`, then delete the old
  copy. Don't point the config back at the old store: the other values are
  already gone from it.
- **A value the `keychain` store can't hold** (not printable ASCII, or
  over about 3.9 KB) stops the first `migrate-store` with nothing switched;
  copies it already made stay until `migrate-store -drop keychain`. Use a
  `dir:` store in a folder only you can read instead, and trash that folder
  after the last `-drop`.
- **Going back,** by how far it got:
  - before the first `-drop`: `migrate-store keychain-acl` returns to the
    old items;
  - after it, with the config still on `keychain`: if `FORCE=1` ran, put
    the replaced build back (below); then `migrate-store keychain-acl` and
    `migrate-store -drop keychain`. A name the new build already stored
    (a half-finished `migrate-store keychain-acl`) may stop it there:
    delete that item by hand, as its message says, and run it again;
  - once the config is back on `keychain-acl`, the values are the new
    build's items: first `migrate-store keychain` and `migrate-store -drop
    keychain-acl` with the new build still installed, then the case above.

  Putting the replaced build back (after several `FORCE=1` runs, the
  earliest `.replaced-TIME` is the one the old items answer), as a new file
  renamed over each copy (macOS may kill a signed binary rewritten in
  place):

  ```sh
  signing="$HOME/Library/Application Support/secret-proxy/signing"
  old="$signing/secret-proxy-keychain.replaced-TIME"
  [ -e "$signing/secret-proxy-keychain.new-build" ] ||
    cp -p "$signing/secret-proxy-keychain" "$signing/secret-proxy-keychain.new-build"
  for d in "$signing/secret-proxy-keychain" ~/.local/bin/secret-proxy-keychain; do
    cp -p "$old" "$d.tmp" && mv -f "$d.tmp" "$d"
  done
  ```

  Once the new items work, trash the replaced build: no item answers it.
- `just helper-selftest` now also stores an item with another build of
  the helper and checks that `set` leaves it, value and all. Don't rely on
  it to spot an older helper: in testing, the Keychain refused that one
  the delete of another build's item once and allowed it once, both in the
  GUI session.

## Storing over SSH on a Mac

The login Keychain takes no writes from an SSH session (`security` exits
36, "User interaction is not allowed"), and `keychain-acl`'s helper gets
no answer there. The proxy runs in the GUI session, so with a `keychain`
or `keychain-acl` store, `add` and `set` hand the value to the running
proxy and it stores it. They do that from any session (a terminal on the
Mac too) whenever the proxy answers, and print a line saying so; the
proxy uses the new value from its next request.

- **The channel:** a Unix socket, `STATE/store.sock`, mode 600 in the
  state dir only you can write. No network port. The proxy serves a
  connection only when the kernel says its other end runs as your user,
  and the command checks the same of the proxy before it sends the value.
- **Write-only:** it answers "is NAME stored" (yes or no) and "store this
  value for NAME", nothing else. No value comes back out. A store
  replaces the value, as a direct write does: `add` still asks first and
  wants `-replace`.
- **Only the proxy's store,** only while it is the one the command's
  config names, and only from a proxy in the GUI session (`launchctl
  managername` says `Aqua`, no SSH variables): one started by hand over
  SSH refuses, since it can't write the Keychain either. Then, or with no
  proxy answering (not running, or older than the socket), the command
  writes the store itself. Outside the GUI session that fails, with a
  message saying to start the proxy or use a terminal on the Mac:
  `keychain` because the Keychain is locked there, `keychain-acl` because
  it refuses by the same test before its helper runs. The proxy writes only
  an item its store answers for (a store that can't tell is left alone),
  one command at a time; a command that waits more than 5 s gives up with
  nothing stored. The value is never an argument or a log line: the
  proxy's log names the secret and the command's process id.
- **What it doesn't stop:** code running as you. It can bind the socket
  before the proxy does and receive the values `add` and `set` send, as
  it could read your terminal; the same limit as `keychain-acl`'s.
- **doctor and remove there:** outside the GUI session the Keychain
  (locked there unless its owner unlocked it) hands out no values, but
  still says whether an item exists. `doctor` shows a stored value it
  can't read as ➖, not ❌, asking the store (`keychain` looks the item up
  without reading it) or else the running proxy (`keychain-acl`); a
  `check_url`, if set, tests the value itself. A proxy that runs outside
  the GUI session too can't read it either, so doctor keeps the ❌.
  `remove -delete-value` deletes a `keychain` item from there too.
- `dir:` still works over SSH, but as plaintext files (mode 600): a
  fallback you choose, not the fix.
