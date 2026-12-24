# secret-proxy

**Your AI agent can't leak a key it never had.** Your shell and your `.env`
hold a placeholder; a small proxy on your machine swaps in the real key on
the way out, only toward the API that key belongs to.

For developers who let coding agents run commands on their own machine. It
keeps keys out of what an agent reads by accident: the environment, `.env`,
logs. The key store is still one command away for an agent, or any code, that
goes looking.

![A bad package reads ACME_API_KEY from .env and from the environment, gets a placeholder both times and sends it home, where the API answers 401 invalid key. Then curl, with the same variable, gets 200 OK.](demo/demo.gif)

This thief only looked in the usual places. One that goes after the key store
[still wins](#what-it-wont-stop).

## Install

macOS or Linux, with git and [Go](https://go.dev/dl/) 1.21 or newer (the build
fetches Go 1.27 by itself if yours is older):

```sh
git clone https://github.com/luizomf/secret-proxy && cd secret-proxy
GOTOOLCHAIN=auto CGO_ENABLED=0 go build -o secret-proxy ./cmd/secret-proxy
./secret-proxy setup
```

Answer `y` at the end, then open a new terminal. `setup` creates a local
certificate authority, starts a background service and asks before it adds a
line to your shell's startup file (`--dry-run` shows the plan). From then on,
new terminals send their HTTPS through the proxy, so if it stops, they lose the
web: `doctor` says how to start it again.

## Use

| Command                         |                                                |
| ------------------------------- | ---------------------------------------------- |
| `secret-proxy add ACME_API_KEY` | asks where the key goes, then for the key      |
| `secret-proxy doctor`           | checks everything; each ❌ says how to fix it  |
| `secret-proxy set ACME_API_KEY` | the key changed? store the new one             |
| `secret-proxy watch`            | watch your keys being used                     |

After `add`, delete the old `export ACME_API_KEY=...` line, put the
placeholder `add` printed in any `.env` that had the key, and open a new
terminal. Most tools that honor `HTTPS_PROXY` (curl, git, `gh`, Go, Node
22.21+, Python other than macOS's own `/usr/bin/python3`) work as before
([exceptions](docs/limits.md#limits)).

No key at hand? [Try it with a made-up one](docs/GUIDE.md#try-it-with-a-made-up-key).

## What it won't stop

It's built for accidents: an `env`, a `cat .env`, a verbose log, a package
that grabs what those hold. Code running as you can still read the key store
on purpose, or use your keys through the proxy. Run code you don't trust in a
[sandbox](docs/sandbox.md) (Linux) or a VM whose only way out is the proxy.

Keys sit in the macOS Keychain, where `security find-generic-password -w` still
prints one ([an optional store](docs/install.md#a-keychain-that-doesnt-print-keychain-acl)
stops that), or in files encrypted for your user on Linux with systemd 256 or
newer. On an older Linux (Ubuntu 24.04) they are plain files only your user can
read.

AI agents wrote the code and the documentation, and reviewed the security. No
human has reviewed the code or its security. The author's own machines run it.
[All the limits](docs/limits.md).

## Documentation

- [Guide](docs/GUIDE.md): from install to uninstall, and what to do when a
  request fails
- [What it covers](docs/what-it-covers.md): OAuth, AWS signatures, database
  logins, SSH, GPG, mail and more
- [How it works](docs/how-it-works.md), threat model included
- [All the pages](docs/README.md)

## License

Copyright (C) 2026 Otávio Miranda. [AGPL-3.0-or-later](LICENSE): use it,
change it and share it freely. If you distribute a modified version, or run
one as a service others use over a network, you must offer its source under
the same license.
