# Security policy

secret-proxy holds real API keys and decides where they may go, so a bug in
it can leak a key. Reports are welcome.

## Reporting a vulnerability

Please don't open a public issue or pull request for it. Report it
privately through GitHub instead: the repository's **Security** tab, then
**Report a vulnerability**. Only the maintainer sees it.

Helpful to include:

- what an attacker gets (a real value, a bypass of a sandbox's policy, a
  forged certificate the clients accept, ...) and from where (another
  host, a process of the same user, a sandboxed container);
- the config (with fake secrets), the commands or a test that shows it;
- the version (`git rev-parse HEAD` in your checkout, or the release tag you
  downloaded) and the OS.

Use fake keys in everything you send. Never send a real one.

This is a one-person project: you'll get an answer as soon as possible, and
the fix, a release and a public advisory crediting you (unless you'd rather
not be named) once it's understood.

## What counts

The [threat model](docs/how-it-works.md#threat-model) and the
[limits](docs/limits.md) say what the proxy protects and what it
doesn't. In scope, for example:

- a real value reaching anything but its bound hosts at a declared location
  (or GitHub, sealed, at a `seal` URL): another host, another spot in a URL or
  body, a log, a client's response, an error message;
- a sandbox reaching a host, an address or a secret its policy doesn't
  give it;
- the proxy's CA or leaf certificates being usable beyond the bound hosts and the
  names under them;
- a command printing a real value.

Out of scope: what the docs already list as not covered, such as a
process running as the same user reading the store or the config, or an
agent using a key on the host it is bound to.

## Supported versions

Fixes land on `main`; use the latest commit (or release, once there are
releases).
