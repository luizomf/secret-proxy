# Contributing

Thanks for looking. secret-proxy holds real API keys, so a bug here can leak
one: changes are welcome, and they get the same care the rest of the code
does.

## Before you write code

- **A vulnerability?** Don't open an issue or a pull request: report it
  privately, as [SECURITY.md](SECURITY.md) says.
- **A bug?** Open an issue with what you ran, what you expected and what
  happened, and the output of `secret-proxy doctor`. It never prints a
  value, but it does name your secrets and hosts: redact any you'd rather
  not publish.
- **A feature or a bigger change?** Open an issue first, so we agree on the
  shape before you spend time on it. [What it covers](docs/what-it-covers.md)
  and [the limits](docs/limits.md) say where the proxy stops on purpose.

Use fake keys in everything you send: issues, configs, logs, tests. Never a
real one.

## Making the change

1. Fork, then branch from `main`.
2. Write the test first when the behaviour can be stated before the code
   (bug fixes, parsers, protocols), and watch it fail once.
3. Run `just check`. It needs Go 1.27 (Go 1.21+ fetches it, unless your
   distro's Go sets `GOTOOLCHAIN=local`: then run
   `GOTOOLCHAIN=auto just check`), just, a C compiler, Docker, uv and kubectl;
   [testing](docs/testing.md) says what each layer runs and how to skip
   the Docker ones knowingly.
4. Open a pull request that says what changed and why. Keep it to one
   change; small ones get reviewed sooner.

[AGENTS.md](AGENTS.md) holds the working rules (layout, checks, what a test
may assert). It's written for coding agents, and it reads fine for people
too; its review and merge steps are the maintainer's, not yours.

## Docs

The [README](README.md) stays short: what it is, install, the everyday
commands, links. A new feature goes in
[What it covers](docs/what-it-covers.md) and a page of its own under
`docs/`.
