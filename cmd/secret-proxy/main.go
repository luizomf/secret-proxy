// Command secret-proxy keeps real API keys out of agent shells: clients
// carry a placeholder, and this local HTTPS proxy swaps it for the real
// value in a request header, only toward the hosts that secret is bound
// to. This file reads the global flags and hands each command to the
// package that runs it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/luizomf/secret-proxy/internal/app"
	"github.com/luizomf/secret-proxy/internal/capture"
	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/relay"
)

const usage = `secret-proxy: shells hold a placeholder; this local HTTPS proxy swaps in the
real API key only where its binding says (a header, query parameter, path
segment, JSON or form field, cookie), only toward that key's hosts.

usage: secret-proxy [-state DIR] [-config FILE] <command>

  setup        first run: state dir, config, CA, background service, and
               (if you say yes) the line that opts your shell in
  add NAME     add a key: asks its hosts and header, reads the value without
               echo (or from stdin), writes the config ('add -h' for flags)
  set NAME     replace the stored value of a NAME already in the config,
               read without echo or from stdin, never an argument ('set -h')
  remove NAME  take NAME out of the config; offers to delete its value
  migrate-store NEW
               copy every value to another store and switch the config to
               it ('migrate-store -h')
  list         names, hosts, where each goes, whether a value is stored, last swap,
               who may use it (host, sandboxes)
  doctor       checks everything; each ❌ line ends with the command that
               fixes it. Exit status 0 only when all is well
  check NAME   one request to NAME's check_url through the running proxy;
               prints the status and whether the proxy swapped the value in
               ('check -h')
  env          export lines that opt a shell in: eval "$(secret-proxy env)"
               env -sandbox NAME: an --env-file for a sandbox's container
               ('env -h')
  run CMD...   run CMD opted in ('run -h')
  log          the access log: one line per connection or request, with
               its verdict; -f follows it, -summary sums it up per sandbox,
               -hints suggests allow entries ('log -h' for all)
  watch        a live screen of it: which host got which key, how it went and
               how long it took ('watch -h')
  bridge       inside a sandbox: serve its mounted socket on 127.0.0.1:3128,
               then run CMD ('bridge -h')
  agent-relay  for a sandbox: a filtered ssh-agent socket (list keys,
               sign logins) in front of a dedicated agent ('agent-relay -h')
  gpg-relay    for a sandbox: a filtered gpg-agent socket (sign, decrypt
               with granted keys) in front of a dedicated agent ('gpg-relay -h')
  smtp-relay   for a sandbox: an SMTP socket that sends as its granted
               accounts, signing in for it ('smtp-relay -h')
  imap-relay   for a sandbox: an IMAP socket (pop3-relay: POP3) that reads
  pop3-relay   its granted mailboxes, signing in for it ('imap-relay -h')
  capture      Linux (macOS: experimental build only): send every program
               of your user through the proxy, no HTTPS_PROXY needed: sudo
               secret-proxy capture try, then confirm; off turns it off
               ('capture help')
  init         create the state dir, CA and bundle.pem; print their paths
  serve        run the proxy (launchd/systemd run this; 'serve -h')
  help         this text

No command prints a real value, and none takes one as an argument.

Got a 401, 403 or 503?
  1. Run: secret-proxy doctor. Fix the first ❌ line; it names the command.
  2. secret-proxy check NAME: one request to NAME's check_url through the
     proxy. 2xx means the proxy and the key work. A 401 from check itself
     means the stored value is wrong or revoked: secret-proxy set NAME.
  3. 403 whose body starts "secret-proxy: refused": the proxy stopped it;
     the body and the log say why (placeholder in the URL outside a declared
     query parameter or path, wrong header, host not bound).
     A key in the URL to a bound host ends here, not in
     a 401 from the API.
  4. 401 from the API while check passes: the placeholder arrived as-is.
     The tool put the key in a body field the binding doesn't declare, or
     ignored HTTPS_PROXY. Declare where the API takes it (add -h: -query,
     -json, -form, ...); bodies are swapped only there, never elsewhere.
  5. 503 from the proxy: no value stored (secret-proxy set NAME), or the
     store is locked.
  6. In a sandbox, 502 or 504 "can't reach that host": its Proxy-Status
     header names what failed (an internal address reads as a name that
     doesn't resolve). secret-proxy log -sandbox NAME on the host says
     which.
  Never print the real value to debug.

AWS SigV4 keys (S3, R2, Bedrock): secret-proxy add -sigv4 (add -h).
Database passwords (Postgres, MySQL, Redis, MongoDB): a database binding in the config (docs/databases.md).
SSH, GPG and mail from a sandbox: agent-relay, gpg-relay, smtp-relay, imap-relay, pop3-relay (docs/relays.md).
What doesn't fit: other non-HTTP secrets (Wi-Fi, local crypto). Keep them in the
OS store and have the script read them from there (macOS: security add-generic-password -a "$USER" -s NAME -U -w).

Step by step: docs/GUIDE.md in the source repo.
State dir default: ~/Library/Application Support/secret-proxy (macOS),
$XDG_STATE_HOME or ~/.local/state/secret-proxy (Linux). Config: STATE/config.json.
`

func main() {
	// Flag errors never quote the argument: a key pasted in the wrong
	// place may start with '-'.
	fs := flag.NewFlagSet("secret-proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	state := fs.String("state", app.DefaultState(), "")
	cfgPath := fs.String("config", "", "")
	if err := fs.Parse(os.Args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "secret-proxy: unknown flag, or a flag without its value (a key is never an argument)\n  (the commands and global flags: secret-proxy help)")
		os.Exit(2)
	}
	if *cfgPath == "" {
		*cfgPath = filepath.Join(*state, "config.json")
	}
	// Absolute from here on: messages, fix commands, the unit and the
	// plist name paths that work from any directory.
	for _, p := range []*string{state, cfgPath} {
		if abs, err := filepath.Abs(*p); err == nil {
			*p = abs
		}
	}
	args := fs.Args()
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, rest := args[0], args[1:]
	if cmd == "-h" || cmd == "--help" { // after "--"
		cmd = "help"
	}
	run, ok := commands[cmd]
	if !ok {
		// Not echoed: it may be a key typed where the command goes.
		if meant, ok := otherWords[cmd]; ok {
			fmt.Fprintf(os.Stderr, "secret-proxy: unknown command; did you mean: secret-proxy %s\n", meant)
		} else {
			fmt.Fprintln(os.Stderr, "secret-proxy: unknown command\n  (the commands: secret-proxy help)")
		}
		os.Exit(2)
	}
	err := run(globals{*state, *cfgPath}, rest)
	if errors.Is(err, app.ErrDoctorFailed) {
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "secret-proxy:", err)
		if errors.As(err, new(cli.UsageError)) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// globals are the global flags, as absolute paths.
type globals struct{ state, cfgPath string }

// otherWords are the words other tools use, each with the command that
// does it here. Only these fixed names are ever printed.
var otherWords = map[string]string{
	"status": "doctor",
	"verify": "check",
	"test":   "check",
	"ls":     "list",
	"rm":     "remove",
	"delete": "remove",
	"logs":   "log",
}

// commands maps each command to the package that runs it. Every one
// answers -h and --help with its usage before doing anything
// (TestEveryCommandHelp walks this table).
var commands = map[string]func(g globals, rest []string) error{
	"serve": func(g globals, rest []string) error { return app.Serve(g.state, g.cfgPath, rest) },
	"init":  func(g globals, rest []string) error { return app.InitState(g.state, g.cfgPath, rest) },
	"setup": func(g globals, rest []string) error { return app.Setup(g.state, g.cfgPath, rest, app.RealSys()) },
	"add": func(g globals, rest []string) error {
		return app.Add(g.state, g.cfgPath, app.MayCreateConfig(g.cfgPath), rest)
	},
	"remove":        func(g globals, rest []string) error { return app.Remove(g.state, g.cfgPath, rest, app.RealSys()) },
	"list":          func(g globals, rest []string) error { return app.List(g.state, g.cfgPath, rest, app.RealSys()) },
	"doctor":        func(g globals, rest []string) error { return app.Doctor(g.state, g.cfgPath, rest, app.RealSys()) },
	"set":           func(g globals, rest []string) error { return app.Set(g.state, g.cfgPath, rest) },
	"migrate-store": func(g globals, rest []string) error { return app.MigrateStore(g.cfgPath, rest, app.RealSys()) },
	"check":         func(g globals, rest []string) error { return app.Check(g.state, g.cfgPath, rest) },
	"env":           func(g globals, rest []string) error { return app.Env(g.state, g.cfgPath, rest) },
	"log":           func(g globals, rest []string) error { return app.Log(g.state, rest, os.Stdout, os.Stderr) },
	"watch":         func(g globals, rest []string) error { return app.Watch(g.state, rest, os.Stdout, os.Stderr) },
	"bridge":        func(_ globals, rest []string) error { return app.Bridge(rest) },
	"agent-relay":   func(_ globals, rest []string) error { return relay.RunAgent(rest) },
	"gpg-relay":     func(_ globals, rest []string) error { return relay.RunGPG(rest) },
	"smtp-relay":    func(g globals, rest []string) error { return app.SMTPRelay(g.state, g.cfgPath, rest) },
	"imap-relay":    func(g globals, rest []string) error { return app.IMAPRelay(g.state, g.cfgPath, rest) },
	"pop3-relay":    func(g globals, rest []string) error { return app.POP3Relay(g.state, g.cfgPath, rest) },
	"run":           func(g globals, rest []string) error { return app.Run(g.state, g.cfgPath, rest) },
	"capture":       func(_ globals, rest []string) error { return capture.Run(rest, app.ConfigListen) },
	"help":          func(globals, []string) error { fmt.Print(usage); return nil },
}
