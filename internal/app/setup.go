package app

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

const setupUsage = `usage: secret-proxy setup [-dry-run] [-store SPEC] [-rc] [-service]

First run, and safe to run again. Each step is skipped when already done:
  1. the state dir and a config with no secrets yet
  2. the proxy's CA and bundle.pem (like init)
  3. this binary copied to ~/.local/bin, unless it already runs from PATH
  4. the background service, installed and loaded: a LaunchAgent (macOS)
     or a systemd user unit (Linux)
  5. on a terminal, asks (default no) to append eval "$(secret-proxy env)"
     to your shell's rc file, once, plus a PATH line when ~/.local/bin
     isn't on PATH yet; with no terminal it only prints the lines, and
     -rc appends them without asking. Only once the proxy answers: until
     then new terminals would have no HTTPS

  -dry-run     print what it would do, change nothing
  -store SPEC  store for a new config: keychain (macOS default; keychain-acl
               is the one that doesn't print, see docs/install.md),
               systemd-creds (Linux default, systemd 256+), or dir:/path
               (one plain file per key, mode 600: simpler, unencrypted).
               Required for a new config outside the default state dir
  -rc          step 5 without asking: append the lines to your shell's rc
               file (for an agent or a script, which has no terminal)
  -service     with -state or -config elsewhere than the default: do
               steps 3 to 5 anyway. There is one background service, so
               this one replaces the default install's. Without it, a
               non-default state gets steps 1 and 2 only

Then: secret-proxy add NAME, and secret-proxy doctor.`

// setupWait is how long setup waits for a freshly loaded proxy to answer.
var setupWait = 3 * time.Second

// action is one setup step: what it does, and do (nil when there is
// nothing to do). skip marks a step left out on purpose.
type action struct {
	what      string
	do        func() error
	skip      bool
	noService bool // the background service step, skipped: nothing runs one here
	service   bool // the background service step (write, reload, start)
	warn      bool // a note to heed, not a step: shown with ⚠️
}

// Setup is the first run, safe to repeat (setupUsage): state dir, config,
// CA, binary on PATH, background service and shell rc lines.
func Setup(state, cfgPath string, args []string, e SysEnv) error { //nolint:gocognit // setup's run in the order the user reads it: each step's outcome, the no-systemd fallbacks where they happen, then the proxy check and the next steps
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "")
	storeFlag := fs.String("store", "", "")
	service := fs.Bool("service", false, "")
	rcYes := fs.Bool("rc", false, "")
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, setupUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "setup", Msg: "setup takes no arguments besides its flags"}
	}
	if e.goos != "darwin" && e.goos != "linux" {
		return errors.New("setup knows macOS (launchd) and Linux (systemd) only")
	}
	// A state elsewhere (a test, a second config) must not take over the
	// one background service, ~/.local/bin or the rc file by accident.
	self := selfCmd(state, cfgPath)
	install := self == "secret-proxy" || *service
	plan, rc, err := setupPlan(state, cfgPath, *storeFlag, install, e)
	if err != nil {
		return err
	}
	rc.yes = *rcYes
	byPath := rc.runByPath(e, self)
	noService := false
	if *dry {
		e.printDryRun(plan, rc, install)
		return nil
	}
	// A unit this run writes but no user manager will load gets removed;
	// one that was already there stays (a working install, reached from
	// a session without its user manager: su, sudo -u, a job), and then
	// setup fails: that service wasn't restarted.
	_, statErr := os.Stat(e.service().path)
	hadUnit := statErr == nil
	for _, a := range plan {
		if a.warn {
			fmt.Fprintln(e.out, "⚠️ "+a.what)
			continue
		}
		if a.skip {
			fmt.Fprintln(e.out, "➖ "+a.what)
			if a.noService {
				noService = true
				fmt.Fprintln(e.out, "   "+withoutSystemd(byPath))
			}
			continue
		}
		if a.do != nil {
			if err := a.do(); err != nil {
				if a.service && e.goos == "linux" && (isToolMissing(err, "systemctl") || noUserManager(err)) {
					if hadUnit {
						// A working install, reached from a session without
						// its user manager: the old binary keeps serving.
						// Say so and fail, so an update can't look done.
						fmt.Fprintf(e.out, "❌ %s: %v\n", a.what, err)
						return fmt.Errorf("the installed service was not restarted: this session can't reach your systemd user manager (su, sudo -u, a job?), so the proxy still runs the old binary. From a login session: systemctl --user daemon-reload && systemctl --user restart secret-proxy")
					}
					// Nothing runs a user service here: the rest of setup
					// still applies.
					noService = true
					os.Remove(e.service().path) // a unit this run wrote; nothing will load it
					why, hint := "systemctl isn't installed", ""
					if noUserManager(err) {
						why, hint = "systemctl --user can't reach a user manager in this session", "\n   "+lingerHint
					}
					fmt.Fprintf(e.out, "➖ %s%s\n", noServiceLine(why, byPath), hint)
					continue
				}
				if errors.As(err, &unitStartError{}) {
					// systemd refuses to start a unit that kept failing: the
					// same ending as a proxy that never answered.
					if cfg, cfgErr := loadConfig(cfgPath); cfgErr == nil {
						if down := e.probeProxy(cfg.Listen, state); down != nil {
							e.printProxyDown(cfg.Listen, cfgPath, self, down, false, rc)
						}
					}
				}
				return fmt.Errorf("%s: %w", a.what, err)
			}
		}
		fmt.Fprintln(e.out, "✅ "+a.what)
	}
	if !install {
		if *rcYes {
			fmt.Fprintf(e.out, "➖ -rc left your rc file alone: it opts shells into the default install only. Add -service to make this state the one background service (replacing the default install's), or add this line yourself: eval \"$(%s env)\"\n", self)
		}
		fmt.Fprintf(e.out, "\nNext:\n  1. Run this state's proxy yourself: %s serve\n", self)
		fmt.Fprintf(e.out, "     (or make it the background service, replacing the default install's: %s setup -service)\n", self)
		fmt.Fprintf(e.out, "  2. Opt a shell in: eval \"$(%s env)\"\n", self)
		fmt.Fprintf(e.out, "  3. %s add NAME, then %s doctor\n", self, self)
		return nil
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	up := e.awaitProxy(cfg.Listen, state)
	if up != nil && !noService && e.goos == "darwin" {
		// launchd can hold a freshly loaded agent's first start back while
		// a login session settles. No -k: a proxy that is only slow lives.
		if err := e.svc("launchctl", "kickstart", e.service().domain()+"/"+launchdLabel); err != nil {
			up = fmt.Errorf("%w (%w)", up, err)
		} else {
			up = e.awaitProxy(cfg.Listen, state)
		}
	}
	if up != nil {
		e.printProxyDown(cfg.Listen, cfgPath, self, up, noService, rc)
		return nil
	}
	fmt.Fprintf(e.out, "✅ the proxy answers on %s\n", cfg.Listen)
	// Over SSH the login Keychain takes no writes: say so now, not at the
	// first add (README walk-through: setup all ✅, then add failed). add
	// and set hand the value to the running proxy (storesock.go), which
	// writes it from the GUI session.
	if e.goos == "darwin" && e.overSSH() && (cfg.Store == "keychain" || cfg.Store == "keychain-acl") {
		fmt.Fprintf(e.out, "➖ store %s over SSH: the login Keychain takes no writes from an SSH session, so %s add and %s set hand the value to the running proxy, "+
			"which stores it from the Mac's GUI session. Without the proxy running they can't store from here: then run them in a terminal on the Mac itself\n", cfg.Store, self, self)
	}
	appended, err := rc.apply(e)
	if err != nil {
		return err
	}
	// Run with no terminal, setup is most likely an agent's: its shells
	// (bash -c from a tool, ssh HOST 'CMD') read no rc file, or one that
	// returns early (Ubuntu's ~/.bashrc), or not this one (~/.zshrc,
	// macOS's ~/.bash_profile). Say so, and what such a command runs first.
	noTTYShells := !e.tty && rc.path != ""
	if noTTYShells {
		fmt.Fprintf(e.out, "➖ a command run with no terminal (an agent's tool, ssh HOST 'CMD') usually doesn't read %s, so it doesn't get the placeholders from it: step 1 below\n", e.tilde(rc.path))
	}
	// Until a new shell has ~/.local/bin on PATH, call the binary by path.
	if rc.pathLine != "" && (!appended || noTTYShells) {
		self = rc.runByPath(e, self)
	}
	if noTTYShells {
		fmt.Fprintf(e.out, "\nNext:\n  1. Run first, in every shell with no terminal (it also puts secret-proxy on PATH): %s   (a new terminal does it by itself)\n", rc.line)
	} else {
		fmt.Fprintf(e.out, "\nNext:\n  1. Open a new terminal (or run: %s), so the shell gets the placeholders.\n", rc.line)
	}
	fmt.Fprintf(e.out, "  2. %s add NAME   for each API key (it asks the rest)\n", self)
	fmt.Fprintf(e.out, "  3. %s doctor     no ❌ means ready\n", self)
	return nil
}

// awaitProxy probes the proxy until it answers or setupWait is over.
func (e SysEnv) awaitProxy(listen, state string) error {
	err := e.probeProxy(listen, state)
	for deadline := time.Now().Add(setupWait); err != nil && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		err = e.probeProxy(listen, state)
	}
	return err
}

// printProxyDown is how setup ends when the proxy doesn't answer. The rc
// line would send every new terminal's HTTPS to a proxy that isn't there,
// so setup leaves it out, says how to start the proxy, and has the user
// run it again.
func (e SysEnv) printProxyDown(listen, cfgPath, self string, down error, noService bool, rc rcStep) {
	svc := e.service()
	start := "Start the proxy: " + svc.restartCmd()
	if noService {
		fmt.Fprintf(e.out, "➖ the proxy isn't running on %s: nothing here starts it for you\n", listen)
		start = "Start the proxy, and keep it running: " + rc.runByPath(e, self) + " serve &"
	} else {
		fmt.Fprintf(e.out, "❌ the proxy doesn't answer on %s: %v\n", listen, down)
		if svc.log == "" || files.Exists(svc.log) {
			fmt.Fprintln(e.out, "   its log may say why: "+svc.logHint())
		} else {
			fmt.Fprintln(e.out, "   it wrote no log, so macOS hasn't started it")
		}
	}
	switch {
	case rc.present:
		fmt.Fprintf(e.out, "⚠️ %s already sends new terminals through the proxy: they have no HTTPS until it answers\n", e.tilde(rc.path))
	case rc.path != "":
		fmt.Fprintf(e.out, "➖ %s is unchanged: with the proxy down, new terminals would have no HTTPS\n", e.tilde(rc.path))
	}
	fmt.Fprintln(e.out, "\nNext:")
	n := 0
	step := func(s string) { n++; fmt.Fprintf(e.out, "  %d. %s\n", n, s) }
	if errors.Is(down, errPortTaken) {
		step(fmt.Sprintf("Free %s (%s shows what holds it), or set another \"listen\" in %s", listen, e.portHolderCmd(listen), e.tilde(cfgPath)))
	}
	step(start)
	again := rc.setup
	if rc.yes {
		again = rc.setupRC
	}
	step("Run setup again, to finish with your shell: " + again)
}

// printDryRun lists what setup would do, step by step, changing nothing.
func (e SysEnv) printDryRun(plan []action, rc rcStep, install bool) {
	fmt.Fprintln(e.out, "secret-proxy setup, dry run: nothing changes.")
	for _, a := range plan {
		switch {
		case a.warn:
			fmt.Fprintln(e.out, "  warn   "+a.what)
		case a.skip:
			fmt.Fprintln(e.out, "  skip   "+a.what)
		case a.do == nil:
			fmt.Fprintln(e.out, "  ok     "+a.what)
		default:
			fmt.Fprintln(e.out, "  would  "+a.what)
		}
	}
	if install {
		fmt.Fprintln(e.out, "  "+rc.describe(e, true))
	}
}

// setupStore is a new config's store in the default state: the OS default,
// unless that is systemd-creds and it can't work here (no systemd, or
// one older than 256: no --user), then the dir: store with a note why.
// Can't tell keeps systemd-creds.
func (e SysEnv) setupStore(oldV int, old bool) (st, note string) {
	st = store.Default(e.goos)
	switch {
	case st != "systemd-creds":
	case e.systemdNotRunning():
		return dirStoreDefault, "; no systemd here for systemd-creds, so plain files, mode 600"
	case old:
		return dirStoreDefault, fmt.Sprintf("; systemd %d here and systemd-creds needs %d+, so plain files, mode 600", oldV, store.MinSystemd)
	}
	return st, ""
}

// oldSystemdWarning: the systemd-creds store kept on systemd v, too old
// for it; the fix depends on whether the config holds secrets yet.
func oldSystemdWarning(v, secrets int) action {
	fix := "while the config has no secrets: secret-proxy setup -store " + dirStoreDefault
	if secrets > 0 {
		// migrate-store reads the old store, which can't work here.
		fix = "its secrets can only be read under systemd " + strconv.Itoa(store.MinSystemd) + "+: move them from there with secret-proxy migrate-store " + dirStoreDefault
	}
	return action{warn: true, what: fmt.Sprintf("store systemd-creds needs systemd %d+ (systemd-creds --user) and this machine has %d, so it can't store or read a value; %s",
		store.MinSystemd, v, fix)}
}

// dirStoreDefault is the store setup picks where systemd-creds can't work.
const dirStoreDefault = "dir:~/.config/secret-proxy/secrets"

// setupPlan inspects the machine (files, and systemd-creds --version;
// never the service manager) and returns the steps. Nothing changes until a step's do runs.
func setupPlan(state, cfgPath, storeFlag string, install bool, e SysEnv) ([]action, rcStep, error) {
	var plan []action
	add := func(what string, do func() error) { plan = append(plan, action{what: what, do: do}) }

	if fi, err := os.Stat(state); err == nil && fi.Mode().Perm()&0o077 != 0 {
		add(fmt.Sprintf("tighten the state dir %s to mode 700 (it is %o; it holds the CA key)", e.tilde(state), fi.Mode().Perm()),
			func() error { return os.Chmod(state, 0o700) }) //nolint:gosec // G302: a directory, and 0700 keeps other users out
	} else if err == nil {
		add("state dir "+e.tilde(state), nil)
	} else {
		add("create the state dir "+e.tilde(state)+" (mode 700)", func() error { return os.MkdirAll(state, 0o700) })
	}

	if err := checkOwner(state, cfgPath); err != nil {
		return nil, rcStep{}, err
	}
	oldV, old := e.oldSystemd() // asked once (Linux only)
	cfgStep, st, secrets, err := e.configStep(state, cfgPath, storeFlag, oldV, old)
	if err != nil {
		return nil, rcStep{}, err
	}
	plan = append(plan, cfgStep)

	// The systemd-creds store asked for (or kept) on a systemd too old for
	// it: say so before the first add fails, and name the switch.
	if st == "systemd-creds" && old {
		plan = append(plan, oldSystemdWarning(oldV, secrets))
	}

	add("create or refresh the CA and bundle.pem in "+e.tilde(state), func() error {
		_, err := ensureCA(state, cfgPath)
		return err
	})

	if !install {
		why := " (not the default state; -service does it, replacing the default install's)"
		add("binary in ~/.local/bin left alone"+why, nil)
		plan[len(plan)-1].skip = true
		add("background service left alone"+why, nil)
		plan[len(plan)-1].skip = true
		add("shell rc file left alone"+why, nil)
		plan[len(plan)-1].skip = true
		return plan, rcStep{}, nil
	}

	bin, binChanged, binStep := e.binaryStep()
	plan = append(plan, binStep)

	// The unit runs with the user manager's environment, which may lack
	// the shell's XDG_STATE_HOME: spell the state out then too.
	var extra []string
	if selfCmd(state, cfgPath) != "secret-proxy" || e.goos == "linux" && e.getenv("XDG_STATE_HOME") != "" {
		extra = []string{"-state", state, "-config", cfgPath}
	}
	if e.systemdNotRunning() {
		plan = append(plan, action{what: "background service: none, systemd isn't running here (a container, WSL without systemd)", skip: true, noService: true})
	} else {
		st := e.serviceStep(bin, extra, binChanged)
		st.service = true
		plan = append(plan, st)
	}

	rc := e.rcStep(bin, state, cfgPath)
	return plan, rc, nil
}

// configStep is setup's config step: the config as it is, its store
// switched (a config with no secrets yet), or a new one. It returns the
// store the config ends with and how many secrets that store holds
// values for; oldV and old say whether systemd is too old for
// systemd-creds (oldSystemd).
func (e SysEnv) configStep(state, cfgPath, storeFlag string, oldV int, old bool) (action, string, int, error) {
	if files.Exists(cfgPath) {
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			return action{}, "", 0, fmt.Errorf("%w (fix it, then run setup again)", err)
		}
		switch {
		case storeFlag == "" || storeFlag == cfg.Store:
			return action{what: fmt.Sprintf("config %s (%d secret(s), store %s)", e.tilde(cfgPath), len(cfg.Secrets), cfg.Store)}, cfg.Store, len(cfg.Secrets), nil
		case len(cfg.Secrets) > 0:
			return action{}, "", 0, fmt.Errorf("the config already uses store %s for %d secret(s); -store switches only a config with none, since their values stay in the old store. To move them: secret-proxy migrate-store %s", cfg.Store, len(cfg.Secrets), storeFlag)
		default:
			// No secrets yet, so no value is left behind in the old store.
			if _, err := store.New(storeFlag); err != nil {
				return action{}, "", 0, err
			}
			orig, err := os.ReadFile(cfgPath) //nolint:gosec // G304: the config the user named
			if err != nil {
				return action{}, "", 0, err
			}
			raw, err := decodeConfig(orig)
			if err != nil {
				return action{}, "", 0, err
			}
			raw.Store = storeFlag
			b, err := encodeConfig(*raw, cfgPath)
			if err != nil {
				return action{}, "", 0, err
			}
			return action{
				what: fmt.Sprintf("switch %s from store %s to %s (no secrets yet)", e.tilde(cfgPath), cfg.Store, storeFlag),
				do:   func() error { return writeConfig(cfgPath, orig, b) },
			}, storeFlag, 0, nil
		}
	}
	st := storeFlag
	if st == "" && selfCmd(state, cfgPath) != "secret-proxy" {
		// Outside the default state the default store would be the
		// default install's (the login Keychain items are per name).
		return action{}, "", 0, errors.New("a new config outside the default state dir needs -store (keychain, keychain-acl, systemd-creds or dir:/path): the default would share the default install's store")
	}
	dirNote := ""
	if st == "" {
		st, dirNote = e.setupStore(oldV, old)
	}
	if _, err := store.New(st); err != nil {
		return action{}, "", 0, err
	}
	b, err := encodeConfig(Config{Store: st, Secrets: []Secret{}}, cfgPath)
	if err != nil {
		return action{}, "", 0, err
	}
	return action{
		what: fmt.Sprintf("write %s with no secrets yet (store %s%s)", e.tilde(cfgPath), st, dirNote),
		do: func() error {
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				return err
			}
			return writeConfig(cfgPath, nil, b)
		},
	}, st, 0, nil
}

// binaryStep picks the binary the service and the rc line run: this one
// if it is already ~/.local/bin/secret-proxy or the secret-proxy on PATH,
// else a copy in ~/.local/bin.
func (e SysEnv) binaryStep() (bin string, changed bool, a action) {
	target := filepath.Join(e.home, ".local", "bin", "secret-proxy")
	if r, err := filepath.EvalSymlinks(target); err == nil && r == e.exe {
		return target, false, action{what: "binary " + e.tilde(target), do: nil}
	}
	if p := e.lookPath("secret-proxy"); p != "" && p == e.exe {
		return e.exe, false, action{what: "binary " + e.tilde(e.exe) + " (on your PATH)", do: nil}
	}
	self, _ := os.ReadFile(e.exe)
	if old, err := os.ReadFile(target); err == nil && len(self) > 0 && bytes.Equal(old, self) { //nolint:gosec // G304: where setup installs the binary
		return target, false, action{what: "binary " + e.tilde(target), do: nil}
	}
	return target, true, action{what: "copy this binary to " + e.tilde(target), do: func() error {
		b, err := os.ReadFile(e.exe)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // G301: a bin dir on PATH, as such dirs are
			return err
		}
		return files.WriteAtomic(target, b, 0o755)
	}}
}

// lookPath finds name on this environment's PATH, symlinks resolved.
func (e SysEnv) lookPath(name string) string {
	for _, dir := range filepath.SplitList(e.getenv("PATH")) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				return r
			}
			return p
		}
	}
	return ""
}

func (e SysEnv) onPath(dir string) bool {
	for _, d := range filepath.SplitList(e.getenv("PATH")) {
		if filepath.Clean(d) == filepath.Clean(dir) {
			return true
		}
	}
	return false
}

// unitStartError: systemd has the unit and didn't start it.
type unitStartError struct{ error }

func (u unitStartError) Unwrap() error { return u.error }

// startUnit runs a systemctl verb that starts the unit.
func (e SysEnv) startUnit(verb ...string) error {
	if err := e.svc("systemctl", append(append([]string{"--user"}, verb...), "secret-proxy")...); err != nil {
		return unitStartError{err}
	}
	return nil
}

// serviceStep writes the LaunchAgent or unit when it differs and loads
// it; with nothing changed it only makes sure the service runs.
func (e SysEnv) serviceStep(bin string, extra []string, binChanged bool) action {
	svc := e.service()
	var want string
	if e.goos == "darwin" {
		want = plistFor(bin, svc.log, extra)
	} else {
		want = unitFor(bin, extra)
	}
	old, _ := os.ReadFile(svc.path)
	changed := string(old) != want
	write := func() error {
		if err := os.MkdirAll(filepath.Dir(svc.path), 0o755); err != nil { //nolint:gosec // G301: LaunchAgents or systemd's user unit dir, as those dirs are
			return err
		}
		if svc.log != "" {
			if err := os.MkdirAll(filepath.Dir(svc.log), 0o755); err != nil { //nolint:gosec // G301: the user's log dir, as such dirs are
				return err
			}
		}
		return files.WriteAtomic(svc.path, []byte(want), 0o644)
	}
	if e.goos == "darwin" {
		load := func() error { return e.reloadAgent(svc) }
		switch {
		case changed:
			return action{what: "write " + e.tilde(svc.path) + " and (re)load it", do: func() error {
				if err := write(); err != nil {
					return err
				}
				return load()
			}}
		case binChanged:
			return action{what: "reload the LaunchAgent (new binary)", do: load}
		}
		return action{what: "LaunchAgent " + launchdLabel + " loaded", do: func() error {
			if svc.running() {
				return nil
			}
			return e.svc("launchctl", "bootstrap", svc.domain(), svc.path)
		}}
	}
	sc := func(args ...string) error { return e.svc("systemctl", append([]string{"--user"}, args...)...) }
	start := func(restart bool) error {
		if err := sc("daemon-reload"); err != nil {
			return err
		}
		if err := e.startUnit("enable", "--now"); err != nil {
			return err
		}
		if restart {
			return e.startUnit("restart")
		}
		return nil
	}
	switch {
	case changed:
		return action{what: "write " + e.tilde(svc.path) + " and (re)start it", do: func() error {
			if err := write(); err != nil {
				return err
			}
			return start(true)
		}}
	case binChanged:
		return action{what: "restart the systemd unit (new binary)", do: func() error { return start(true) }}
	}
	return action{what: "systemd unit secret-proxy enabled and running", do: func() error { return start(false) }}
}

// plistFor fills the LaunchAgent template (the same file `just
// install-mac` uses) with the binary, the log and any -state/-config.
func plistFor(bin, logPath string, extra []string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
	// Every @BIN@ and @LOG@. (None sits in the comment, where a path with
	// "--" would break the XML.)
	p := strings.ReplaceAll(plistTemplate, "@BIN@", esc(bin))
	p = strings.ReplaceAll(p, "@LOG@", esc(logPath))
	var args strings.Builder
	for _, a := range extra {
		args.WriteString("\t\t<string>" + esc(a) + "</string>\n")
	}
	return strings.Replace(p, "\t\t<string>serve</string>\n", args.String()+"\t\t<string>serve</string>\n", 1)
}

// unitFor fills the systemd unit template: ExecStart with this binary and
// flags.
func unitFor(bin string, extra []string) string {
	q := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(s) + `"`
	}
	exec := []string{q(bin)}
	for _, a := range extra {
		exec = append(exec, q(a))
	}
	var out []string
	for l := range strings.SplitSeq(unitTemplate, "\n") {
		if strings.HasPrefix(l, "ExecStart=") {
			l = "ExecStart=" + strings.Join(exec, " ") + " serve"
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// rcStep is the shell startup line that opts every new shell in, and a
// PATH line when the binary's directory isn't on PATH yet.
type rcStep struct {
	path     string // "" when the shell is unknown
	line     string
	pathLine string
	bin      string
	present  bool
	yes      bool   // setup -rc: append without asking
	setup    string // the command that runs setup again
	setupRC  string // the same, appending without asking
}

// runByPath is self calling the installed binary by path while no shell
// has it on PATH yet.
func (r rcStep) runByPath(e SysEnv, self string) string {
	if r.pathLine == "" {
		return self
	}
	return shellQuote(e.tilde(r.bin)) + strings.TrimPrefix(self, "secret-proxy")
}

// lines is what goes at the end of the rc file.
func (r rcStep) lines() string {
	if r.pathLine != "" {
		return r.pathLine + "\n" + r.line
	}
	return r.line
}

func (e SysEnv) rcStep(bin, state, cfgPath string) rcStep {
	cmd := "secret-proxy"
	resolved := bin
	if r, err := filepath.EvalSymlinks(bin); err == nil {
		resolved = r
	}
	if !e.onPath(filepath.Dir(bin)) || e.lookPath("secret-proxy") != resolved {
		cmd = shellQuote(bin)
		if rest, ok := strings.CutPrefix(bin, e.home+"/"); ok && !strings.ContainsAny(rest, "\"$`\\") {
			cmd = `"$HOME/` + rest + `"`
		}
	}
	if s := selfCmd(state, cfgPath); s != "secret-proxy" {
		cmd += strings.TrimPrefix(s, "secret-proxy")
	}
	r := rcStep{line: `eval "$(` + cmd + ` env)"`, bin: bin, setup: cmd + " setup", setupRC: cmd + " setup -rc"}
	if selfCmd(state, cfgPath) != "secret-proxy" { // a state elsewhere installs only with -service
		r.setup += " -service"
		r.setupRC += " -service"
	}
	if dir := filepath.Dir(bin); !e.onPath(dir) {
		if rest, ok := strings.CutPrefix(dir, e.home+"/"); ok && !strings.ContainsAny(rest, "\"$`\\") {
			r.pathLine = `export PATH="$HOME/` + rest + `:$PATH"`
		} else {
			r.pathLine = "export PATH=" + shellQuote(dir) + `:"$PATH"`
		}
	}
	switch filepath.Base(e.getenv("SHELL")) {
	case "zsh":
		r.path = filepath.Join(e.home, ".zshrc")
	case "bash":
		r.path = filepath.Join(e.home, ".bashrc")
		if e.goos == "darwin" { // Terminal.app starts login shells
			r.path = filepath.Join(e.home, ".bash_profile")
		}
	}
	if b, err := os.ReadFile(r.path); r.path != "" && err == nil {
		r.present = hasEnvLine(b)
	}
	return r
}

// hasEnvLine reports whether an rc file already opts shells in: a line,
// not a comment, that is eval "$(... secret-proxy ... env)".
func hasEnvLine(rc []byte) bool {
	for l := range strings.SplitSeq(string(rc), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, `eval "$(`) && strings.HasSuffix(l, ` env)"`) && strings.Contains(l, "secret-proxy") {
			return true
		}
	}
	return false
}

func (r rcStep) describe(e SysEnv, dry bool) string {
	switch {
	case r.path == "":
		sh := "unset"
		if v := e.getenv("SHELL"); v != "" {
			sh = filepath.Base(v)
		}
		if r.pathLine == "" {
			return "your shell isn't zsh or bash ($SHELL is " + sh + "): add the line " + r.line + " (sh syntax) to its startup"
		}
		// Without the PATH line the next step's `secret-proxy` isn't found.
		return "your shell isn't zsh or bash ($SHELL is " + sh + "): add these lines (sh syntax) to its startup: " + r.pathLine + " and " + r.line
	case r.present:
		return "ok     " + e.tilde(r.path) + " already runs secret-proxy env"
	case dry && r.yes:
		return "would  append " + strings.ReplaceAll(r.lines(), "\n", " and ") + " to " + e.tilde(r.path)
	case dry:
		return "would  ask to append " + strings.ReplaceAll(r.lines(), "\n", " and ") + " to " + e.tilde(r.path)
	}
	return ""
}

// apply appends the lines to the rc file after an explicit yes on a
// terminal, or with setup -rc; Enter, EOF and anything else are no (stdin
// may be /dev/null, which looks like a terminal). Without a terminal it
// prints the lines and the -rc command that appends them.
func (r rcStep) apply(e SysEnv) (appended bool, err error) {
	byHand := func(why string) {
		fmt.Fprintf(e.out, "➖ %s, so %s is unchanged. To opt every new shell in, run: %s\n", why, e.tilde(r.path), r.setupRC)
		fmt.Fprintln(e.out, "   (or add at its end:")
		for l := range strings.SplitSeq(r.lines(), "\n") {
			fmt.Fprintln(e.out, "     "+l)
		}
		fmt.Fprintln(e.out, "   )")
	}
	switch {
	case r.path == "":
		fmt.Fprintln(e.out, "➖ "+r.describe(e, false))
		return false, nil
	case r.present:
		fmt.Fprintf(e.out, "✅ %s already runs secret-proxy env\n", e.tilde(r.path))
		return false, nil
	case r.yes:
	case !e.tty:
		byHand("not a terminal")
		return false, nil
	default:
		fmt.Fprintf(e.err, "Opt every new shell in: append to %s\n  %s\n", e.tilde(r.path), strings.ReplaceAll(r.lines(), "\n", "\n  "))
		if !e.yes("[y/N] ") {
			byHand("no answer yes")
			return false, nil
		}
	}
	old, err := os.ReadFile(r.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644) //nolint:gosec // G302: a shell startup file, as such files are
	if err != nil {
		return false, err
	}
	text := "\n# secret-proxy: shells get placeholders, never real keys. Keep this last.\n" + r.lines() + "\n"
	if len(old) > 0 && old[len(old)-1] != '\n' {
		text = "\n" + text
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	fmt.Fprintf(e.out, "✅ appended to %s. Delete any line there that exports a real key.\n", e.tilde(r.path))
	return true, nil
}
