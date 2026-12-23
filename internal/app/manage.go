package app

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

const listUsage = `usage: secret-proxy list

One line per secret: its name, hosts, header, whether a value is stored,
its last swap from the proxy's access logs (secret-proxy log), and who
may use it ("host", sandbox names). never prints a value.`

// List prints the configured secrets, one line each (listUsage).
func List(state, cfgPath string, args []string, e SysEnv) error { //nolint:gocognit // one table row per secret, each column worked out beside where it's printed
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, listUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "list", Msg: "list takes no arguments"}
	}
	cfg, err := loadConfig(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no config at %s; start with: secret-proxy setup", cfgPath)
	} else if err != nil {
		return err
	}
	if len(cfg.Secrets) == 0 {
		fmt.Fprintln(e.out, "No secrets yet. Add one: secret-proxy add NAME")
		return nil
	}
	st, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	last := accessLastUses(state)
	if svc := e.service(); svc.serves(state, cfgPath) {
		// The service's own log, where it has one (macOS), for uses older
		// than the access logs keep.
		for k, v := range lastUses(svc.log) {
			if v > last[k] { // same layout, local time first: sorts as text
				last[k] = v
			}
		}
	}
	tw := tabwriter.NewWriter(e.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tHOSTS\tWHERE\tVALUE\tLAST USE\tUSED BY")
	var problems []string
	for _, s := range cfg.Secrets {
		value := "stored"
		if s.minting() {
			value = "issued"
		} else if has, err := store.Stored(st, s.Name); err != nil {
			value = "unreadable"
			problems = append(problems, fmt.Sprintf("%s: %v", s.Name, err))
		} else if !has {
			value = "MISSING"
		}
		var hosts []string
		for _, h := range s.Hosts {
			hosts = append(hosts, strings.TrimSuffix(h, ":443"))
		}
		use := last[s.Name]
		if use == "" {
			use = "-"
		}
		users := cfg.grantedTo(s.Name)
		if !s.SandboxOnly {
			users = append([]string{"host"}, users...)
		}
		usedBy := strings.Join(users, ",")
		if usedBy == "" {
			usedBy = "nobody" // sandbox-only, and no sandbox lists it
		}
		where := s.locations()
		if k := cfg.signsFor(s.Name); k != nil && len(where) == 0 {
			where = []string{"signs:" + k.Name} // a SigV4 secret access key
		}
		if s.isMail() { // a mail password: the mail relays sign in with it
			hosts, where = s.mailServers()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, strings.Join(hosts, ","), strings.Join(where, ","), value, use, usedBy)
	}
	tw.Flush()
	for _, p := range problems {
		fmt.Fprintln(e.err, "store:", p)
	}
	return nil
}

// serves reports whether the installed service (LaunchAgent or systemd
// unit) runs this state, so its log and its settings are this state's:
// the default state runs without -state.
func (s service) serves(state, cfgPath string) bool {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return false
	}
	// The -state the service passes (a unit written by hand may pass
	// none: the default state). setup spells the default state out when
	// the shell sets XDG_STATE_HOME.
	var args []string
	if s.e.goos == "darwin" {
		for _, m := range plistString.FindAllStringSubmatch(string(b), -1) {
			args = append(args, html.UnescapeString(m[1]))
		}
	} else {
		var exec string
		// A line ending in a backslash goes on in the next.
		for l := range strings.SplitSeq(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ExecStart="); ok {
				exec = v
			}
		}
		if exec == "" {
			return false
		}
		args = unitArgs(strings.ReplaceAll(exec, "%h", s.e.home))
	}
	got, ok := stateArg(args)
	if !ok {
		return filepath.Clean(state) == filepath.Clean(DefaultState()) && MayCreateConfig(cfgPath)
	}
	return filepath.Clean(got) == filepath.Clean(state)
}

var plistString = regexp.MustCompile(`<string>([^<]*)</string>`)

// lastUses reads the end of the proxy's JSON log (its older file
// first, so a fresh rotation keeps the last uses) and returns each
// secret's last "inject" line as "2006-01-02 15:04 GET 200". The log
// holds names, hosts and paths, never values. No log, no entries.
func lastUses(logPath string) map[string]string {
	out := map[string]string{}
	if logPath == "" {
		return out
	}
	readLastUses(rotated(logPath, 1), out)
	readLastUses(logPath, out)
	return out
}

// accessLastUses reads the end of every access log in state (the
// host's and each sandbox's, older files first) and returns each
// secret's last swap in lastUses' layout. They are written on every
// system, journald or not.
func accessLastUses(state string) map[string]string {
	out := map[string]string{}
	for _, base := range logBases(state, "") {
		for _, f := range logChain(base) {
			fh, err := os.Open(f) //nolint:gosec // G304: the proxy's own access logs
			if err != nil {
				continue
			}
			const tail = 1 << 20
			if fi, err := fh.Stat(); err == nil && fi.Size() > tail {
				_, _ = fh.Seek(fi.Size()-tail, io.SeekStart) // failed: the whole file, read from the start
			}
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				var a access
				// Swapped only: a request refused or failed may still name
				// the secret it carried.
				if json.Unmarshal(sc.Bytes(), &a) != nil || a.Verdict != verdictSwapped {
					continue
				}
				for _, name := range a.Secrets {
					if v := fmt.Sprintf("%s %s %d", a.Time.Local().Format("2006-01-02 15:04"), a.Method, a.Status); v > out[name] {
						out[name] = v
					}
				}
			}
			fh.Close()
		}
	}
	return out
}

func readLastUses(logPath string, out map[string]string) {
	f, err := os.Open(logPath) //nolint:gosec // G304: the proxy's own access log
	if err != nil {
		return
	}
	defer f.Close()
	const tail = 1 << 20
	if fi, err := f.Stat(); err == nil && fi.Size() > tail {
		_, _ = f.Seek(fi.Size()-tail, io.SeekStart) // failed: the whole file, read from the start
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var l struct {
			Time   time.Time `json:"time"`
			Msg    string    `json:"msg"`
			Secret string    `json:"secret"`
			Method string    `json:"method"`
			Status int       `json:"status"`
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Msg != "inject" || l.Secret == "" {
			continue
		}
		out[l.Secret] = fmt.Sprintf("%s %s %d", l.Time.Local().Format("2006-01-02 15:04"), l.Method, l.Status)
	}
}

const removeUsage = `usage: secret-proxy remove [-delete-value] NAME

Takes NAME out of the config (atomically, like add). On a terminal it
then offers to delete the stored value too, default no; -delete-value
deletes it without asking. Revoke the key at the provider as well:
removing it here doesn't make it invalid.`

// Remove takes a secret out of the config, and its stored value too
// when asked (removeUsage).
func Remove(state, cfgPath string, args []string, e SysEnv) error { //nolint:gocognit // remove's steps in the order they must run: the config written first, then each stored value deleted, kept or reported, then what's left to do
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	deleteValue := fs.Bool("delete-value", false, "")
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, removeUsage)
		return nil
	} else if err != nil {
		return cli.UsageError{Cmd: "remove", Msg: "remove: " + err.Error()}
	}
	if len(pos) != 1 {
		return cli.UsageError{Cmd: "remove", Msg: "remove takes exactly one NAME"}
	}
	name := pos[0]
	if !files.Exists(cfgPath) {
		return fmt.Errorf("no config at %s; nothing to remove", cfgPath)
	}
	raw, cfg, orig, err := readConfigForEdit(cfgPath, false)
	if err != nil {
		return err
	}
	// Never quoted back: it may be a key typed where NAME goes.
	if cfg.secret(name) == nil {
		return fmt.Errorf("that name is not in %s; secret-proxy list shows the names", cfgPath)
	}
	// A SigV4 pair goes together: neither entry is valid without the other.
	names := []string{name}
	if k := cfg.signsFor(name); k != nil {
		names = append(names, k.Name)
	} else if v := cfg.secret(name).SigV4; v != nil {
		names = append(names, v.SecretKey)
	}
	st, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	has, serr := map[string]bool{}, map[string]error{}
	some := false
	for _, n := range names {
		has[n], serr[n] = store.Stored(st, n)
		some = some || has[n]
	}
	both := strings.Join(names, " and ")
	del := *deleteValue
	if some && !del && e.tty {
		del = e.yes(fmt.Sprintf("Also delete the stored value of %s (%s)? It can't be undone. [y/N] ", both, cfg.Store))
	}

	c, grantedTo := configWithout(raw, names)
	out, err := encodeConfig(c, cfgPath)
	if err != nil {
		return err
	}
	if err := writeConfig(cfgPath, orig, out); err != nil {
		return fmt.Errorf("%w; nothing removed, run remove again", err)
	}
	if down := e.probeProxy(cfg.Listen, state); down == nil {
		fmt.Fprintf(e.out, "Removed %s from %s. The running proxy drops it within 2 seconds.\n", both, cfgPath)
	} else {
		fmt.Fprintf(e.out, "Removed %s from %s. The proxy isn't running (%s: %v), so there was nothing to reload.\n  To start it: %s\n",
			both, cfgPath, cfg.Listen, down, startFix(state, cfgPath, e))
	}
	if len(grantedTo) > 0 {
		fmt.Fprintf(e.out, "  Also took it from the sandboxes %s; restart their containers to drop the placeholder.\n", strings.Join(grantedTo, ", "))
	}
	refreshCA(e.err, state, cfgPath)

	var errs []error
	kept := false
	for _, n := range names {
		byHand := deleteCmd(cfg.Store, n)
		label := "  value"
		if len(names) > 1 {
			label = "  " + n
		}
		switch {
		case serr[n] != nil:
			fmt.Fprintf(e.out, "%s: can't tell whether the store holds one (%v); left as is. To delete it: %s\n", label, serr[n], byHand)
		case !has[n]:
			fmt.Fprintf(e.out, "%s: none stored\n", label)
		case del:
			if err := st.Delete(n); err != nil && !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, fmt.Errorf("the config entry is gone, but deleting %s's value failed: %w. Delete it by hand: %s", n, err, byHand))
				continue
			}
			fmt.Fprintf(e.out, "%s: deleted from the store (%s)\n", label, cfg.Store)
		default:
			why := ""
			if !e.tty {
				why = "; not asked, stdin isn't a terminal: -delete-value deletes it"
			}
			fmt.Fprintf(e.out, "%s: kept in the store (%s%s). To delete it later: %s\n", label, cfg.Store, why, byHand)
			kept = true
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	fmt.Fprintln(e.out, "\nNext:")
	fmt.Fprintln(e.out, "  - Revoke the key at the provider if you no longer need it: removing it here doesn't invalidate it.")
	if kept {
		fmt.Fprintf(e.out, "  - Adding %s again needs add -replace, which overwrites the kept value.\n", name)
	}
	if !cfg.secret(name).SandboxOnly { // host shells never had a sandbox-only one
		fmt.Fprintf(e.out, "  - Shells opened before still export %s's placeholder (harmless); new ones won't.\n", both)
	}
	return nil
}

// configWithout is raw without the secrets names, and without their
// grants: a sandbox naming a missing secret is a broken config, and the
// running proxy would keep the old one, secret and all. grantedTo names
// the sandboxes that lost one.
func configWithout(raw *Config, names []string) (c Config, grantedTo []string) {
	c = *raw
	c.Secrets = slices.DeleteFunc(slices.Clone(raw.Secrets), func(s Secret) bool { return slices.Contains(names, s.Name) })
	c.Sandboxes = slices.Clone(raw.Sandboxes)
	for i, sb := range c.Sandboxes {
		if slices.ContainsFunc(names, sb.grants) {
			grantedTo = append(grantedTo, sb.Name)
			c.Sandboxes[i].Secrets = slices.DeleteFunc(slices.Clone(sb.Secrets), func(g string) bool {
				_, n := grantParts(g)
				return slices.Contains(names, n)
			})
		}
	}
	return c, grantedTo
}

// deleteCmd is how a person deletes NAME's value from the store by hand.
func deleteCmd(store, name string) string {
	switch {
	case store == "keychain":
		return `security delete-generic-password -a "$USER" -s ` + name
	case store == "keychain-acl":
		return `security delete-generic-password -a "$USER" -s secret-proxy:` + name
	case store == "systemd-creds":
		return "rm ~/.config/secret-proxy/creds/" + name
	case strings.HasPrefix(store, "dir:"):
		return "rm " + shellQuote(filepath.Join(files.ExpandHome(strings.TrimPrefix(store, "dir:")), name))
	}
	return "see your store's docs"
}

// unitArgs splits a systemd ExecStart line into its arguments: double
// or single quotes group, a backslash escapes, %% is %.
func unitArgs(line string) []string {
	var out []string
	var cur strings.Builder
	in, quote, esc := false, rune(0), false
	for _, r := range line {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			esc, in = true, true
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, in = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	for i := range out {
		out[i] = strings.ReplaceAll(out[i], "%%", "%")
	}
	return out
}

// stateArg is the value of -state in args, in any form Go's flag
// package takes (-state X, --state X, -state=X, --state=X); the last
// one wins, as there.
func stateArg(args []string) (state string, found bool) {
	for i, a := range args {
		name, val, eq := strings.Cut(strings.TrimPrefix(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "state" && name != "-state" {
			continue
		}
		if eq {
			state, found = val, true
		} else if i+1 < len(args) {
			state, found = args[i+1], true
		}
	}
	return state, found
}
