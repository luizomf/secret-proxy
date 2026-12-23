package app

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// A program holds the CA certificate it read at start. When the bound
// hosts change, the CA is issued again (same key and subject) with new
// name constraints, and a program started before that still checks the
// proxy's leaves against the old ones: every host bound since fails its
// TLS handshake ("permitted subtree violation" from OpenSSL, "not
// authorized to sign for this name" from Go) until it restarts. It needn't
// use the new secret: any request it sends to that host through the proxy
// is now intercepted. Node and long-running Python read their CA file
// once; curl, git and gh read it on every run.
//
// doctor lists such programs. It prints a pid, an executable's name and a
// start time, never a command line or an environment value (either can
// carry a secret).

// caClient is a running process whose environment points a CA variable at
// bundle.pem.
type caClient struct {
	pid   int
	name  string // executable's base name
	start time.Time
}

// caVars are the variables `env` points at bundle.pem.
var caVars = []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"}

// noTLS hold the CA variables only to pass them on: shells, terminal
// multiplexers and logins make no TLS connection of their own.
var noTLS = map[string]bool{
	"bash": true, "zsh": true, "sh": true, "dash": true, "fish": true, "ksh": true, "tcsh": true, "nu": true,
	"tmux": true, "screen": true, "zellij": true, "login": true, "sshd": true, "sshd-session": true,
	"mosh-server": true, "sudo": true, "su": true, "env": true,
}

// ownName is this program's name. None of its processes needs a restart
// when the CA is issued again, though one started from an opted-in shell
// holds the variables: the proxy signs with the CA as last issued and
// dials upstreams directly, refusing a chain to its own CA (refuseOwnCA);
// the relays and the catcher make no TLS connection through the proxy.
const ownName = "secret-proxy"

// staleClients are the clients started before the CA certificate was
// issued, shells, multiplexers and this program left out, oldest first. Start times
// come in whole seconds, so the issue time is cut to its second: a
// program started in that same second counts as after.
func staleClients(all []caClient, issued time.Time) []caClient {
	issued = issued.Truncate(time.Second)
	var out []caClient
	for _, c := range all {
		if c.name != "" && c.start.Before(issued) && !noTLS[c.name] && c.name != ownName && c.pid != os.Getpid() {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b caClient) int { return a.start.Compare(b.start) })
	return out
}

// staleCheck is doctor's line for programs that hold an older CA.
func staleCheck(r *report, caPath, bundle string, e SysEnv) {
	if e.caClients == nil {
		return
	}
	fi, err := os.Stat(caPath)
	if err != nil {
		return // the CA check already failed
	}
	issued := fi.ModTime()
	all, err := e.caClients(bundle)
	if err != nil {
		r.skip("can't list the programs using bundle.pem: %v", err)
		return
	}
	old := staleClients(all, issued)
	if len(old) == 0 {
		r.ok("none of this user's programs visible here holds a CA older than ca.pem (issued %s)", issued.Format("2006-01-02 15:04"))
		return
	}
	var names []string
	for _, c := range old {
		names = append(names, fmt.Sprintf("%s (pid %d, since %s)", printable(c.name), c.pid, c.start.Format("01-02 15:04")))
	}
	// A warning, not a failure: doctor can't tell whether a program ever
	// calls a host bound since, nor whether the change widened the CA.
	r.warn(fmt.Sprintf("%d program(s) started before the CA was last issued (%s); if one calls a host bound since (a sandbox-only secret's hosts aside: host programs tunnel those), it fails TLS there: %s",
		len(old), issued.Format("2006-01-02 15:04"), strings.Join(names, ", ")), "restart those that do")
}

// printable drops control characters: a process names itself.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// realCAClients lists the caClients of this OS, or is nil where doctor
// can't look.
func realCAClients(goos string) func(bundle string) ([]caClient, error) {
	switch goos {
	case "linux":
		return func(bundle string) ([]caClient, error) { return procClients("/proc", bundle) }
	case "darwin":
		return psClients
	}
	return nil
}

// clockTicks is USER_HZ, the unit of /proc/PID/stat's start time: 100 on
// every Linux architecture Go supports.
const clockTicks = 100

// procClients reads a Linux /proc (root): processes this user may read
// whose environment sets a CA variable to bundle exactly.
func procClients(root, bundle string) ([]caClient, error) {
	boot, err := bootTime(filepath.Join(root, "stat"))
	if err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []caClient
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(root, d.Name())
		env, err := os.ReadFile(filepath.Join(dir, "environ")) //nolint:gosec // G304: an entry of a numbered /proc dir
		if err != nil || !envPoints(bytes.Split(env, []byte{0}), bundle) {
			continue // another user's, gone, or not opted in
		}
		stat, err := os.ReadFile(filepath.Join(dir, "stat")) //nolint:gosec // G304: an entry of a numbered /proc dir
		if err != nil {
			continue
		}
		// Field 22 is the start time; field 2, the name in parentheses,
		// may hold spaces and parentheses itself.
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(f) < 20 {
			continue
		}
		ticks, err := strconv.ParseInt(f[19], 10, 64)
		if err != nil {
			continue
		}
		name := ""
		if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
			name = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
		} else if comm, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil { //nolint:gosec // G304: an entry of a numbered /proc dir
			name = strings.TrimSpace(string(comm))
		}
		start := boot.Add(time.Duration(ticks) * (time.Second / clockTicks))
		out = append(out, caClient{pid: pid, name: name, start: start})
	}
	return out, nil
}

func bootTime(statPath string) (time.Time, error) {
	b, err := os.ReadFile(statPath) //nolint:gosec // G304: /proc/stat, or a test's stand-in
	if err != nil {
		return time.Time{}, err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, err
			}
			return time.Unix(s, 0), nil
		}
	}
	return time.Time{}, errors.New("no btime in " + statPath)
}

// envPoints tells whether one of the CA variables in env equals bundle.
func envPoints(env [][]byte, bundle string) bool {
	for _, kv := range env {
		k, v, ok := bytes.Cut(kv, []byte("="))
		if ok && string(v) == bundle && slices.Contains(caVars, string(k)) {
			return true
		}
	}
	return false
}

// psClients asks macOS's ps: -E appends each process's environment
// (this user's processes only) to its command line. LC_ALL=C keeps lstart
// in English ("qui 10 dez" under pt_BR wouldn't parse).
func psClients(bundle string) ([]caClient, error) {
	ps := func(args ...string) ([]byte, error) {
		c := exec.Command("/bin/ps", args...) //nolint:gosec // G204: fixed binary, our own flags
		c.Env = append(os.Environ(), "LC_ALL=C")
		return c.Output()
	}
	withEnv, err := ps("-A", "-ww", "-E", "-o", "pid=,lstart=,command=")
	if err != nil {
		return nil, err
	}
	names, err := ps("-A", "-o", "pid=,comm=")
	if err != nil {
		return nil, err
	}
	return parsePS(withEnv, names, bundle, time.Local), nil
}

// parsePS reads `ps -E -o pid=,lstart=,command=` and `ps -o pid=,comm=`.
// The environment follows the arguments, space-separated, so a variable
// matches when "NAME=bundle" ends at a space or at the line's end.
func parsePS(withEnv, names []byte, bundle string, loc *time.Location) []caClient {
	comm := map[int]string{}
	for line := range strings.SplitSeq(string(names), "\n") {
		pid, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
		if n, err := strconv.Atoi(pid); ok && err == nil {
			// A login shell's comm starts with "-" (-zsh).
			comm[n] = strings.TrimPrefix(filepath.Base(strings.TrimSpace(rest)), "-")
		}
	}
	var out []caClient
	for line := range strings.SplitSeq(string(withEnv), "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		// lstart: "Thu Dec 10 12:44:02 2026", day space-padded.
		start, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", strings.Join(f[1:6], " "), loc)
		if err != nil {
			continue
		}
		padded := " " + line + " "
		if slices.ContainsFunc(caVars, func(k string) bool { return strings.Contains(padded, " "+k+"="+bundle+" ") }) {
			out = append(out, caClient{pid: pid, name: comm[pid], start: start})
		}
	}
	return out
}

// staleOrUntrusted is the access log's reason when a client breaks off
// the TLS handshake with the proxy's leaf. Clients don't say why: Go sends
// "bad certificate" whatever the cause, Node just closes. Both causes it
// can be go in the text.
const staleOrUntrusted = "client broke off the TLS handshake: it doesn't trust bundle.pem, or it started before this host was bound and holds the older CA (restart it; secret-proxy doctor lists such programs)"
