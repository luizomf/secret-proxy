package app

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// What `check` and `doctor` tell about one check_url request besides its
// status: what the proxy did with it, from the line it wrote in its
// access log. That line is the proxy's own fixed text: a body that starts
// "secret-proxy:" or a Proxy-Status header could come from the upstream,
// so neither is printed nor trusted.

// proxyAnswer is the proxy's own line for an answer that looks like the
// proxy's: a refusal or a failure. nil: the line says the request went
// upstream (the upstream wrote that body), or there is no line.
func proxyAnswer(a *access) *access {
	if a != nil && (a.Verdict == verdictBlocked || a.Verdict == verdictFailed) {
		return a
	}
	return nil
}

// proxyFix is the fix for an answer the proxy made itself, by the reason
// in its access line. It always ends with the log command, which works
// everywhere (no journald needed).
func proxyFix(a *access, s *Secret, self, cfgPath string) string {
	logCmd := self + " log -n 5"
	var fix string
	switch a.Reason {
	case failTLSCert.reason:
		fix = "if the host uses a private or self-signed CA, add its PEM file to \"extra_roots\" in " + shellQuote(cfgPath)
		if s.ClientCert != "" {
			fix = "if the host's certificate comes from a private CA (a cluster's own), set \"server_ca\" of " + s.Name + " in " + shellQuote(cfgPath)
		}
	case failDNS.reason, failDNSTimeout.reason:
		fix = "the proxy can't resolve the check URL's host: check its spelling against " + strings.Join(s.Hosts, ", ") + " (" + self + " list)"
	case failRefused.reason, failConnTimeout.reason, failUnroutable.reason, failConnectOther.reason:
		fix = "the proxy can't reach the host from here: is it up, and is the port right?"
	case s.Name + " unavailable":
		fix = "store the value: " + self + " set " + s.Name + " (or unlock the store)"
	default:
		if a.Verdict == verdictBlocked {
			fix = "the reason above says what the proxy refused"
		}
	}
	if fix == "" {
		return "read the proxy's access log: " + logCmd
	}
	return fix + "; more in: " + logCmd
}

// accessWait bounds how long check waits for its request's access line:
// the proxy writes it once the response is done.
var accessWait = 2 * time.Second

// probeLine finds the access line of the check_url request with check id
// id: the proxy wrote the id into that request's line, and no other
// request has it. nil: none within accessWait (noLineHint says
// why), or no id (a redirect to another host).
func probeLine(state string, cfg *Config, s *Secret, id string) *access {
	if id == "" {
		return nil
	}
	path := accessFile(state, probeClient(cfg, s))
	for deadline := time.Now().Add(accessWait); ; {
		if a := findLine(path, id); a != nil {
			return a
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// probeClient is the access log label probe's request is logged under:
// "host", or the sandbox whose socket a sandbox-only secret goes through.
func probeClient(cfg *Config, s *Secret) string {
	if sb := cfg.granting(s.Name); s.SandboxOnly && sb != nil {
		return sb.Name
	}
	return "host"
}

// findLine is the line of the request whose check id is id.
func findLine(path, id string) *access {
	if id == "" {
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the proxy's own access log
	if err != nil {
		return nil
	}
	defer f.Close()
	const tail = 256 << 10
	if fi, err := f.Stat(); err == nil && fi.Size() > tail {
		_, _ = f.Seek(fi.Size()-tail, io.SeekStart) // failed: the whole file, read from the start
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var a access
		if json.Unmarshal(sc.Bytes(), &a) == nil && a.Check == id && a.Event == "" {
			return &a
		}
	}
	return nil
}

// noLineHint says why a check request can have no access line, and what
// to do: the proxy that answered predates check ids, or its log left
// refused lines out under a flood of them (accessLog.write).
func noLineHint(state, cfgPath string, e SysEnv) string {
	return "a proxy older than this command writes no line check can find (restart it: " + startFix(state, cfgPath, e) +
		"), and a flood of refused requests can keep a refusal's line out of the log for 10 s (run check again then); " +
		selfCmd(state, cfgPath) + " log -n 5 shows its last lines"
}

// swapVerdict is check's word on what the proxy did with the value.
func swapVerdict(a *access, name, logFile string) string {
	switch {
	case a == nil:
		return "no line in the proxy's access log (" + logFile + ") to tell whether the value was swapped in"
	case slices.Contains(a.Secrets, name):
		return "the proxy swapped the real value in on the way out (access log: swapped " + name + ")"
	}
	return "but the proxy swapped nothing in (access log: " + a.Verdict + "): the placeholder went out as-is"
}
