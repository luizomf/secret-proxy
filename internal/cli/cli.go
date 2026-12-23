// Package cli holds what every command shares on its command line, the
// proxy's and the relays': flags parsed anywhere among the arguments,
// comma-separated lists, the usage error main exits 2 for, and the rule
// for a sandbox name (-sandbox NAME).
package cli

// UsageError is a command line a command can't run: one line saying
// what's wrong, then where the full usage is, never the usage itself (an
// agent reading the tail of the output, or a tool that truncates it,
// would lose the error line under it). main exits 2 for it.
type UsageError struct{ Cmd, Msg string }

func (e UsageError) Error() string {
	return e.Msg + "\n  (all flags: secret-proxy " + e.Cmd + " -h)"
}

// IsSandboxName reports whether s may name a sandbox: the name becomes a
// directory name and the log's identity, so short and plain. "host" is the
// log's name for the host.
func IsSandboxName(s string) bool {
	if s == "" || len(s) > 40 || s == "host" || s[0] == '-' || s[0] == '_' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
