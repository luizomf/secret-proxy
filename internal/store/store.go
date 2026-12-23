// Package store keeps the real values: the macOS Keychain, systemd
// credentials, a plain directory for tests, or the signed Keychain helper
// (keychain-acl), all behind one small interface, plus the short-lived
// cache the proxy reads them through.
package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/files"
)

// Store reads and writes real secret values. Values only ever live in
// memory here: never in arguments, environment variables, files we write
// in plaintext (except the explicit dir: backend) or logs.
type Store interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// New opens the store a config names: keychain, keychain-acl,
// systemd-creds or dir:PATH.
func New(spec string) (Store, error) {
	switch {
	case spec == "keychain":
		return keychainStore{}, nil
	case spec == "keychain-acl":
		if runtime.GOOS != "darwin" {
			return nil, errors.New("the keychain-acl store is macOS only")
		}
		return keychainACLStore{helper: keychainHelper()}, nil
	case spec == "systemd-creds":
		return SystemdCredsStore{Dir: CredsDir(), Decrypt: DecryptCred}, nil
	case strings.HasPrefix(spec, "dir:"):
		return DirStore{files.ExpandHome(strings.TrimPrefix(spec, "dir:"))}, nil
	}
	return nil, fmt.Errorf("unknown store %q (keychain, keychain-acl, systemd-creds, dir:/path)", spec)
}

// ErrEmpty is what Get returns for an item whose value is empty; Stored
// counts it as not stored when it has to read the value to tell (a store
// with Has counts the item).
var ErrEmpty = errors.New("empty value")

// A store whose tool isn't on this machine: say which store fits, and
// how to switch while the config has no secrets yet.
var (
	errNoKeychain = errors.New("the keychain store is macOS only (no /usr/bin/security here). " +
		"Switch stores while the config has no secrets: secret-proxy setup -store dir:~/.config/secret-proxy/secrets " +
		"(or -store systemd-creds on systemd 256+)")
	ErrNoSystemdCreds = errors.New("the systemd-creds store needs systemd 256+ (no /usr/bin/systemd-creds here). " +
		"Switch stores while the config has no secrets: secret-proxy setup -store dir:~/.config/secret-proxy/secrets " +
		"(one plain file per key, mode 600)")
	// ErrOldSystemd: systemd-creds is there but older than 256, so it
	// doesn't take --user (Ubuntu 24.04 ships 255).
	ErrOldSystemd = errors.New("the systemd-creds store needs systemd 256+ (this systemd-creds doesn't take --user). " +
		"Switch stores while the config has no secrets: secret-proxy setup -store dir:~/.config/secret-proxy/secrets " +
		"(one plain file per key, mode 600)")
)

// MissingTool reports whether err is a command that couldn't start
// because its binary isn't there.
func MissingTool(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}

// Default is a new config's store on this OS.
func Default(goos string) string {
	if goos == "darwin" {
		return "keychain"
	}
	return "systemd-creds"
}

// ErrNotFound is the one Get error that means "nothing stored". Anything
// else (a locked Keychain, a timeout, a store this process can't read)
// means "can't tell", and callers fail closed on it.
var ErrNotFound = errors.New("not stored")

// Stored reports whether st holds a value for name. Only a definite "not
// found" (or, read through Get, an empty value) is false; any other
// failure is an error. A
// store with a Has method answers without reading the value (keychain,
// keychain-acl, systemd-creds, the proxy's store socket).
func Stored(st Store, name string) (bool, error) {
	if h, ok := st.(interface{ Has(string) (bool, error) }); ok {
		return h.Has(name)
	}
	_, err := st.Get(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrEmpty):
		return false, nil
	}
	return false, err
}

// keychainStore uses the macOS login Keychain through /usr/bin/security,
// item: account $USER, service NAME (what `security find-generic-password
// -a "$USER" -s NAME -w` reads, the common shell-script convention).
type keychainStore struct{}

func (keychainStore) Get(name string) (string, error) {
	// A locked Keychain may raise an unlock dialog and wait: give up, so
	// requests fail closed (503) instead of queueing behind it.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityPath, "find-generic-password", "-a", account(), "-s", name, "-w") //nolint:gosec // G204: security by absolute path; name is a checked identifier
	cmd.WaitDelay = 2 * time.Second                                                                           // don't wait on a child that holds the pipes
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", KeychainErr(name, err, stderr.String())
	}
	v := strings.TrimRight(string(out), "\r\n")
	if v == "" {
		return "", ErrEmpty
	}
	return v, nil
}

// Has looks the item up without -w, so no value leaves the Keychain. Over
// SSH, where the login Keychain is usually locked and refuses to hand out
// a value (exit 36), this lookup still answers, so remove -delete-value and add's overwrite check
// work from there too.
func (keychainStore) Has(name string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityPath, "find-generic-password", "-a", account(), "-s", name) //nolint:gosec // G204: our own tool path, arguments as a list, no shell
	cmd.WaitDelay = 2 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr // stdout (the item's attributes, never its value) is dropped
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	if err = KeychainErr(name, err, stderr.String()); errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return false, err
}

// securityNotFound is /usr/bin/security's exit status for "The specified
// item could not be found in the keychain" (errSecItemNotFound).
const securityNotFound = 44

// securityLocked is its exit status for "User interaction is not
// allowed" (errSecInteractionNotAllowed): the login Keychain is locked in
// this session and can't ask, as over SSH, where a read may still work
// but a write never does.
const securityLocked = 36

// errKeychainLocked explains a write the locked login Keychain refused,
// and how to store the value anyway. It never involves the value.
func errKeychainLocked(name string) error {
	return fmt.Errorf("keychain set %s: the login Keychain is locked in this session (over SSH it always is), so nothing was stored. "+
		"add and set hand the value to the running proxy when it runs in the GUI session, and none took it: "+
		"start it there, or restart an older one (secret-proxy doctor says how), and run this again. "+
		"Or run the same command in a terminal on the Mac itself (Terminal, or a tmux started there); "+
		"or the Mac's owner, in their own SSH terminal, first runs: security unlock-keychain ~/Library/Keychains/login.keychain-db "+
		"(it asks for the password: never pass it with -p, never give it to an agent). "+
		"An agent asks its human for either of the last two; it never asks for the password", name)
}

// KeychainErr turns a failed `security` run into an error: ErrNotFound
// only for exit status 44. Its stderr names the item and the reason
// (not found, locked), never a value.
func KeychainErr(name string, err error, stderr string) error {
	if MissingTool(err) {
		return errNoKeychain
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == securityNotFound {
		return fmt.Errorf("keychain %s: %w", name, ErrNotFound)
	}
	return fmt.Errorf("keychain %s: %w: %s", name, err, strings.TrimSpace(stderr))
}

// Delete removes the item. No value is involved.
func (keychainStore) Delete(name string) error {
	cmd := exec.Command(securityPath, "delete-generic-password", "-a", account(), "-s", name) //nolint:gosec // G204: security by absolute path; name is a checked identifier
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return KeychainErr(name, err, stderr.String())
	}
	return nil
}

// account is the Keychain account: the login name, as shell scripts use it.
func account() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// securityLineMax bounds the line Set feeds to `security -i`, which cuts
// input lines near 4 KB: the head would run as a command and overwrite
// the item with a truncated value, the tail as another command.
const securityLineMax = 3900

// keychainLine is the `security -i` command that stores value, or an
// error (that never quotes the value) when the Keychain can't hold it
// as-is: anything but printable ASCII comes back from
// `find-generic-password -w` as a hex dump, and a line past
// securityLineMax is cut.
func keychainLine(account, name, value string) (string, error) {
	if strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return "", fmt.Errorf("keychain set %s: the value must be printable ASCII (the Keychain hands anything else back as hex); nothing stored. %s", name, keychainOther)
	}
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	line := fmt.Sprintf("add-generic-password -U -a \"%s\" -s \"%s\" -w \"%s\"\n",
		q.Replace(account), q.Replace(name), q.Replace(value))
	if len(line) > securityLineMax {
		return "", fmt.Errorf("keychain set %s: the value is too long for the Keychain's command line (%d bytes with escapes, at most %d); nothing stored. %s", name, len(line), securityLineMax, keychainOther)
	}
	return line, nil
}

// keychainOther is where a value the keychain store can't hold goes:
// keychain-acl takes any bytes (up to its helper's 64 KiB). Errors name
// only that safe fix; dir:'s plaintext files stay in the docs.
const keychainOther = "The keychain-acl store takes it (up to 64 KiB): switch with secret-proxy migrate-store keychain-acl " +
	"(in a terminal on the Mac), then run this again"

// securityPath is the Keychain's command-line tool; tests point Set at a
// path that doesn't exist, so nothing they do can reach the Keychain.
var securityPath = "/usr/bin/security"

// Set feeds the command through stdin (`security -i`), so the value never
// shows in a process listing. It checks the value before running anything.
func (keychainStore) Set(name, value string) error {
	line, err := keychainLine(account(), name, value)
	if err != nil {
		return err
	}
	// A locked Keychain may raise a dialog and wait for it: give up
	// rather than hang (the proxy stores values for commands too).
	ctx, cancel := context.WithTimeout(context.Background(), keychainSetTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityPath, "-i")
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(line)
	// Its output is discarded: on a parse error it could echo the line.
	if err := cmd.Run(); err != nil {
		if MissingTool(err) {
			return errNoKeychain
		}
		if ee := (*exec.ExitError)(nil); errors.As(err, &ee) && ee.ExitCode() == securityLocked {
			return errKeychainLocked(name)
		}
		return fmt.Errorf("keychain set %s failed: %w", name, err)
	}
	// security -i exits 0 even when a command fails: read it back.
	got, err := keychainStore{}.Get(name)
	if err != nil || got != value {
		return fmt.Errorf("keychain set %s: read-back does not match, and the previous value (if any) may have been replaced; run set again with the right value", name)
	}
	return nil
}

// keychainSetTimeout bounds `security -i`: long enough to answer a
// Keychain dialog at the Mac, short of a hang.
const keychainSetTimeout = 30 * time.Second

// DirStore keeps one plain file per secret (mode 0600).
type DirStore struct{ Dir string }

// Get reads name's file.
func (d DirStore) Get(name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, name)) //nolint:gosec // G304: name is a checked identifier, no path in it
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", ErrEmpty
	}
	return v, nil
}

// Set writes name's file, mode 0600, atomically.
func (d DirStore) Set(name, value string) error {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return err
	}
	return syncer.WriteAtomic(filepath.Join(d.Dir, name), []byte(value), 0o600)
}

// Delete removes name's file.
func (d DirStore) Delete(name string) error {
	return removeFile(filepath.Join(d.Dir, name), name)
}

// removeFile removes path; a missing file is ErrNotFound.
func removeFile(path, name string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	return err
}

// SystemdCredsStore (Linux, systemd 256+) keeps each value in dir/NAME,
// encrypted by systemd-creds with the host key for this user and the
// credential name secret-proxy_NAME. Get decrypts on demand, like the
// Keychain's lookup: the cache keeps a value for a minute and collapses
// concurrent misses into one decrypt. The service needs no credential
// lines, so nothing in the directory can keep it from starting, and a
// new value needs no restart.
type SystemdCredsStore struct {
	Dir     string
	Decrypt func(file, id string) (string, error) // DecryptCred; tests fake it
}

// systemdCreds is called by absolute path: PATH doesn't get to choose
// what handles a secret. Tests point it at a stand-in.
var systemdCreds = "/usr/bin/systemd-creds" //nolint:gosec // G101: a binary's path, not a credential

// syncer flushes the stores' writes; tests record or fail its syncs.
var syncer files.Syncer

// credID is the name embedded in NAME's encrypted file; decrypt checks it,
// so a file renamed to another secret's name doesn't decrypt as that one.
func credID(name string) string { return "secret-proxy_" + name }

// CredsDir is where the systemd-creds store keeps its encrypted files.
func CredsDir() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".config", "secret-proxy", "creds")
}

// File is the path of name's encrypted file.
func (s SystemdCredsStore) File(name string) string { return filepath.Join(s.Dir, name) }

// Has looks for the file Set would overwrite, without decrypting it.
func (s SystemdCredsStore) Has(name string) (bool, error) {
	_, err := os.Stat(s.File(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Delete removes name's encrypted file.
func (s SystemdCredsStore) Delete(name string) error { return removeFile(s.File(name), name) }

// Get decrypts NAME's file; a missing file is ErrNotFound.
func (s SystemdCredsStore) Get(name string) (string, error) {
	if has, err := s.Has(name); err != nil {
		return "", err
	} else if !has {
		return "", fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	v, err := s.Decrypt(s.File(name), credID(name))
	if err != nil {
		return "", err
	}
	v = strings.TrimRight(v, "\r\n")
	if v == "" {
		return "", ErrEmpty
	}
	return v, nil
}

// Set encrypts into a temp file and renames it into place, so the
// directory never holds half a credential.
func (s SystemdCredsStore) Set(name, value string) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemdCreds, "--user", "encrypt", "--name="+credID(name), "-", tmp.Name()) //nolint:gosec // G204: systemd-creds by absolute path, our own arguments
	cmd.Stdin = strings.NewReader(value)
	cmd.Env = cLocale() // credsErr reads its English error
	// Only stderr goes into an error: it names the problem, never the
	// value (stdout isn't ours to quote).
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if MissingTool(err) {
			return ErrNoSystemdCreds
		}
		return credsErr(fmt.Errorf("systemd-creds encrypt %s: %w %s", name, err, strings.TrimSpace(stderr.String())), stderr.String())
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	// systemd-creds wrote it; flush it, then the rename (see files.WriteAtomic).
	f, err := os.Open(tmp.Name())
	if err != nil {
		return err
	}
	err = syncer.File(f)
	f.Close()
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.File(name)); err != nil {
		return err
	}
	return syncer.SyncDir(s.Dir)
}

// DecryptCred runs systemd-creds --user decrypt on file, expecting the
// credential name id. The value comes back on stdout, into memory only;
// stderr names the problem, never the value.
func DecryptCred(file, id string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemdCreds, "--user", "decrypt", "--name="+id, file, "-") //nolint:gosec // G204: systemd-creds by absolute path, our own arguments
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = cLocale() // credsErr reads its English error
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if MissingTool(err) {
		return "", ErrNoSystemdCreds
	}
	if err != nil {
		return "", credsErr(fmt.Errorf("systemd-creds decrypt %s: %w: %s", filepath.Base(file), err, strings.TrimSpace(stderr.String())), stderr.String())
	}
	return string(out), nil
}

// cLocale is this environment with messages in English.
func cLocale() []string { return append(os.Environ(), "LC_ALL=C") }

// credsErr names the fix when systemd-creds failed for being too old to
// take --user; any other failure stays as it is. stderr is the tool's
// own, which never holds the value.
func credsErr(err error, stderr string) error {
	if strings.Contains(stderr, "--user") && strings.Contains(stderr, "unrecognized option") {
		return fmt.Errorf("%w (%w)", ErrOldSystemd, err)
	}
	return err
}

// MinSystemd is the first systemd whose systemd-creds takes --user.
const MinSystemd = 256

// SystemdVersion is the systemd release systemd-creds reports ("systemd
// 255 (255.4-1ubuntu8.19)" on its first line): 0 and an error when there
// is no systemd-creds or its answer doesn't parse.
func SystemdVersion() (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemdCreds, "--version").Output()
	if err != nil {
		return 0, err
	}
	return parseSystemdVersion(string(out))
}

func parseSystemdVersion(out string) (int, error) {
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "systemd" {
		return 0, fmt.Errorf("systemd-creds --version: unexpected %q", line)
	}
	v, err := strconv.Atoi(f[1])
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("systemd-creds --version: unexpected %q", line)
	}
	return v, nil
}

// Cache keeps values in memory for ttl, so the Keychain isn't asked on
// every request. Failures are not cached: the next request retries
// (a Keychain still locked after boot fixes itself at login).
//
// Requests that arrive while a lookup runs share its result, so a locked
// Keychain costs them one timeout together, not one each in a queue.
type Cache struct {
	Store   Store
	ttl     time.Duration
	mu      sync.Mutex
	vals    map[string]cached
	running map[string]*lookup
}

type lookup struct {
	done  chan struct{}
	v     string
	err   error
	stale bool // Forget ran meanwhile: its answer may be the old value
}

type cached struct {
	v  string
	at time.Time
}

// NewCache reads s through a cache that keeps each value for ttl.
func NewCache(s Store, ttl time.Duration) *Cache {
	return &Cache{Store: s, ttl: ttl, vals: map[string]cached{}, running: map[string]*lookup{}}
}

// Forget drops name's cached value: the next Get reads the store.
func (c *Cache) Forget(name string) {
	c.mu.Lock()
	delete(c.vals, name)
	if l, ok := c.running[name]; ok {
		l.stale = true // a read that started before a new value was stored
	}
	c.mu.Unlock()
}

// Get is name's value: cached while fresh, else read from the store once
// for every caller asking meanwhile.
func (c *Cache) Get(name string) (string, error) {
	c.mu.Lock()
	if e, ok := c.vals[name]; ok && time.Since(e.at) < c.ttl {
		c.mu.Unlock()
		return e.v, nil
	}
	if l, ok := c.running[name]; ok {
		c.mu.Unlock()
		<-l.done
		return l.v, l.err
	}
	l := &lookup{done: make(chan struct{}), err: errors.New("lookup failed")}
	c.running[name] = l
	c.mu.Unlock()

	defer func() { // also on a panic in the store, so waiters never hang
		c.mu.Lock()
		delete(c.running, name)
		delete(c.vals, name)
		if l.err == nil && !l.stale {
			c.vals[name] = cached{l.v, time.Now()}
		}
		c.mu.Unlock()
		close(l.done)
	}()
	v, err := c.Store.Get(name)
	if err == nil && strings.ContainsAny(v, "\r\n\x00") {
		err = errors.New("value has control characters")
	}
	if err != nil {
		l.err = err
		return "", err
	}
	l.v, l.err = v, nil
	return v, nil
}

// Put replaces name's cached value.
func (c *Cache) Put(name, v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vals[name] = cached{v, time.Now()}
}

// OverSSH reports whether getenv's environment is a shell that came in
// over SSH (sshd sets these): there the login Keychain doesn't answer, so
// the keychain stores and doctor both say so instead of blaming the item.
func OverSSH(getenv func(string) string) bool {
	return getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != ""
}

// OutsideGUI says where this process runs when that isn't the Mac's GUI
// session ("in an SSH session", "outside the GUI session (...)"), or ""
// when it is. The login Keychain answers only there, and the SSH
// variables alone don't tell: a shell without them (su -, cron, a launchd
// job outside the GUI) gets no answer either. A probe that fails counts
// as outside, so a caller that refuses on it stays safe.
func OutsideGUI() string { return outsideGUI(os.Getenv, sessionManager, true) }

// SurelyOutsideGUI is OutsideGUI for a caller that excuses something
// there rather than refusing (doctor, which can't read a stored value
// outside the GUI session): a session it can't tell counts as the GUI's.
func SurelyOutsideGUI() string { return outsideGUI(os.Getenv, sessionManager, false) }

func outsideGUI(getenv func(string) string, manager func() (string, error), unsureIsOutside bool) string {
	if OverSSH(getenv) {
		return "in an SSH session"
	}
	m, err := manager()
	if err != nil && !unsureIsOutside {
		return ""
	}
	if err != nil {
		return "in a session it can't tell (launchctl managername: " + err.Error() + ")"
	}
	if m != "Aqua" {
		return "outside the GUI session (launchctl managername: " + m + ")"
	}
	return ""
}

// sessionManager is launchctl's name for this process's session: Aqua in
// the GUI one, Background over SSH or in cron. Tests replace it.
// It runs before every keychain-acl write, the proxy's included, so it
// gets a deadline: a stuck launchctl can't hold the store's one writer.
var sessionManager = func() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", "managername").Output()
	return strings.TrimSpace(string(out)), err
}
