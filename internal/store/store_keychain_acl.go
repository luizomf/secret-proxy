package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// keychainACLStore ("store": "keychain-acl", macOS) keeps values in login
// Keychain items that only its helper can read without a password dialog:
// `security find-generic-password -w` prompts instead of printing. The
// items (service "secret-proxy:NAME") belong to secret-proxy-keychain,
// a small signed program installed beside this binary, which answers only
// a secret-proxy signed with the same certificate
// (deploy/keychain-helper). So this binary has to be signed too: `just
// install-mac` does both.
type keychainACLStore struct{ helper string }

// keychainHelper is where the helper lives: beside this binary. Tests
// point it at a script.
var keychainHelper = func() string {
	exe, err := os.Executable()
	if err != nil {
		return "secret-proxy-keychain"
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Join(filepath.Dir(exe), "secret-proxy-keychain")
}

var errNoKeychainHelper = errors.New("the keychain-acl store needs its signed helper, secret-proxy-keychain, beside the secret-proxy binary (macOS only). " +
	"From the source repo: just sign-identity helper-install install-mac")

// run starts the helper for one verb. Its stdout is the value (get) or
// nothing; its stderr names the problem, never a value.
func (s keychainACLStore) run(verb, name, stdin string) (string, error) {
	// The helper never raises a dialog, but a stuck securityd shouldn't
	// queue requests behind it either.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.helper, verb, name) //nolint:gosec // G204: our own helper, beside this binary
	cmd.WaitDelay = 2 * time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil {
		return string(out), nil
	}
	if MissingTool(err) {
		return "", errNoKeychainHelper
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == securityNotFound {
		return "", fmt.Errorf("keychain-acl %s: %w", name, ErrNotFound)
	}
	msg := strings.TrimSpace(stderr.String())
	if where := OutsideGUI(); where != "" {
		// Outside the GUI session the login Keychain refuses the helper
		// with the same status as an item that belongs to someone else,
		// and the helper's advice for that (delete the item) would throw
		// the value away.
		first, _, _ := strings.Cut(msg, "\n")
		return "", fmt.Errorf("keychain-acl %s: %w: %s\nThis process runs %s, where the login Keychain doesn't answer: nothing is wrong with the item, don't delete it. Run this from the GUI session (add and set from here go through the running proxy, once it answers); to test the key from here: secret-proxy check %s", name, err, first, where, name)
	}
	return "", fmt.Errorf("keychain-acl %s: %w: %s", name, err, msg)
}

func (s keychainACLStore) Get(name string) (string, error) {
	out, err := s.run("get", name, "")
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(out, "\r\n")
	if v == "" {
		return "", ErrEmpty
	}
	return v, nil
}

// Has asks for the item's attributes only: no value leaves the Keychain.
func (s keychainACLStore) Has(name string) (bool, error) {
	_, err := s.run("has", name, "")
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Set hands the value to the helper on stdin, then reads it back.
func (s keychainACLStore) Set(name, value string) error {
	if value == "" {
		return ErrEmpty
	}
	// Outside the GUI session (SSH, but also su -, cron) the Keychain
	// refuses the helper's read as it would for an item of another build.
	// A helper built before set stopped deleting replaces such an item:
	// delete, then an add that fails there, losing the stored value. This
	// binary can't tell which helper it runs, so the refusal stays.
	if where := OutsideGUI(); where != "" {
		return fmt.Errorf("keychain-acl set %s: refused, since this process runs %s, where the login Keychain doesn't answer its helper and the stored value could be lost; nothing stored. "+
			"add and set hand the value to the running proxy when it runs in the GUI session, and none took it: "+
			"start it there, or restart an older one (secret-proxy doctor says how), and run this again. "+
			"Or run the same command in a terminal on the Mac itself (a new Terminal window); an agent asks its human to", name, where)
	}
	if _, err := s.run("set", name, value); err != nil {
		return err
	}
	got, err := s.Get(name)
	if err != nil || got != value {
		return fmt.Errorf("keychain-acl set %s: read-back does not match, and the previous value (if any) may have been replaced; run set again with the right value", name)
	}
	return nil
}

func (s keychainACLStore) Delete(name string) error {
	_, err := s.run("del", name, "")
	return err
}
