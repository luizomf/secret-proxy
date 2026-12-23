package app

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/luizomf/secret-proxy/internal/store"
)

// keychainOutside is where doctor runs when that surely isn't the Mac's
// GUI session, for a macOS Keychain store; else "".
func keychainOutside(spec string, e SysEnv) string {
	if !storeViaProxy(spec) {
		return ""
	}
	return e.whereOutsideGUI()
}

// unreadableFix is the fix for a value doctor couldn't read from the
// store spec, outside the GUI session or not (outside).
func unreadableFix(spec, outside, self, set, name string) string {
	switch {
	case spec == "keychain" && outside != "":
		return "run doctor from the GUI session (a terminal on the Mac), where the Keychain answers"
	case spec == "keychain":
		return "unlock the login Keychain (Keychain Access), then run " + self + " doctor"
	case spec == "keychain-acl" && outside != "":
		return "none needed if " + self + " check " + name + " answers: run doctor from the GUI session to see this line green"
	case spec == "keychain-acl":
		// The helper's refusal names its cause; these are the two fixes.
		return "the helper's message above says which: run doctor from the GUI session (the Keychain is locked over SSH), sign this binary (just install-mac), or store the value again (" + set + ")"
	}
	return set
}

// keychainOutsideGUI reports a value doctor couldn't read (readErr) from a
// macOS Keychain store because it runs outside the GUI session (where):
// over SSH the login Keychain refuses to hand out a value (exit 36), but
// whether the item is there is still knowable, and a healthy install
// shouldn't fail for it. It asks the store first (keychain looks the item
// up without reading it), then the running proxy's store socket (the
// proxy runs in the GUI session, and keychain-acl's helper gets no answer
// here). A proxy that answers but won't vouch for this store (it runs
// outside the GUI session too, so it can't read the value either, or it
// uses another store) is a failure. It returns false, reporting nothing,
// when neither can tell; doctor's own failure line then stands. A value
// it finds is added to unreadable, since the environment scan can't
// compare it.
func keychainOutsideGUI(r *report, st store.Store, state, spec, where string, readErr error, s *Secret, set string, unreadable *[]string) bool {
	var proxy *proxyStore
	if state != "" {
		ps := proxyStore{sock: filepath.Join(state, storeSocket), spec: spec}
		_, err := ps.call(storeReq{Op: "hello"})
		switch {
		case err == nil:
			proxy = &ps
		case !errors.Is(err, errNoStoreSocket):
			r.fail(fmt.Sprintf("%s: can't read the store from here (%v), and the running proxy won't vouch for it: %v", s.Name, readErr, err),
				"run the proxy in the Mac's GUI session with this config (its LaunchAgent does, once someone is logged in at the Mac), then run doctor again")
			*unreadable = append(*unreadable, s.Name)
			return true
		}
	}
	has, err := store.Stored(st, s.Name)
	if err != nil && proxy != nil {
		has, err = proxy.Has(s.Name)
	}
	switch {
	case err != nil:
		return false
	case !has && s.IssuedBy != nil:
		r.ok("%s: nothing stored yet; the next %s %s stores the value it returns", s.Name, s.IssuedBy.Method, s.IssuedBy.URL)
		return true
	case !has:
		r.fail(s.Name+": no value stored", set)
		return true
	}
	tested := "run doctor from the GUI session to read it"
	if s.CheckURL != "" {
		tested = "its check_url line below tests it through the proxy"
	}
	r.skip("%s: value stored (%s), not read: this process runs %s, where the login Keychain hands out no values; %s", s.Name, spec, where, tested)
	*unreadable = append(*unreadable, s.Name)
	return true
}
