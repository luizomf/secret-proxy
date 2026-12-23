package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeHelper is a shell stand-in for secret-proxy-keychain: one file per
// name in dir, the helper's exit codes, and "REFUSE" refuses like the
// real one does for an unsigned caller.
func fakeHelper(t *testing.T) (keychainACLStore, string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "helper")
	body := `#!/bin/sh
f="` + dir + `/item-$2"
[ "$2" = REFUSE ] && { echo "refused: the calling program is not the signed secret-proxy" >&2; exit 1; }
case "$1" in
get) [ -f "$f" ] || { echo "not found" >&2; exit 44; }; cat "$f" ;;
has) [ -f "$f" ] || exit 44 ;;
set) cat > "$f"; [ -s "$f" ] || { rm -f "$f"; echo "empty value" >&2; exit 1; } ;;
del) [ -f "$f" ] || exit 44; rm "$f" ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return keychainACLStore{helper: script}, dir
}

func TestKeychainACLStore(t *testing.T) {
	session(t, false, "Aqua") // the suite also runs over SSH
	st, _ := fakeHelper(t)
	if _, err := st.Get("K"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing item: %v", err)
	}
	if has, err := Stored(st, "K"); has || err != nil {
		t.Fatalf("stored before set: %v %v", has, err)
	}
	if err := st.Set("K", realVal); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Get("K"); err != nil || got != realVal {
		t.Fatalf("get after set: %v", err)
	}
	if has, err := Stored(st, "K"); !has || err != nil {
		t.Fatalf("stored after set: %v %v", has, err)
	}
	if err := st.Delete("K"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("K"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if err := st.Set("K", ""); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty value: %v", err)
	}

	// A refusal is "can't tell", never "not stored": callers fail closed.
	_, err := st.Get("REFUSE")
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "not the signed secret-proxy") {
		t.Errorf("refusal: %v", err)
	}
	if _, err := Stored(st, "REFUSE"); err == nil {
		t.Error("stored() took a refusal for an answer")
	}

	// No helper installed: the error names the fix.
	gone := keychainACLStore{helper: filepath.Join(t.TempDir(), "nope")}
	if _, err := gone.Get("K"); !errors.Is(err, errNoKeychainHelper) {
		t.Errorf("missing helper: %v", err)
	}
	if s, err := New("keychain-acl"); (runtime.GOOS == "darwin") != (err == nil && s != nil) {
		t.Errorf("newStore on %s: %v", runtime.GOOS, err)
	}
}

// session makes OutsideGUI see a shell with or without the SSH variables
// and launchctl naming its session manager (an error for ""), whatever
// session the suite itself runs in.
func session(t *testing.T, ssh bool, manager string) {
	t.Helper()
	conn := ""
	if ssh {
		conn = "client 50000 server 22"
	}
	t.Setenv("SSH_CONNECTION", conn)
	t.Setenv("SSH_TTY", "")
	was := sessionManager
	sessionManager = func() (string, error) {
		if manager == "" {
			return "", errors.New("exec: no launchctl")
		}
		return manager, nil
	}
	t.Cleanup(func() { sessionManager = was })
}

// Outside the GUI session (SSH, or a shell without its variables: su -,
// cron) a refused read must not carry the helper's "delete the item"
// advice, since the item is fine and the Keychain just doesn't answer
// there; and set must not reach the helper, whose replace path (delete,
// then an add that fails) would lose the stored value.
func TestKeychainACLOutsideGUI(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ssh     bool
		manager string
		outside bool
	}{
		{"GUI", false, "Aqua", false},
		{"SSH", true, "Aqua", true},
		{"SSH background", true, "Background", true},
		{"no SSH variables, background (su -, cron)", false, "Background", true},
		{"session unknown", false, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			helper, calls := filepath.Join(dir, "helper"), filepath.Join(dir, "calls")
			script := "#!/bin/sh\necho \"$1\" >> '" + calls + "'\n[ \"$1\" = set ] && exit 0\necho 'status line (-25293)' >&2\necho 'Delete it (security delete-generic-password)' >&2\nexit 1\n"
			if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			session(t, tc.ssh, tc.manager)
			st := keychainACLStore{helper: helper}
			_, err := st.Get("X")
			if err == nil || !strings.Contains(err.Error(), "-25293") {
				t.Fatalf("get: %v", err)
			}
			advice := strings.Contains(err.Error(), "delete-generic-password")
			if tc.outside && (advice || !strings.Contains(err.Error(), "don't delete it")) {
				t.Errorf("get outside the GUI session: %v", err)
			}
			if !tc.outside && !advice {
				t.Errorf("get in the GUI session lost the helper's advice: %v", err)
			}
			os.Remove(calls)
			err = st.Set("X", "v") // the read-back fails here even when set runs
			b, _ := os.ReadFile(calls)
			reached := strings.Contains(string(b), "set")
			if tc.outside && (err == nil || reached) {
				t.Errorf("set outside the GUI session reached the helper (%q): %v", b, err)
			}
			if !tc.outside && !reached {
				t.Errorf("set in the GUI session never reached the helper: %v", err)
			}
		})
	}
}

// OutsideGUI counts a session it can't tell as outside, since its callers
// refuse there; SurelyOutsideGUI, for doctor, which excuses an unreadable
// value there, counts it as the GUI's.
func TestSurelyOutsideGUI(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ssh           bool
		manager       string
		outside, sure bool
	}{
		{"GUI", false, "Aqua", false, false},
		{"SSH", true, "Aqua", true, true},
		{"background", false, "Background", true, true},
		{"session unknown", false, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session(t, tc.ssh, tc.manager)
			if got := OutsideGUI() != ""; got != tc.outside {
				t.Errorf("OutsideGUI: %q", OutsideGUI())
			}
			if got := SurelyOutsideGUI() != ""; got != tc.sure {
				t.Errorf("SurelyOutsideGUI: %q", SurelyOutsideGUI())
			}
		})
	}
}
