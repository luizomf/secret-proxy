package app

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// manageFixture: the add fixture's config (OLD_KEY) plus NEW_KEY, both
// values stored in its dir: store.
func manageFixture(t *testing.T) (*addFixture, *fakeSys) {
	t.Helper()
	f := newAddFixture(t)
	if _, _, _, err := f.run(t, realVal, false, "-host", "api.example.com", "NEW_KEY"); err != nil {
		t.Fatal(err)
	}
	must(t, (store.DirStore{Dir: f.storeDir}).Set("OLD_KEY", real2))
	f.before, _ = os.ReadFile(f.cfgPath)
	return f, newFakeSys(t, "darwin")
}

func TestList(t *testing.T) {
	f, s := manageFixture(t)
	os.Remove(filepath.Join(f.storeDir, "OLD_KEY"))
	logDir := filepath.Join(s.home, "Library", "Logs")
	must(t, os.MkdirAll(logDir, 0o755))
	must(t, os.WriteFile(filepath.Join(logDir, "secret-proxy.log"), []byte(`not json
{"time":"2026-12-01T10:00:00Z","level":"INFO","msg":"inject","secret":"NEW_KEY","host":"api.example.com","method":"GET","path":"/a","status":200}
{"time":"2026-12-02T11:30:00Z","level":"INFO","msg":"inject","secret":"NEW_KEY","host":"api.example.com","method":"POST","path":"/b","status":201}
{"time":"2026-12-03T00:00:00Z","level":"WARN","msg":"refuse","host":"api.example.com","reason":"NEW_KEY placeholder in the URL"}
`), 0o644))
	state := filepath.Dir(f.cfgPath)
	// The log is the LaunchAgent's: another state's agent says nothing
	// about this one.
	must(t, os.MkdirAll(filepath.Dir(s.service().path), 0o755))
	must(t, os.WriteFile(s.service().path, []byte(plistFor("/bin/sp", s.service().log, []string{"-state", "/elsewhere", "-config", "/elsewhere/c.json"})), 0o644))
	if err := List(state, f.cfgPath, nil, s.SysEnv); err != nil || strings.Contains(s.out.String(), "POST 201") {
		t.Fatalf("another state's log used: %v\n%s", err, s.out)
	}
	s.out.Reset()
	must(t, os.WriteFile(s.service().path, []byte(plistFor("/bin/sp", s.service().log, []string{"-state", state, "-config", f.cfgPath})), 0o644))
	if err := List(state, f.cfgPath, nil, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	out := s.out.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "NAME") {
		t.Fatalf("want a header and 2 rows:\n%s", out)
	}
	if !strings.Contains(lines[1], "OLD_KEY") || !strings.Contains(lines[1], "api.old.example") || !strings.Contains(lines[1], "MISSING") ||
		!strings.HasSuffix(strings.Join(strings.Fields(lines[1]), " "), "MISSING - host") {
		t.Errorf("OLD_KEY row: %s", lines[1])
	}
	if !strings.Contains(lines[2], "NEW_KEY") || !strings.Contains(lines[2], "Authorization") || !strings.Contains(lines[2], "stored") ||
		!strings.Contains(lines[2], "POST 201") || strings.Contains(lines[2], ":443") {
		t.Errorf("NEW_KEY row: %s", lines[2])
	}
	noValue(t, "list", out+s.errOut.String())

	s = newFakeSys(t, "darwin")
	s.newStore = func(string) (store.Store, error) { return lockedStore{}, nil }
	_ = List(filepath.Dir(f.cfgPath), f.cfgPath, nil, s.SysEnv) // the output is what's checked
	if !strings.Contains(s.out.String(), "unreadable") || !strings.Contains(s.errOut.String(), "locked") {
		t.Errorf("locked store:\n%s%s", s.out, s.errOut)
	}
}

func TestRemove(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		tty      bool
		input    string
		deleted  bool
		wantText string
	}{
		{"flag deletes", []string{"-delete-value", "NEW_KEY"}, false, "", true, "deleted from the store"},
		{"piped keeps", []string{"NEW_KEY"}, false, "", false, "To delete it later: rm "},
		{"terminal yes", []string{"NEW_KEY"}, true, "y\n", true, "deleted from the store"},
		{"terminal default no", []string{"NEW_KEY"}, true, "\n", false, "kept in the store"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, s := manageFixture(t)
			s.tty, s.in = tt.tty, bufio.NewReader(strings.NewReader(tt.input))
			if err := Remove("", f.cfgPath, tt.args, s.SysEnv); err != nil {
				t.Fatal(err)
			}
			out := s.out.String()
			cfg, err := loadConfig(f.cfgPath)
			if err != nil || cfg.secret("NEW_KEY") != nil || cfg.secret("OLD_KEY") == nil {
				t.Fatalf("config: %v %+v", err, cfg)
			}
			// The other entry comes back as written.
			old, _ := decodeConfig(f.before)
			now, _ := decodeConfig(mustRead(t, f.cfgPath))
			if !reflect.DeepEqual(now.Secrets, old.Secrets[:1]) || now.NoProxy == nil {
				t.Errorf("other entries changed: %+v", now)
			}
			_, gerr := (store.DirStore{Dir: f.storeDir}).Get("NEW_KEY")
			if deleted := gerr != nil; deleted != tt.deleted {
				t.Errorf("value deleted = %v, want %v", deleted, tt.deleted)
			}
			if !strings.Contains(out, tt.wantText) || !strings.Contains(out, "Revoke the key at the provider") {
				t.Errorf("output:\n%s", out)
			}
			if tt.tty && !strings.Contains(s.errOut.String(), "[y/N]") {
				t.Errorf("no question:\n%s", s.errOut)
			}
			noValue(t, "remove", out+s.errOut.String())
		})
	}
}

func TestRemoveRefusals(t *testing.T) {
	for _, args := range [][]string{{"MISSING_KEY"}, {realVal}, {"-" + realVal}, {"NEW_KEY", realVal}, {}} {
		f, s := manageFixture(t)
		err := Remove("", f.cfgPath, args, s.SysEnv)
		if err == nil {
			t.Fatalf("%v: no error", args)
		}
		noValue(t, "error", err.Error()+s.out.String()+s.errOut.String())
		if !bytes.Equal(mustRead(t, f.cfgPath), f.before) {
			t.Errorf("%v: config changed", args)
		}
		if _, err := (store.DirStore{Dir: f.storeDir}).Get("NEW_KEY"); err != nil {
			t.Errorf("%v: value gone", args)
		}
	}
	// A store that can't tell is left alone; the entry still goes.
	f, s := manageFixture(t)
	s.newStore = func(string) (store.Store, error) { return lockedStore{}, nil }
	if err := Remove("", f.cfgPath, []string{"-delete-value", "NEW_KEY"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.out.String(), "can't tell whether the store holds one") {
		t.Errorf("output:\n%s", s.out)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A SigV4 pair goes as one: removing either name takes both entries (and
// with -delete-value both values), since neither is valid alone.
func TestRemoveSigV4Pair(t *testing.T) {
	for _, which := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
		f, s := manageFixture(t)
		if _, _, _, err := f.run(t, "AKIA"+"QWERTYZXCVB7ASDF\nwJalrXUtnFEMIK7MDENGbPxRfiCYzzQWERTYasdf\n", false,
			"-host", "s3.example.com", "-sigv4", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID"); err != nil {
			t.Fatal(err)
		}
		if err := Remove("", f.cfgPath, []string{"-delete-value", which}, s.SysEnv); err != nil {
			t.Fatalf("%s: %v", which, err)
		}
		cfg, err := loadConfig(f.cfgPath)
		if err != nil || cfg.secret("AWS_ACCESS_KEY_ID") != nil || cfg.secret("AWS_SECRET_ACCESS_KEY") != nil || cfg.secret("NEW_KEY") == nil {
			t.Fatalf("%s: config %v %+v", which, err, cfg)
		}
		for _, n := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
			if _, err := (store.DirStore{Dir: f.storeDir}).Get(n); err == nil {
				t.Errorf("%s: %s still stored", which, n)
			}
		}
		if out := s.out.String(); !strings.Contains(out, "Removed AWS_") || !strings.Contains(out, "AWS_SECRET_ACCESS_KEY: deleted") {
			t.Errorf("output:\n%s", out)
		}
	}
}

// failDelete is a dir store whose Delete fails for one name.
type failDelete struct {
	store.DirStore
	name string
}

func (f failDelete) Delete(n string) error {
	if n == f.name {
		return errors.New("store busy")
	}
	return f.DirStore.Delete(n)
}

// One value that won't delete doesn't keep the other in the store.
func TestRemoveSigV4PairKeepsGoing(t *testing.T) {
	f, s := manageFixture(t)
	if _, _, _, err := f.run(t, "AKIA"+"QWERTYZXCVB7ASDF\nwJalrXUtnFEMIK7MDENGbPxRfiCYzzQWERTYasdf\n", false,
		"-host", "s3.example.com", "-sigv4", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID"); err != nil {
		t.Fatal(err)
	}
	s.newStore = func(string) (store.Store, error) {
		return failDelete{store.DirStore{Dir: f.storeDir}, "AWS_ACCESS_KEY_ID"}, nil
	}
	err := Remove("", f.cfgPath, []string{"-delete-value", "AWS_ACCESS_KEY_ID"}, s.SysEnv)
	if err == nil || !strings.Contains(err.Error(), "AWS_ACCESS_KEY_ID's value failed") {
		t.Fatalf("err %v", err)
	}
	if _, err := (store.DirStore{Dir: f.storeDir}).Get("AWS_SECRET_ACCESS_KEY"); err == nil {
		t.Error("the secret's value stayed")
	}
}
