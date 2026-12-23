package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// migrate-store copies every value, reads it back, switches the config and
// deletes nothing; -drop then empties the old store.
func TestMigrateStore(t *testing.T) {
	f, s := manageFixture(t)
	newDir := filepath.Join(t.TempDir(), "new")
	spec := "dir:" + newDir
	before, _ := loadConfig(f.cfgPath)

	if err := MigrateStore(f.cfgPath, []string{spec}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	noValue(t, "output", s.out.String())
	cfg, err := loadConfig(f.cfgPath)
	if err != nil || cfg.Store != spec || len(cfg.Secrets) != len(before.Secrets) {
		t.Fatalf("config after: %v %+v", err, cfg)
	}
	for name, want := range map[string]string{"NEW_KEY": realVal, "OLD_KEY": real2} {
		if got, err := (store.DirStore{Dir: newDir}).Get(name); err != nil || got != want {
			t.Errorf("%s in the new store: %v", name, err)
		}
		if got, err := (store.DirStore{Dir: f.storeDir}).Get(name); err != nil || got != want {
			t.Errorf("%s left the old store: %v", name, err)
		}
	}
	if !strings.Contains(s.out.String(), "migrate-store -drop "+before.Store) {
		t.Errorf("no next step:\n%s", s.out)
	}

	// Same store again: refused.
	if err := MigrateStore(f.cfgPath, []string{spec}, s.SysEnv); err == nil {
		t.Error("migrating to the current store: no error")
	}

	// -drop keeps a value the current store can't hand back, and one that
	// differs, and says so.
	must(t, (store.DirStore{Dir: newDir}).Delete("OLD_KEY"))
	s.out.Reset()
	if err := MigrateStore(f.cfgPath, []string{"-drop", before.Store}, s.SysEnv); err == nil {
		t.Error("drop with a value missing from the current store: no error")
	}
	if _, err := (store.DirStore{Dir: f.storeDir}).Get("OLD_KEY"); err != nil {
		t.Errorf("OLD_KEY's only copy was dropped: %v", err)
	}
	if _, err := (store.DirStore{Dir: f.storeDir}).Get("NEW_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("NEW_KEY still in the old store: %v", err)
	}
	noValue(t, "drop output", s.out.String())
}

// A store that can't be read or written stops the migration with the
// config untouched.
func TestMigrateStoreFailsClosed(t *testing.T) {
	for _, broken := range []string{"from", "to"} {
		f, s := manageFixture(t)
		realStore := s.newStore
		s.newStore = func(spec string) (store.Store, error) {
			if (broken == "to") == (spec == "dir:/nowhere") {
				return lockedStore{}, nil
			}
			return realStore(spec)
		}
		err := MigrateStore(f.cfgPath, []string{"dir:/nowhere"}, s.SysEnv)
		if err == nil || !strings.Contains(err.Error(), "nothing was deleted") {
			t.Errorf("broken %s: %v", broken, err)
		}
		if err != nil {
			noValue(t, "error", err.Error()+s.out.String())
		}
		if !bytes.Equal(mustRead(t, f.cfgPath), f.before) {
			t.Errorf("broken %s: config changed", broken)
		}
	}
	f, s := manageFixture(t)
	for _, args := range [][]string{{}, {"a", "b"}, {"nonsense"}} {
		if err := MigrateStore(f.cfgPath, args, s.SysEnv); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	if !bytes.Equal(mustRead(t, f.cfgPath), f.before) {
		t.Error("config changed")
	}
}

// One store under two spellings is refused: copying onto itself and then
// dropping "the old one" would delete every value.
func TestMigrateStoreSamePlace(t *testing.T) {
	f, s := manageFixture(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(f.storeDir, link); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"dir:" + f.storeDir + "/", "dir:" + link, "dir:" + f.storeDir + "/../" + filepath.Base(f.storeDir)} {
		for _, args := range [][]string{{alias}, {"-drop", alias}} {
			if err := MigrateStore(f.cfgPath, args, s.SysEnv); err == nil || !strings.Contains(err.Error(), "already uses") {
				t.Errorf("%v: %v", args, err)
			}
		}
		if !bytes.Equal(mustRead(t, f.cfgPath), f.before) {
			t.Fatalf("%s: config changed", alias)
		}
		for _, name := range []string{"NEW_KEY", "OLD_KEY"} {
			if _, err := (store.DirStore{Dir: f.storeDir}).Get(name); err != nil {
				t.Fatalf("%s: %s lost: %v", alias, name, err)
			}
		}
	}
	if storeID("systemd-creds") != storeID("dir:"+store.CredsDir()) {
		t.Error("systemd-creds and its own folder as dir: are one place")
	}
}

// hasOnlyStore says it holds everything and can read nothing: an item
// that belongs to another helper build.
type hasOnlyStore struct{ lockedStore }

func (hasOnlyStore) Has(string) (bool, error) { return true, nil }

// -drop deletes only what the current store hands back, value for value:
// not when it merely has the item, and not from a store the config never
// used.
func TestMigrateStoreDropNeedsTheSameValue(t *testing.T) {
	f, s := manageFixture(t)
	oldSpec := "dir:" + f.storeDir
	newDir := filepath.Join(t.TempDir(), "new")
	if err := MigrateStore(f.cfgPath, []string{"dir:" + newDir}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	// A different value under the same name (an unrelated store).
	must(t, (store.DirStore{Dir: f.storeDir}).Set("OLD_KEY", "someone-elses-value-0000"))
	realStore := s.newStore
	// The current store has the items but can't read them.
	s.newStore = func(spec string) (store.Store, error) {
		if spec == "dir:"+newDir {
			return hasOnlyStore{}, nil
		}
		return realStore(spec)
	}
	if err := MigrateStore(f.cfgPath, []string{"-drop", oldSpec}, s.SysEnv); err == nil {
		t.Error("drop with an unreadable current store: no error")
	}
	s.newStore = realStore
	if err := MigrateStore(f.cfgPath, []string{"-drop", oldSpec}, s.SysEnv); err == nil {
		t.Error("drop with a differing value: no error")
	}
	if got, _ := (store.DirStore{Dir: f.storeDir}).Get("OLD_KEY"); got != "someone-elses-value-0000" {
		t.Error("a differing value was dropped")
	}
	if _, err := (store.DirStore{Dir: f.storeDir}).Get("NEW_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the matching value stayed: %v", err)
	}
}

// A value the new store already holds must not go live through a secret
// the source has no value for.
func TestMigrateStoreStaleValueInNew(t *testing.T) {
	f, s := manageFixture(t)
	newDir := filepath.Join(t.TempDir(), "new")
	must(t, (store.DirStore{Dir: newDir}).Set("OLD_KEY", "stale-value-000000000000"))
	must(t, (store.DirStore{Dir: f.storeDir}).Delete("OLD_KEY"))
	err := MigrateStore(f.cfgPath, []string{"dir:" + newDir}, s.SysEnv)
	if err == nil || !strings.Contains(err.Error(), "would go live") {
		t.Fatalf("stale value in the new store: %v", err)
	}
	if !bytes.Equal(mustRead(t, f.cfgPath), f.before) {
		t.Error("config changed")
	}
}

// aliasStore reads and writes one DirStore under a name storeID can't see
// through (a case-insensitive volume): two stores, one place.
type aliasStore struct{ store.DirStore }

// When the "old" store turns out to be the current one, -drop puts the
// value back and fails.
func TestMigrateStoreDropPutsBack(t *testing.T) {
	f, s := manageFixture(t)
	realStore := s.newStore
	s.newStore = func(spec string) (store.Store, error) {
		if spec == "dir:/alias" {
			return aliasStore{store.DirStore{Dir: f.storeDir}}, nil
		}
		return realStore(spec)
	}
	if err := MigrateStore(f.cfgPath, []string{"-drop", "dir:/alias"}, s.SysEnv); err == nil {
		t.Error("drop of the current store under an alias: no error")
	}
	for name, want := range map[string]string{"NEW_KEY": realVal, "OLD_KEY": real2} {
		if got, err := (store.DirStore{Dir: f.storeDir}).Get(name); err != nil || got != want {
			t.Errorf("%s was not put back: %v", name, err)
		}
	}
	noValue(t, "output", s.out.String())
}
