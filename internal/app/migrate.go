package app

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

const migrateUsage = `usage: secret-proxy migrate-store NEW
       secret-proxy migrate-store -drop OLD

Moves every stored value to another store, in two steps you run apart:

  migrate-store NEW   copies each secret's value from the config's store to
                      NEW (keychain, keychain-acl, systemd-creds, dir:/path),
                      reads each one back, then sets "store" to NEW in the
                      config. The running proxy follows within 2 seconds.
                      It deletes nothing: the old store keeps its copies,
                      so going back is the same command with the old name.
  -drop OLD           deletes a value from OLD only when the config's store
                      hands back that same value, and checks it still does
                      afterwards. Run it once the new store is proven
                      (secret-proxy doctor, a real request).

Never prints a value.`

// MigrateStore moves the stored values to another store (migrateUsage):
// a copy that deletes nothing, then a separate -drop of the old copies.
func MigrateStore(cfgPath string, args []string, e SysEnv) error {
	fs := flag.NewFlagSet("migrate-store", flag.ContinueOnError)
	drop := fs.Bool("drop", false, "")
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, migrateUsage)
		return nil
	} else if err != nil || len(pos) != 1 {
		return cli.UsageError{Cmd: "migrate-store", Msg: "migrate-store takes one store"}
	}
	other := pos[0]
	raw, cfg, orig, err := readConfigForEdit(cfgPath, false)
	if err != nil {
		return err
	}
	// The same place under another spelling (dir:~/x and dir:/home/me/x, a
	// symlink, systemd-creds and its own folder as dir:) is one store:
	// copying onto itself and then dropping "the old one" would delete
	// every value.
	if storeID(other) == storeID(cfg.Store) {
		return fmt.Errorf("%s is the store the config already uses (%s); nothing to do", other, cfg.Store)
	}
	cur, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	oth, err := e.newStore(other)
	if err != nil {
		return err
	}
	if *drop {
		return dropOldStore(cfg, cur, oth, other, e)
	}

	var copied []string
	already := func() string { // what a failed run leaves in the new store
		if len(copied) == 0 {
			return ""
		}
		return fmt.Sprintf(" Copies already made in %s: %s (remove them with: secret-proxy migrate-store -drop %s)", other, strings.Join(copied, ", "), other)
	}
	for _, s := range cfg.Secrets {
		v, err := cur.Get(s.Name)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty) {
			// Nothing to copy, but a value NEW already holds under this
			// name would go live with the switch.
			if has, herr := store.Stored(oth, s.Name); herr != nil || has {
				return fmt.Errorf("%s has no value in %s, but %s holds one (or can't tell): it would go live. Delete it there or run secret-proxy set %s first. The config still uses %s; nothing was deleted.%s", s.Name, cfg.Store, other, s.Name, cfg.Store, already())
			}
			fmt.Fprintf(e.out, "➖ %s: no value in %s; nothing to copy\n", s.Name, cfg.Store)
			continue
		} else if err != nil {
			return fmt.Errorf("%s: can't read it from %s: %w. The config still uses %s; nothing was deleted.%s", s.Name, cfg.Store, err, cfg.Store, already())
		}
		if err := oth.Set(s.Name, v); err != nil {
			return fmt.Errorf("%s: can't store it in %s: %w. The config still uses %s; nothing was deleted.%s", s.Name, other, err, cfg.Store, already())
		}
		copied = append(copied, s.Name)
		if got, err := oth.Get(s.Name); err != nil || got != v {
			return fmt.Errorf("%s: %s doesn't hand back what was stored. The config still uses %s; nothing was deleted.%s", s.Name, other, cfg.Store, already())
		}
		fmt.Fprintf(e.out, "✅ %s: copied to %s and read back\n", s.Name, other)
	}
	c := *raw
	c.Store = other
	out, err := encodeConfig(c, cfgPath)
	if err != nil {
		return err
	}
	if err := writeConfig(cfgPath, orig, out); err != nil {
		return fmt.Errorf("%w; the config still uses %s", err, cfg.Store)
	}
	fmt.Fprintf(e.out, "\n%d value(s) copied; %s now uses the store %s, and the running proxy follows within 2 seconds.\nNext:\n", len(copied), cfgPath, other)
	fmt.Fprintln(e.out, "  1. secret-proxy doctor, and a real request through the proxy.")
	fmt.Fprintf(e.out, "  2. Then delete the old copies: secret-proxy migrate-store -drop %s\n", cfg.Store)
	fmt.Fprintf(e.out, "Going back instead (also live within 2 seconds): secret-proxy migrate-store %s\n", cfg.Store)
	return nil
}

// storeID names where a store keeps its values, so two spellings of one
// place compare equal: a dir: path with ~ expanded, made absolute and its
// symlinks resolved; systemd-creds is its creds folder.
func storeID(spec string) string {
	dir, ok := strings.CutPrefix(spec, "dir:")
	switch {
	case spec == "systemd-creds":
		dir = store.CredsDir()
	case !ok:
		return spec
	}
	dir = files.ExpandHome(dir)
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	// A folder that isn't there yet has no links to resolve; its parent may.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	} else if parent, err := filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
		dir = filepath.Join(parent, filepath.Base(dir))
	}
	return "dir:" + filepath.Clean(dir)
}

// dropOldStore deletes a secret's value from old only when the config's
// store (cur) hands back that same value: a value is never left without a
// readable home, and a store the config never used keeps whatever it
// holds under the same names. After each delete it reads cur again and
// puts the value back if that read fails (old and cur were one place
// after all).
func dropOldStore(cfg *Config, cur, old store.Store, oldName string, e SysEnv) error {
	var failed int
	keep := func(name, why string) {
		failed++
		fmt.Fprintf(e.out, "❌ %s: %s; its copy in %s stays\n", name, why, oldName)
	}
	for _, s := range cfg.Secrets {
		was, err := old.Get(s.Name)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty) {
			fmt.Fprintf(e.out, "➖ %s: not in %s\n", s.Name, oldName)
			continue
		} else if err != nil {
			keep(s.Name, fmt.Sprintf("can't read it from %s (%v)", oldName, err))
			continue
		}
		now, err := cur.Get(s.Name)
		if err != nil {
			keep(s.Name, fmt.Sprintf("%s can't hand it back (%v)", cfg.Store, err))
			continue
		}
		if now != was {
			keep(s.Name, fmt.Sprintf("%s holds a different value (rotated since? delete it by hand: %s)", oldName, deleteCmd(oldName, s.Name)))
			continue
		}
		if err := old.Delete(s.Name); err != nil {
			keep(s.Name, fmt.Sprintf("deleting it failed: %v", err))
			continue
		}
		if got, err := cur.Get(s.Name); err != nil || got != was {
			// Back into old: that restores what was there whether the two
			// are one place or the read just failed.
			if err := old.Set(s.Name, was); err != nil {
				return fmt.Errorf("%s: after deleting it from %s, %s no longer hands it back, and putting it back failed (%w). Store it again: secret-proxy set %s", s.Name, oldName, cfg.Store, err, s.Name)
			}
			keep(s.Name, fmt.Sprintf("%s stopped handing it back once %s lost it (one place under two names?); value put back", cfg.Store, oldName))
			continue
		}
		fmt.Fprintf(e.out, "✅ %s: deleted from %s\n", s.Name, oldName)
	}
	if failed > 0 {
		return fmt.Errorf("%d value(s) were left in %s", failed, oldName)
	}
	return nil
}
