package store

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestKeychainHelperSet builds the keychain-acl helper's C tests
// (deploy/keychain-helper/secret-proxy-keychain_test.c) and runs them:
// its set against an in-memory Keychain, so no real item is touched. The
// case it guards: a read the Keychain refuses (another build's item, or
// no answer outside the GUI session) must never lead to a delete.
func TestKeychainHelperSet(t *testing.T) {
	// Without the Command Line Tools, /usr/bin/clang is only a shim.
	cc, err := exec.LookPath("clang")
	if err != nil || exec.Command("xcode-select", "-p").Run() != nil {
		t.Skip("no clang: the helper can't be built here either")
	}
	src, err := filepath.Abs("../../deploy/keychain-helper/secret-proxy-keychain_test.c")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "helper-test")
	build := exec.Command(cc, "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
		"-o", bin, src, "-framework", "Security", "-framework", "CoreFoundation")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the helper's tests: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("the helper's set tests failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
