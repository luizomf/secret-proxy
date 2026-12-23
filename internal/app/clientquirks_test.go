package app

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// skipClientQuirks skips a client case on a client that can't take part
// for a reason of its own: a LibreSSL python3 ignores SSL_CERT_FILE, an
// older node's fetch ignores HTTPS_PROXY.
func skipClientQuirks(t *testing.T, client string) {
	t.Helper()
	switch client {
	case "python3":
		skipLibreSSLPython(t)
	case "node":
		skipNodeWithoutEnvProxy(t)
	}
}

var nodeProbe struct {
	once    sync.Once
	ok      bool
	version string
}

// skipNodeWithoutEnvProxy skips a test on a node whose fetch ignores
// HTTPS_PROXY even with NODE_USE_ENV_PROXY=1 (before 22.21, and 23.x, like
// Ubuntu 24.04's Node 18): its requests never reach the proxy, so there is
// nothing to test. It asks node itself, once. A node that should honor the
// variable (22.21+, 24+), or a CI run (CI set), fails instead of skipping:
// there a failed probe is a broken setup, not an old node.
func skipNodeWithoutEnvProxy(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		return // the caller skips it as not installed
	}
	nodeProbe.once.Do(func() {
		out, _ := exec.Command("node", "--version").Output()
		nodeProbe.version = strings.TrimSpace(string(out))
		nodeProbe.ok = nodeFetchUsesEnvProxy()
	})
	if nodeProbe.ok {
		return
	}
	if nodeHonorsEnvProxy(nodeProbe.version) || os.Getenv("CI") != "" {
		t.Fatalf("node %s: its fetch didn't dial HTTPS_PROXY with NODE_USE_ENV_PROXY=1, though it should (22.21+, 24+) or CI requires it", nodeProbe.version)
	}
	t.Skipf("node %s: its fetch ignores HTTPS_PROXY even with NODE_USE_ENV_PROXY=1 (22.21+ and 24+ honor it)", nodeProbe.version)
}

func TestNodeHonorsEnvProxy(t *testing.T) {
	for v, want := range map[string]bool{
		"v18.19.1": false, "v22.20.0": false, "v22.21.0": true, "v22.22.1": true,
		"v23.11.0": false, "v24.0.0": true, "v24.24.0": true, "v26.1.0": true,
		"": false, "garbage": false,
	} {
		if got := nodeHonorsEnvProxy(v); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// nodeFetchUsesEnvProxy runs a fetch with HTTPS_PROXY pointing at a
// listener of ours and reports whether node connected to it.
func nodeFetchUsesEnvProxy() bool {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			dialed <- struct{}{}
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", `fetch("https://probe.invalid/").catch(()=>{})`)
	cmd.Env = append(filterEnv(os.Environ(), "PROXY"), "HTTPS_PROXY=http://"+ln.Addr().String(), "NODE_USE_ENV_PROXY=1")
	_ = cmd.Run() // the fetch fails either way; only the dial matters
	select {
	case <-dialed:
		return true
	case <-time.After(time.Second):
		return false
	}
}
