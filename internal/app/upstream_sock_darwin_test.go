package app

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestUpstreamSocketTimers(t *testing.T) { checkUpstreamSocketTimers(t, syscall.TCP_KEEPALIVE) }

// blackholePort drops every packet from or to a local port on lo0 (a pf
// anchor of its own, pf enabled by reference) until the returned func or
// the test's end.
func blackholePort(t *testing.T, port int) (undo func()) {
	t.Helper()
	anchor := fmt.Sprintf("com.apple/100.sp-blackhole-%d", port)
	cmd := exec.Command("pfctl", "-a", anchor, "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("block drop quick on lo0 proto tcp from any port %d to any\nblock drop quick on lo0 proto tcp from any to any port %d\n", port, port))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pfctl: %v: %s", err, out)
	}
	out, _ := exec.Command("pfctl", "-E").CombinedOutput()
	tok := ""
	if _, after, ok := strings.Cut(string(out), "Token : "); ok {
		tok = strings.Fields(after)[0]
	}
	var once sync.Once
	undo = func() {
		once.Do(func() {
			_ = exec.Command("pfctl", "-a", anchor, "-F", "all").Run() // best-effort cleanup
			if tok != "" {
				_ = exec.Command("pfctl", "-X", tok).Run()
			}
		})
	}
	t.Cleanup(undo)
	return undo
}

// From netinet/tcp.h; Go's frozen syscall package lacks them on amd64.
const (
	keepIntvlOpt = 0x101 // TCP_KEEPINTVL
	keepCntOpt   = 0x102 // TCP_KEEPCNT
)
