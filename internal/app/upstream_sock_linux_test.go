package app

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestUpstreamSocketTimers(t *testing.T) { checkUpstreamSocketTimers(t, syscall.TCP_KEEPIDLE) }

// blackholePort drops every packet from or to a local port (an nftables
// table of its own) until the returned func or the test's end.
func blackholePort(t *testing.T, port int) (undo func()) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	table := fmt.Sprintf("sp_blackhole_%d", port)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("table inet %s {\n chain out {\n  type filter hook output priority -300\n  tcp sport %d drop\n  tcp dport %d drop\n }\n}\n", table, port, port))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	var once sync.Once
	undo = func() {
		once.Do(func() {
			// best effort: a table already gone, or a Cleanup past the rule, leaves nothing to undo
			_ = exec.Command("nft", "delete", "table", "inet", table).Run()
		})
	}
	t.Cleanup(undo)
	return undo
}

const (
	keepIntvlOpt = syscall.TCP_KEEPINTVL
	keepCntOpt   = syscall.TCP_KEEPCNT
)
