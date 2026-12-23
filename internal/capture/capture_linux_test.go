package capture

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeNft stands in for nft: `-i` reads its stdin to the end, anything
// else runs body.
func fakeNft(t *testing.T, body string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nft")
	script := "#!/bin/sh\nif [ \"$1\" = -i ]; then cat >/dev/null; exit 0; fi\n" + body + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath, oldLoad, oldList := nftPath, rulesLoadWait, rulesListWait
	nftPath = func() string { return p }
	rulesLoadWait, rulesListWait = time.Second, 300*time.Millisecond
	t.Cleanup(func() { nftPath, rulesLoadWait, rulesListWait = oldPath, oldLoad, oldList })
}

// A `nft list` that never returns must not hang the start:
// the load fails soon after its deadline and says what didn't answer.
func TestHoldRulesListHangs(t *testing.T) {
	// The sleep keeps the output pipe open past the kill, like a child
	// that outlives its parent.
	fakeNft(t, "sleep 8 & sleep 8")
	start := time.Now()
	h, err := holdRules([]string{"add table inet x"}, "nonce-1")
	if err == nil {
		h.release()
		t.Fatal("holdRules succeeded with a list that never answers")
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("holdRules took %v with a hanging list", d)
	}
	if !strings.Contains(err.Error(), "didn't load") || !strings.Contains(err.Error(), "nft list") {
		t.Fatalf("error = %v", err)
	}
}

func TestHoldRulesVerifiesNonce(t *testing.T) {
	fakeNft(t, `echo 'table inet secret_proxy_capture { flags owner; comment "nonce-2" }'`)
	h, err := holdRules([]string{"add table inet x"}, "nonce-2")
	if err != nil {
		t.Fatal(err)
	}
	h.release()
	// Someone else's table of the same name: no nonce of ours in it.
	if h, err := holdRules([]string{"add table inet x"}, "nonce-3"); err == nil {
		h.release()
		t.Fatal("a table without this load's nonce passed for ours")
	}
}

// A start that hangs names its step: in what it writes, and in its
// exit code, which systemd records even when writing is what blocked.
func TestStartDeadlineNamesTheStep(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	run := func(w io.Writer, ready bool) (int, bool) {
		var st startStage
		st.set(stageCaps)
		r := make(chan struct{})
		if ready {
			close(r)
		}
		code := make(chan int, 1)
		go startDeadline(r, &st, 50*time.Millisecond, time.Second, w, func(c int) { code <- c })
		select {
		case c := <-code:
			return c, true
		case <-time.After(3 * time.Second):
			return 0, false
		}
	}
	var out strings.Builder
	if c, exited := run(&out, false); !exited || c != 20+stageCaps {
		t.Fatalf("exit %d (exited %v), want %d", c, exited, 20+stageCaps)
	}
	if s := out.String(); !strings.Contains(s, "goroutine ") || !strings.Contains(s, "step 2, dropping capabilities") {
		t.Fatalf("output lacks the stacks or the step:\n%.400s", s)
	}
	if c, exited := run(blockedWriter{}, false); !exited || c != 30+stageCaps {
		t.Fatalf("output blocked: exit %d (exited %v), want %d", c, exited, 30+stageCaps)
	}
	if _, exited := run(&out, true); exited {
		t.Fatal("exited after a start that finished")
	}
	if len(stageNames) != stageReady+1 {
		t.Fatal("a step without a name")
	}
}

type blockedWriter struct{}

func (blockedWriter) Write([]byte) (int, error) { select {} }
