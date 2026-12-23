//go:build unix

package files

import (
	"os"
	"syscall"
)

// Owner is fi's owning uid, if the system reports one.
func Owner(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
