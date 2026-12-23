//go:build !unix

package files

import "os"

// Owner: this system reports no owner.
func Owner(os.FileInfo) (int, bool) { return 0, false }
