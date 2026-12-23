package files

import "os"

// Exists reports whether p names something that can be stat'ed.
func Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
