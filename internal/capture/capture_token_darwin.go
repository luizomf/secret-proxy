package capture

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"syscall"
)

// TokenPath is the macOS catcher's token: its root supervisor
// makes a new one at every start, hands it to the catcher and writes it
// here for the proxy's user alone, in a directory only root writes.
const TokenPath = captureRunDir + "/proxy-token"

// catcherTokenEnv hands the token to the catcher.
const catcherTokenEnv = "SECRET_PROXY_CATCHER_TOKEN"

// writeCatcherToken (root, the supervisor) makes a new token and leaves
// it in TokenPath for uid alone.
func writeCatcherToken(uid int) (string, error) {
	return WriteTokenAt(TokenPath, uid)
}

// WriteTokenAt makes a new token and leaves it at path for uid alone.
func WriteTokenAt(path string, uid int) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	tmp := path + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400) //nolint:gosec // G304: next to the token path capture owns; O_EXCL|O_NOFOLLOW
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(tok + "\n")
	if err == nil {
		err = f.Chown(uid, -1)
	}
	if err == nil {
		err = f.Chmod(0o400)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tok, nil
}
