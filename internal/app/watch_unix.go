//go:build darwin || linux

package app

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

// terminalSize is f's size in columns and rows; 80 by 24 when it won't say.
func terminalSize(f *os.File) (w, h int) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

// notifyResize sends on each change of the terminal's size, until stop.
// Ctrl+Z does nothing meanwhile: it would leave the shell's prompt on the
// watch screen.
func notifyResize() (resized <-chan os.Signal, stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, unix.SIGWINCH)
	signal.Ignore(unix.SIGTSTP)
	return c, func() {
		signal.Stop(c)
		signal.Reset(unix.SIGTSTP)
	}
}
