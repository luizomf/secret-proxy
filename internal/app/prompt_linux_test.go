package app

import "testing"

// check-linux runs only *_linux_test.go's tests.
func TestPromptOnRealTerminalLinux(t *testing.T) { TestPromptOnRealTerminal(t) }
