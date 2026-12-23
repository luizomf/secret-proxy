//go:build !darwin && !linux

package app

// dupStd: elsewhere stdout and stderr stay where they were.
func dupStd(int) {}
