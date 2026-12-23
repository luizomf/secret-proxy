//go:build !linux

package app

import "syscall"

func (p *Proxy) markOwn(string, string, syscall.RawConn) error { return nil }
