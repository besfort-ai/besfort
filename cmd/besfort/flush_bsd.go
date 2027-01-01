//go:build darwin || freebsd || netbsd || openbsd || dragonfly

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushTerminal discards unread input waiting on a terminal.
func flushTerminal(f *os.File) error {
	const fread = 1 // FREAD: discard unread input
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
