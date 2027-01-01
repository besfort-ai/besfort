//go:build windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// flushTerminal discards unread input waiting on a console.
func flushTerminal(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
