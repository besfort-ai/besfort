// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Opening a pipe waits until somebody writes into it, and nothing stops that. So the check never reads one.
func TestRecordThatIsAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- wholeRecord(t.Context(), path) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the check waits for somebody who writes")
	}
}
