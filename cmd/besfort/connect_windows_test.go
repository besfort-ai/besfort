// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/secrets"
)

// An Administrator gets no certificate authority that others can change.
func TestAuthorityThatOthersCanChange(t *testing.T) {
	if admin, err := connectortest.IsAdmin(); err != nil || !admin {
		t.Skip("only for Administrators", err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := authority(path); errors.Is(err, secrets.ErrForeign) {
		t.Errorf("a file of my own: %v", err)
	}
	if out, err := exec.Command("icacls", path, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := authority(path); !errors.Is(err, secrets.ErrForeign) || !strings.Contains(err.Error(), "copy it under a new name") {
		t.Errorf("a file that others can change: %v", err)
	}
}

// While the relay replaces its status file, Windows gives it to nobody. The question waits for it.
func TestStatusInUse(t *testing.T) {
	path := statePath(&config.Config{}, t.Name())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(path, state{Connected: true, Written: time.Now()}); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	alone, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Error("the file can be read, so this proves nothing")
	}
	closed := make(chan error, 1)
	time.AfterFunc(200*time.Millisecond, func() { closed <- windows.CloseHandle(alone) })
	if s, err := readState(&config.Config{}, connection{Relay: t.Name()}); err != nil || !s.Connected {
		t.Errorf("%+v %v", s, err)
	}
	if err := <-closed; err != nil {
		t.Error(err)
	}
}
