// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	if FileFolder() != "/run/secrets" {
		t.Error(FileFolder())
	}
	dir := t.TempDir()
	t.Setenv("BESFORT_SECRETS", dir)
	r, s := NewResolver(), fileStore{}
	if err := os.WriteFile(filepath.Join(dir, "fw1"), []byte("made-up\n"), 0o444); err != nil { // as Docker Swarm does it
		t.Fatal(err)
	}
	if got, err := r.Resolve(t.Context(), "file:fw1"); got != "made-up" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := r.Resolve(t.Context(), "file:fw2"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err := s.Get(t.Context(), "../fw1"); !errors.Is(err, errBadKey) {
		t.Error(err)
	}
	if err := s.Set(t.Context(), "../fw1", "x"); !errors.Is(err, errBadKey) {
		t.Error(err)
	}
	if err := s.Delete(t.Context(), "../fw1"); !errors.Is(err, errBadKey) {
		t.Error(err)
	}
	if runtime.GOOS == "windows" {
		if err := s.Set(t.Context(), RelayKey, "x"); !errors.Is(err, ErrUnsupported) {
			t.Error(err)
		}
		return
	}

	mode := func(path string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, open := range []os.FileMode{0o701, 0o704, 0o710, 0o740, 0o777} {
		mode(dir, open)
		if err := s.Set(t.Context(), RelayKey, "x"); err == nil || !strings.Contains(err.Error(), "chmod 700") {
			t.Errorf("a folder with the mode %o: %v", open, err)
		}
	}
	mode(dir, 0o700)
	if there, err := s.Has(t.Context(), RelayKey); there || err != nil {
		t.Error(there, err)
	}
	path := filepath.Join(dir, RelayKey)
	for _, value := range []string{"first", "second"} {
		if err := s.Set(t.Context(), RelayKey, value); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%v, %v", info, err)
		}
		if got, err := s.Get(t.Context(), RelayKey); got != value || err != nil {
			t.Errorf("%q, %v", got, err)
		}
	}
	if there, err := s.Has(t.Context(), RelayKey); !there || err != nil {
		t.Error(there, err)
	}
	for open, fine := range map[os.FileMode]bool{0o400: true, 0o440: true, 0o444: false, 0o604: false, 0o606: false} {
		mode(path, open)
		got, err := s.Get(t.Context(), RelayKey)
		if fine != (err == nil && got == "second") || !fine && !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("a key with the mode %o: %q, %v", open, got, err)
		}
	}
	// No half-written key stays behind when it can't take its place.
	other := RelayKey + "-2"
	if err := os.MkdirAll(filepath.Join(dir, other, "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(t.Context(), other, "x"); err == nil || strings.Contains(err.Error(), other) {
		t.Error(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, other)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second one is not there any more
		if err := s.Delete(t.Context(), RelayKey); err != nil {
			t.Error(err)
		}
	}
	if left, err := os.ReadDir(dir); len(left) != 1 || err != nil {
		t.Errorf("left: %v, %v", left, err)
	}

	t.Setenv("BESFORT_SECRETS", filepath.Join(dir, "none"))
	if err := s.Set(t.Context(), RelayKey, "x"); err == nil || !strings.Contains(err.Error(), "mount one") {
		t.Error(err)
	}
	t.Setenv("BESFORT_SECRETS", filepath.Join(dir, "fw1"))
	if err := s.Set(t.Context(), RelayKey, "x"); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Error(err)
	}
}

// When there is nothing under a name, the message says what to do, and never quotes the name: some people
// put the key itself there.
func TestNothingUnderAName(t *testing.T) {
	t.Setenv("BESFORT_SECRETS", t.TempDir())
	t.Setenv("EMPTY", "\n")
	r := NewResolver()
	for ref, want := range map[string]string{
		"env:Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ":  "there is no secret under this name. The variable is only there in the terminal where you set it",
		"file:Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ": "there is no secret under this name: put the key into a file",
		"env:EMPTY":                           "the variable is empty: enter the key once more in this terminal",
	} {
		_, err := r.Resolve(t.Context(), ref)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "Hn3kd") {
			t.Errorf("%s: %v", ref, err)
		}
	}
	for _, backend := range []string{"env", "file", "keychain", "systemd"} {
		if hint(backend, ErrNotFound) == "" || hint(backend, ErrUnsupported) != "" {
			t.Errorf("%s: %q, %q", backend, hint(backend, ErrNotFound), hint(backend, ErrUnsupported))
		}
	}
}
