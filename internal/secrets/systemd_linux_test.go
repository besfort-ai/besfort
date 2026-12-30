// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Root stores a secret before there is a config. The folder of the config stays closed, and once the
// guide has opened it for the service, the service can read the day.
func TestStoredByRoot(t *testing.T) {
	oldStore, oldDates, oldRoot := credstore, dates, root
	before := syscall.Umask(0)
	t.Cleanup(func() { credstore, dates, root = oldStore, oldDates, oldRoot; syscall.Umask(before) })
	root = func() bool { return true }
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemd-creds"), []byte("#!/bin/sh\n/bin/cat > \"$4\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	for _, mask := range []int{0o022, 0o027, 0o077} {
		syscall.Umask(mask)
		top := t.TempDir()
		credstore, dates = filepath.Join(top, "store"), filepath.Join(top, "besfort", "relay", "stored")
		if err := (systemdStore{}).Set(t.Context(), "fw1", "made-up-key"); err != nil {
			t.Fatal(err)
		}
		if at := NewResolver().Stored(t.Context(), "systemd:fw1"); time.Since(at).Abs() > time.Hour {
			t.Errorf("umask %03o: the day is %v", mask, at)
		}
		for path, want := range map[string]os.FileMode{
			credstore: 0o700, filepath.Join(credstore, "fw1"): 0o600,
			filepath.Join(top, "besfort"): 0o700, filepath.Join(top, "besfort", "relay"): 0o700,
			dates: 0o755, filepath.Join(dates, "fw1"): 0o644,
		} {
			if st, err := os.Stat(path); err != nil || st.Mode().Perm() != want {
				t.Errorf("umask %03o: %s: %v, %v, want %v", mask, path, st, err, want)
			}
		}
	}
}

// Root stores a secret, and the service reads later on which day that was.
func TestDateForTheService(t *testing.T) {
	old := dates
	t.Cleanup(func() { dates = old })
	dates = filepath.Join(t.TempDir(), "relay", "stored")
	r, s := NewResolver(), systemdStore{}
	if at := r.Stored(t.Context(), "systemd:fw1"); !at.IsZero() {
		t.Errorf("a date for a secret that nobody stored: %v", at)
	}
	june := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for _, want := range []time.Time{june, june.AddDate(0, 1, 0)} { // the second time in place of the first
		if err := s.remember("fw1", want); err != nil {
			t.Fatal(err)
		}
		if at := r.Stored(t.Context(), "systemd:fw1"); !at.Equal(want) {
			t.Errorf("%v, want %v", at, want)
		}
	}
	if err := os.WriteFile(filepath.Join(dates, "fw2"), []byte("yesterday"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"systemd:fw2", "systemd:..", "systemd:../stored/fw1"} {
		if at := r.Stored(t.Context(), ref); !at.IsZero() {
			t.Errorf("%s has the date %v", ref, at)
		}
	}
	if at, err := s.Stored(t.Context(), "../stored/fw1"); err == nil {
		t.Errorf("a name led out of the folder and has the date %v", at)
	}
	// The old date can't be taken away: better an error than a wrong age.
	if err := os.MkdirAll(filepath.Join(dates, "fw3", "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.remember("fw3", june); err == nil {
		t.Error("the date of the old secret is still there, and nobody says so")
	}
	// No folder for the dates: the secret is stored all the same.
	dates = filepath.Join(dates, "fw2", "stored")
	if err := s.remember("fw1", june); err != nil {
		t.Error(err)
	}
}

// A long key, as for Microsoft Entra, gets to systemd-creds as it is, and never as an argument that others can read.
func TestLongKeyForSystemd(t *testing.T) {
	oldStore, oldDates, oldRoot := credstore, dates, root
	t.Cleanup(func() { credstore, dates, root = oldStore, oldDates, oldRoot })
	root = func() bool { return true }
	top := t.TempDir()
	credstore, dates = filepath.Join(top, "store"), filepath.Join(top, "relay", "stored")
	program := func(end string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(top, "systemd-creds"), []byte("#!/bin/sh\necho \"$@\" > \"$SEEN\"\n/bin/cat > \"$4\"\n"+end), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	seen := filepath.Join(top, "arguments")
	t.Setenv("SEEN", seen)
	t.Setenv("PATH", top)
	program("")
	long, s := strings.Repeat("MIIG/wIBADANBgkqhkiG9w0BAQE+", 86), systemdStore{}
	if err := s.Set(t.Context(), "entra-office", long); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(credstore, "entra-office")); err != nil || string(b) != long {
		t.Errorf("%d of %d characters arrived: %v", len(b), len(long), err)
	}
	if b, err := os.ReadFile(seen); err != nil || !strings.Contains(string(b), "--name=entra-office") || strings.Contains(string(b), long[:20]) {
		t.Errorf("the arguments: %s %v", b, err)
	}
	// It ends with an error and leaves something behind. Then it can be deleted.
	program("exit 1\n")
	if err := s.Set(t.Context(), "entra-shop", long); err == nil || strings.Contains(err.Error(), long[:20]) {
		t.Errorf("a key that wasn't stored: %v", err)
	}
	if err := s.Delete(t.Context(), "entra-shop"); err != nil {
		t.Error(err)
	}
	if there, err := s.Has(t.Context(), "entra-shop"); there || err != nil {
		t.Errorf("it is still there: %v", err)
	}
}

// Root reads a stored secret in a command outside of the service. Nobody else does, and no error names the secret.
func TestOpenedByRoot(t *testing.T) {
	oldStore, oldRoot := credstore, root
	t.Cleanup(func() { credstore, root = oldStore, oldRoot })
	credstore = t.TempDir()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemd-creds"), []byte("#!/bin/sh\n[ \"$1 $2 $4\" = 'decrypt --name=fw1 -' ] && /bin/cat \"$3\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	secret := []byte("made-up-key")
	if err := errors.Join(os.WriteFile(filepath.Join(credstore, "fw1"), secret, 0o600), os.WriteFile(filepath.Join(credstore, "fw2"), secret, 0o600)); err != nil {
		t.Fatal(err)
	}
	root = func() bool { return false }
	if _, err := (systemdStore{}).Open(t.Context(), "fw1"); err == nil {
		t.Error("somebody else than root got the secret")
	}
	root = func() bool { return true }
	if v, err := (systemdStore{}).Open(t.Context(), "fw1"); err != nil || v != "made-up-key" {
		t.Errorf("%q %v", v, err)
	}
	for _, name := range []string{"fw2", "fw3", "../fw1"} { // it can't be decrypted, it isn't there, it is no name
		if v, err := (systemdStore{}).Open(t.Context(), name); err == nil || v != "" || strings.Contains(err.Error(), "made-up-key") {
			t.Errorf("%s: %q %v", name, v, err)
		}
	}
}
