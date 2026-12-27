// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The disk is full: here, no file may get any content. Neither the key nor a piece of the certificate stays.
func TestEntraKeyOnAFullDisk(t *testing.T) {
	keys, dir := t.TempDir(), t.TempDir()
	cmd := exec.Command("/bin/sh", "-c", `ulimit -f 0 && exec "$0" "$@"`, os.Args[0], "--config", filepath.Join(dir, "config.json"), "entra-key", "office")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_TEST_KEYS="+keys)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "the certificate could not be written, so no key was stored") {
		t.Errorf("%v: %s", err, out)
	}
	for _, folder := range []string{keys, dir} {
		if left, err := os.ReadDir(folder); err != nil || len(left) != 0 {
			t.Errorf("left behind: %v %v", left, err)
		}
	}
}

// Root often makes files that nobody else can read. The service has to read this one.
func TestTheServiceCanReadTheCertificate(t *testing.T) {
	storeOf(t, folderStore(t.TempDir()))
	cfg := filepath.Join(t.TempDir(), "config.json")
	before := syscall.Umask(0o077)
	_, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office")
	syscall.Umask(before)
	if st, err := os.Stat(filepath.Join(filepath.Dir(cfg), "entra-office.cer")); code != 0 || err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("%d %s: %v %v", code, errOut, st, err)
	}
}
