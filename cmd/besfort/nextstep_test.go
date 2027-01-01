// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// besfort run can't read a key that systemd keeps, so connect must not send anybody there.
func TestNextStepAfterConnect(t *testing.T) {
	for _, backend := range []string{"file", "keychain", "dpapi"} {
		if said := nextStep(backend, "config.json", "besfort-relay"); said != "Start it with besfort run, or restart its service." {
			t.Errorf("%s: %s", backend, said)
		}
	}
	if runtime.GOOS == "windows" {
		return // no systemd, and other paths
	}
	said := nextStep("systemd", "/etc/besfort/relay/config.json", "besfort-relay")
	if !strings.Contains(said, "sudo systemctl restart besfort\n") || strings.Contains(said, "besfort run") || strings.Contains(said, "systemd-run") {
		t.Errorf("the service's config: %s", said)
	}

	cfg := filepath.Join(t.TempDir(), "my relay.json")
	if err := os.WriteFile(cfg, []byte(`{"fortigate":[{"name":"a","credential":"systemd:fw1"},{"name":"b","credential":"systemd:fw1"},{"name":"c","credential":"env:X"}],
		"switches":[{"name":"s","auth_credential":"systemd:sw1-auth","priv_credential":"systemd:sw1-priv"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	said = nextStep("systemd", cfg, "besfort-relay-abc")
	want := "\n  sudo systemd-run --unit=besfort-relay --collect -p LoadCredentialEncrypted=besfort-relay-abc" +
		" -p LoadCredentialEncrypted=fw1 -p LoadCredentialEncrypted=sw1-auth -p LoadCredentialEncrypted=sw1-priv " +
		shellWord(exe) + " --config '" + cfg + "' run\n"
	if !strings.Contains(said, want) || strings.Contains(said, "env:") || strings.Contains(said, "with besfort run") {
		t.Errorf("another config: %s\nwant the line %s", said, want)
	}
	if got := shellWord("/a/it's here"); got != `'/a/it'\''s here'` {
		t.Errorf("shellWord: %s", got)
	}
}

// connect itself prints that step.
func TestConnectSaysHowToStart(t *testing.T) {
	s := newBesfortServer(t)
	want := "Start it with besfort run"
	if runtime.GOOS == "linux" {
		want = "sudo systemd-run --unit=besfort-relay --collect -p LoadCredentialEncrypted=besfort-relay "
	}
	s.cli(0, want, "connect", "--ca-file", s.ca, s.url, "good-code")
}

// With another name for the key, the service can't start before it has its line. So that stands first.
func TestConnectNamesTheKeyBeforeTheStart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux has systemd")
	}
	s := newBesfortServer(t)
	if err := os.WriteFile(filepath.Join(s.keys, secrets.RelayKey), []byte("of another relay"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLI(t, "--config", s.cfg, "connect", "--ca-file", s.ca, s.url, "good-code")
	line, start := strings.Index(out, "Its service needs the line LoadCredentialEncrypted=besfort-relay-"), strings.Index(out, "sudo systemd-run")
	if code != 0 || line < 0 || start < line || !strings.Contains(out[start:], "-p LoadCredentialEncrypted=besfort-relay-") {
		t.Errorf("connect: %d: %s%s", code, out, errOut)
	}
}
