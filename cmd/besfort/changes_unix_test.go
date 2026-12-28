//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// On some computers, the group may write into every new folder. The relay refuses such a folder for changes.
func init() { syscall.Umask(0o022) }

// asService lets the test stand for the user of the service, and for root.
func asService(t *testing.T) {
	t.Helper()
	u, a := myUser, admin
	myUser, admin = func() int { return 4711 }, uint32(os.Geteuid())
	t.Cleanup(func() { myUser, admin = u, a })
}

func TestOnlyForAdmins(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(t *testing.T, dir string) error
		want string
	}{
		"fine":             {func(*testing.T, string) error { return nil }, ""},
		"the group reads":  {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Join(dir, "changes.json"), 0o640) }, ""},
		"everybody reads":  {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Join(dir, "changes.json"), 0o644) }, "too many rights"},
		"the group writes": {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Join(dir, "changes.json"), 0o660) }, "too many rights"},
		"config, writes":   {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Join(dir, "config.json"), 0o620) }, "too many rights"},
		"folder, writes":   {func(_ *testing.T, dir string) error { return os.Chmod(dir, 0o770) }, "too many rights"},
		"above, writes":    {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Dir(dir), 0o777) }, "too many rights"},
		"above, sticky":    {func(_ *testing.T, dir string) error { return os.Chmod(filepath.Dir(dir), 0o777|os.ModeSticky) }, ""},
		"a link": {func(_ *testing.T, dir string) error {
			f := filepath.Join(dir, "changes.json")
			if err := os.Rename(f, f+"2"); err != nil {
				return err
			}
			return os.Symlink(f+"2", f)
		}, "not what it should be"},
		"as root":        {func(*testing.T, string) error { myUser = func() int { return 0 }; return nil }, "not as root"},
		"of the service": {func(*testing.T, string) error { admin = 4711; return nil }, "has to belong to root"},
	} {
		t.Run(name, func(t *testing.T) {
			asService(t)
			dir := filepath.Join(t.TempDir(), "relay")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"config.json", "changes.json"} {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "of the service" && os.Geteuid() == 0 {
				if err := os.Chown(filepath.Join(dir, "changes.json"), 4712, -1); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.do(t, dir); err != nil {
				t.Fatal(err)
			}
			err := onlyForAdmins(filepath.Join(dir, "config.json"))
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Error(err)
			}
		})
	}
}

// Whoever starts a relay for themselves, such as on a Mac, is told why it changes nothing.
func TestChangesOfAnOrdinaryUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("this is about somebody who isn't root")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.json")
	for name, text := range map[string]string{
		cfg:                                `{"audit_file":"` + filepath.Join(dir, "audit.jsonl") + `","fortigate":[{"name":"fw1","url":"https://192.0.2.1","credential":"env:FW_READ"}]}`,
		filepath.Join(dir, "changes.json"): `{"fortigate":[{"name":"fw1","credential":"env:FW_CHANGE"}]}`,
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FW_READ", "made-up-1")
	t.Setenv("FW_CHANGE", "made-up-2")
	if out, errOut, code := runCLI(t, "--config", cfg, "approve"); code != 1 || out != "" || errOut != "error: changes are not possible: "+cfg+" has to belong to root\n" {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}
