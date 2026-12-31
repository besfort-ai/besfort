// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// Somebody who made one of the usual mistakes reads what to do next, not only what is wrong.
func TestMistakesSayWhatToDo(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	at := func(name string) string { return filepath.Join(dir, name) }
	put := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(at(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(at("folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	put("empty.json", "")
	put("none.json", "{}")
	put("switch.json", `{"switches":[{"name":"sw1"}]}`)
	put("v2c.json", `{"switches":[{"name":"sw1","address":"192.0.2.10","allow_unencrypted_snmp_v2c":true}]}`)
	put("domain.json", `{"activedirectory":[{"name":"ad","url":"ldaps://dc1.example.lan","credential":"env:X"}]}`)
	put("record.json", `{"audit_file":"folder"}`)
	put("under.json", `{"audit_file":"empty.json/audit.jsonl"}`)
	put("key.json", `{"switches":[{"name":"sw1","address":"127.0.0.1:9","allow_unencrypted_snmp_v2c":true,"community_credential":"file:nobody-has-this"}]}`)
	put("newer.txt", `{"besfort_reviews":99,"generated_at":"2026-12-27T00:00:00Z","devices":[]}`)
	put("broken.json", `{"audit_file":"broken.jsonl"}`)
	put("broken.jsonl", "nonsense\n")
	put("long.json", `{"audit_file":"long.jsonl"}`)
	put("long.jsonl", strings.Repeat("x", 5<<20)+"\n")
	twice := `{"besfort_reviews":1,"generated_at":"2026-12-27T00:00:00Z","devices":[{"device":"a","kind":"b","error":"x"},{"device":"a","kind":"b","error":"x"}]}`
	put("twice.json", twice)
	const again, aside = "besfort review --all --json > FILE", "move the file to another folder"
	for _, c := range []struct {
		config string
		args   []string
		want   []string
	}{
		{"not-there.json", []string{"check"}, []string{`"besfort init" makes one`, "besfort --config FILE check"}},
		{"folder", []string{"check"}, []string{"this is a folder", "config.json"}},
		{"empty.json", []string{"check"}, []string{"the file is empty: delete it", "besfort init"}},
		{"none.json", []string{"check"}, []string{"No device is configured yet", "the guide of the device"}},
		{"switch.json", []string{"check"}, []string{"192.0.2.10", "user is missing: the SNMPv3 user", "keychain:sw1-auth", "keychain:sw1-priv"}},
		{"v2c.json", []string{"check"}, []string{"keychain:sw1-community"}},
		{"domain.json", []string{"check"}, []string{"user is missing: the account of the relay", "besfort@example.lan"}},
		{"record.json", []string{"mcp"}, []string{"This is a folder", "audit_file in the config"}},
		{"record.json", []string{"audit", "verify"}, []string{"this is a folder", "audit.jsonl"}},
		{"under.json", []string{"mcp"}, []string{"can't write down", "audit_file in the config"}},
		{"key.json", []string{"check"}, []string{"put the key into a file with this name in " + secrets.FileFolder()}},
		{"broken.json", []string{"audit", "verify"}, []string{"line 1: not an audit event", "doesn't start with this file", aside}},
		{"broken.json", []string{"check"}, []string{"The audit file: FAILED: line 1: not an audit event", aside, "the record of calls was changed, and with it the relay does not start"}},
		{"long.json", []string{"check"}, []string{"The audit file: FAILED: line 1: ", aside}},
		{"long.json", []string{"audit", "verify"}, []string{"line 1: ", "doesn't start with this file", aside}},
		{"broken.json", []string{"mcp"}, []string{"line 1: not an audit event", aside}},
		{"none.json", []string{"review", "--backup", "gone.conf"}, []string{"there is no file gone.conf", "the whole path"}},
		{"none.json", []string{"review", "--backup", "folder"}, []string{"no ordinary file, but for example a folder"}},
		{"none.json", []string{"compare", "gone.conf", "gone.conf"}, []string{"the first file can't be compared: there is no file gone.conf"}},
	} {
		var out bytes.Buffer
		run(append([]string{"--config", at(c.config)}, c.args...), strings.NewReader(""), &out, &out)
		for _, want := range c.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s %v: no %q in\n%s", c.config, c.args, want, out.String())
			}
		}
	}
	if _, err := readReports(at("twice.json")); err == nil || !strings.Contains(err.Error(), "is in it twice. Make one for the next time: "+again) {
		t.Error(err)
	}
	if _, err := readReports(at("newer.txt")); err == nil || !strings.Contains(err.Error(), "update this relay") {
		t.Error(err)
	}
	var whole bytes.Buffer
	if run([]string{"--config", at("record.json"), "audit", "verify"}, strings.NewReader(""), &whole, &whole); strings.Contains(whole.String(), "move the file") {
		t.Errorf("a folder is no changed record: %s", whole.String())
	}
	// A file that somebody put aside is no reason why the relay wouldn't start.
	var out bytes.Buffer
	if run([]string{"--config", at("none.json"), "audit", "verify", "broken.jsonl"}, strings.NewReader(""), &out, &out); strings.Contains(out.String(), "doesn't start") || !strings.Contains(out.String(), "not an audit event") {
		t.Errorf("%s", out.String())
	}
}

// Another relay at the same place, and a folder where nothing can be made.
func TestPlacesThatAreTaken(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps a folder that a program is in, and has other sockets")
	}
	dir, err := os.MkdirTemp("", "b") // the name of a socket can't be long
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	first, err := listenAt(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := listenAt(t.Context(), path); err == nil || !strings.Contains(err.Error(), "stop it first, or give another path") {
		t.Error(err)
	}
	gone := filepath.Join(dir, "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	if err := cmdSupport(t.Context(), path, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "Go to a folder where you may write") {
		t.Error(err)
	}
}

func TestConfigOfSomebodyElse(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("root can read everything, and Windows has other rights")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if run([]string{"--config", path, "check"}, strings.NewReader(""), &out, &out); !strings.Contains(out.String(), "this user may not read it") || !strings.Contains(out.String(), "For a service, give its user the right") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	if run([]string{"audit", "verify", path}, strings.NewReader(""), &out, &out); !strings.Contains(out.String(), "Run this as the user of the relay") {
		t.Errorf("%s", out.String())
	}
}
