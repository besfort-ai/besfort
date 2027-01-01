// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// serviceConfig is the config that besfort.service starts the relay with.
const serviceConfig = "/etc/besfort/relay/config.json"

// nextStep says how to start a relay that was just connected. A key that systemd keeps is only there
// for a service, so besfort run alone can't start such a relay.
func nextStep(backend, cfgPath, key string) string {
	if backend != "systemd" {
		return "Start it with besfort run, or restart its service."
	}
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	if cfgPath == serviceConfig {
		return "Start its service, or restart it:\n  sudo systemctl restart besfort\n" +
			"If there is no service yet, set it up first: https://github.com/besfort-ai/besfort/blob/main/docs/connect.md#linux"
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "/usr/local/bin/besfort"
	}
	command := "sudo systemd-run --unit=besfort-relay --collect"
	for _, name := range append([]string{key}, systemdNames(cfgPath)...) {
		command += " -p LoadCredentialEncrypted=" + shellWord(name)
	}
	command += " " + shellWord(exe) + " --config " + shellWord(cfgPath) + " run"
	return fmt.Sprintf("Its key is a systemd credential, so systemd has to start it:\n  %s\n"+
		"It runs until the computer restarts. Stop it with: sudo systemctl stop besfort-relay\n"+
		"Its messages: sudo journalctl -u besfort-relay", command)
}

// systemdNames are the names of the other keys in the config that systemd has to hand to the relay.
func systemdNames(cfgPath string) (names []string) {
	b, err := secrets.ReadFile(cfgPath)
	var parsed any
	if err != nil || json.Unmarshal(b, &parsed) != nil {
		return nil
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		case string:
			if backend, name, err := secrets.Parse(v); err == nil && backend == "systemd" {
				names = append(names, name)
			}
		}
	}
	walk(parsed)
	slices.Sort(names)
	return slices.Compact(names)
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

// shellWord writes s so that a shell takes it as one word, as it is.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
