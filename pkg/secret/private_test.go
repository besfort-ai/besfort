// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret_test

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret"
	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

func TestPrivateKeys(t *testing.T) {
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		for how, inside := range secrettest.Inside {
			text := inside(key.Text)
			if !secret.PrivateKey(text) || !secret.In(text) {
				t.Errorf("%s, %s: not found", key.Kind, how)
			}
			if out := secret.Hide(text, "-"); strings.Contains(strings.ToLower(out), strings.ToLower(secrettest.Value)) {
				t.Errorf("%s, %s: %s", key.Kind, how, out)
			}
		}
	}
	for _, text := range secrettest.PublicKeys {
		if secret.PrivateKey(text) || secret.In(text) {
			t.Errorf("holds no private key: %s", text)
		}
	}
}

// Some devices give a file as a list with one line in each entry.
func TestPrivateKeyInLines(t *testing.T) {
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		if strings.HasPrefix(key.Kind, "WireGuard") {
			continue // name and value stand on one line
		}
		var lines secret.KeyLines
		if lines.Next("before") {
			t.Errorf("%s: a line before it counts", key.Kind)
		}
		for _, line := range strings.Split(strings.TrimSpace(key.Text), "\n") {
			if !lines.Next(line) {
				t.Errorf("%s: %q doesn't count", key.Kind, line)
			}
		}
		if lines.Next("after") {
			t.Errorf("%s: a line behind it counts", key.Kind)
		}
		if lines.Next(key.Text); lines.Next("after") {
			t.Errorf("%s: a line behind a whole key counts", key.Kind)
		}
	}
	// An entry can also hold more than the first line, or signs behind it.
	const begin = "-----BEGIN " + "OpenVPN Static key V1-----"
	const end = "-----END " + "OpenVPN Static key V1-----"
	for how, entries := range map[string][]string{
		"start of the body":         {begin + "\n" + secrettest.Value, secrettest.Value, end},
		"body on the same line":     {begin + " " + secrettest.Value, secrettest.Value, secrettest.Value + "\n" + end},
		"escaped line breaks":       {begin + `\n`, secrettest.Value + `\n`, end + `\n`},
		"quotes and commas":         {`"` + begin + `",`, `"` + secrettest.Value + `",`, `"` + end + `",`},
		"PuTTY, part of it":         {"PuTTY-User-" + "Key-File-3: ssh-ed25519\nEncryption: none", "Private-" + "Lines: 1\n" + secrettest.Value, "Private-" + "MAC: 00"},
		"behind the end of another": {begin + "\n" + secrettest.Value + "\n" + end + "\n" + begin, secrettest.Value, end + "\n" + begin, secrettest.Value, end},
	} {
		var lines secret.KeyLines
		for i, text := range entries {
			if !lines.Next(text) {
				t.Errorf("%s: entry %d doesn't count", how, i+1)
			}
		}
		if lines.Next("after") {
			t.Errorf("%s: a line behind it counts", how)
		}
	}
	for _, text := range secrettest.PublicKeys {
		var lines secret.KeyLines
		for line := range strings.SplitSeq(text, "\n") {
			if lines.Next(line) {
				t.Errorf("%q is no line of a private key", line)
			}
		}
	}
}
