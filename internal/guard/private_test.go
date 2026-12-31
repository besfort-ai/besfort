// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

// A private key in one of these formats is hidden whatever its field is called, and what everybody may read stays.
func TestPrivateKeysInAnyField(t *testing.T) {
	left := func(text string) bool { return strings.Contains(strings.ToLower(text), "canary") }
	check := func(v any) *Result {
		res, err := Check(v, 0)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		for how, inside := range secrettest.Inside {
			text := inside(key.Text)
			// Behind a key without its end, nobody can tell what belongs to it. A key of WireGuard is one line.
			open := how == "cut off" && !strings.HasPrefix(key.Kind, "WireGuard")
			for _, field := range []string{"files", "tls", "key", "comment"} {
				for _, v := range []any{text, []string{"office", text, "branch"}, []any{map[string]any{"text": text}}} {
					_, isList := v.([]string)
					want := 1
					if isList && open {
						want = 2
					}
					if res := check(map[string]any{field: v}); left(string(res.JSON)) || len(res.Warnings) != want {
						t.Errorf("%s, %s, in %s: %s", key.Kind, how, field, res.JSON)
					} else if isList && (!strings.Contains(string(res.JSON), "office") || strings.Contains(string(res.JSON), "branch") == open) {
						t.Errorf("%s, %s, in %s: not what belongs to the key: %s", key.Kind, how, field, res.JSON)
					}
				}
			}
			if msg, removed := Error(errors.New("lab: " + text)); removed != 1 || left(msg) {
				t.Errorf("%s, %s, in an error: %s", key.Kind, how, msg)
			}
		}
		lines := append([]string{"office"}, strings.Split(strings.TrimSpace(key.Text), "\n")...)
		for _, lines := range [][]string{append(lines, "branch"), lines[:len(lines)-1]} { // whole, and without its end
			if res := check(map[string]any{"files": lines}); left(string(res.JSON)) || !strings.Contains(string(res.JSON), "office") || lines[len(lines)-1] == "branch" && !strings.Contains(string(res.JSON), "branch") {
				t.Errorf("%s, one line in each entry: %s", key.Kind, res.JSON)
			}
			args, _ := json.Marshal(map[string]any{"files": lines})
			if out := string(Arguments(args)); left(out) || !strings.Contains(out, "office") {
				t.Errorf("%s, one line in each entry of the arguments: %s", key.Kind, out)
			}
		}
	}
	for _, text := range secrettest.PublicKeys {
		for _, v := range []any{text, strings.ReplaceAll(text, "\n", `\n`), []string{text}, strings.Split(text, "\n")} {
			for _, field := range []string{"files", "tls", "certificate", "comment"} {
				if res := check(map[string]any{field: v}); len(res.Warnings) != 0 {
					t.Errorf("everybody may read this: %s", res.JSON)
				}
			}
		}
	}
}

// A key of WireGuard is 44 letters and digits, the private one as well as the public one. Only its name tells which it is.
func TestWireGuardKeyNeedsItsName(t *testing.T) {
	const key = "mC8zq0pYt3Kf7dLw2Xn9Vb4Rj6Hs1Ga5Ue8To0Ic3E0="
	for _, test := range []struct {
		value any
		stays bool
	}{
		{map[string]any{"comment": "Private" + "Key = " + key}, false},
		{map[string]any{"comment": "Preshared" + "Key = " + key}, false},
		{map[string]any{"PrivateKey": key}, false},
		{map[string]any{"preshared_key": key}, false},
		{map[string]any{"name": "PrivateKey", "value": key}, false},
		{map[string]any{"comment": "PublicKey = " + key}, true},
		{map[string]any{"comment": key}, true},
	} {
		res, err := Check(test.value, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(res.JSON), key); got != test.stays {
			t.Errorf("stays: %t, want %t: %s", got, test.stays, res.JSON)
		}
	}
}
