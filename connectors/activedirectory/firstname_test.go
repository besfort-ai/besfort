// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

// The name of a secret stays in front of it, so that the check for secrets knows it.
func TestFirstName(t *testing.T) {
	tests := map[string]string{
		"CN=Anna Albers,OU=Sales,DC=example": "Anna Albers",
		"OU=Password Reset,DC=example":       "Password Reset",
		"no DN":                              "no DN",
		"password = made-up":                 "password = made-up",
	}
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		tests[key.Text] = key.Text
	}
	for dn, want := range tests {
		if got := firstName(dn); got != want {
			t.Errorf("%q: %q", dn, got)
		}
	}
}
