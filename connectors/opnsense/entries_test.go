// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

// A private key stays in one piece, so that the check for secrets knows it. Any other list is taken apart.
func TestKeyStaysInOnePiece(t *testing.T) {
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		if got := entries(text(key.Text), "\n,"); !slices.Equal(got, []string{key.Text}) {
			t.Errorf("%s: %q", key.Kind, got)
		}
	}
	// A first line in a coded form is one that only the check for secrets reads.
	coded := "-----BEGIN%20" + "PRIVATE%20KEY-----\n" + secrettest.Value + "\n" + secrettest.Value
	got := entries(text(coded), "\n,")
	if !slices.Equal(got, []string{coded}) {
		t.Errorf("%q", got)
	}
	if res, err := guard.Check(got, 0); err != nil || strings.Contains(string(res.JSON), secrettest.Value) {
		t.Errorf("%v, %v", res, err)
	}
	if got := entries("192.0.2.1\n192.0.2.2, web", "\n,"); !slices.Equal(got, []string{"192.0.2.1", "192.0.2.2", "web"}) {
		t.Errorf("%q", got)
	}
}
