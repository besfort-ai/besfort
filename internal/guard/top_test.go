// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard_test

import (
	"testing"

	"github.com/besfort-ai/relay/internal/guard"
)

// What is open to the internet stands before the sorted fields, and after the note about the version.
func TestOpenToInternetStandsOnTop(t *testing.T) {
	for want, in := range map[string]map[string]any{
		`{"version_note":"old","open_to_internet_note":"n","open_to_internet":[{"b":1}],"open_to_internet_more":2,"a":1,"z":3}`: {"z": 3, "a": 1, "open_to_internet": []any{map[string]any{"b": 1}}, "open_to_internet_more": 2, "open_to_internet_note": "n", "version_note": "old"},
		`{"open_to_internet":[],"a":1}`: {"a": 1, "open_to_internet": []any{}},
		`{"open_to_internet":[]}`:       {"open_to_internet": []any{}},
	} {
		if r, err := guard.Check(in, 0); err != nil || string(r.JSON) != want {
			t.Errorf("%s, %v, want %s", r.JSON, err, want)
		}
	}
}
