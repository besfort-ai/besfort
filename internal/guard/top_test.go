// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard_test

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/guard"
)

// What is open to the internet stands before the sorted fields, and after the note about the version. That there is more than
// the answer holds comes before all of it.
func TestOpenToInternetStandsOnTop(t *testing.T) {
	for want, in := range map[string]map[string]any{
		`{"version_note":"old","open_to_internet_note":"n","open_to_internet":[{"b":1}],"open_to_internet_more":2,"a":1,"z":3}`: {"z": 3, "a": 1, "open_to_internet": []any{map[string]any{"b": 1}}, "open_to_internet_more": 2, "open_to_internet_note": "n", "version_note": "old"},
		`{"open_to_internet":[],"a":1}`: {"a": 1, "open_to_internet": []any{}},
		`{"open_to_internet":[]}`:       {"open_to_internet": []any{}},
		`{"more":true,"total":9,"offset":0,"version_note":"old","a":1,"items":[]}`: {"a": 1, "items": []any{}, "more": true, "offset": 0, "total": 9, "version_note": "old"},
		`{"more":true,"a":1}`:                                  {"a": 1, "more": true},
		`{"a":1,"more":false,"offset":0,"total":9}`:            {"a": 1, "more": false, "offset": 0, "total": 9},
		`{"version_note":"old","a":1,"more":false,"offset":0}`: {"a": 1, "more": false, "offset": 0, "version_note": "old"},
		`{"a":1,"more":{"b":2,"more":true},"total":9}`:         {"a": 1, "more": map[string]any{"more": true, "b": 2}, "total": 9},
	} {
		if r, err := guard.Check(in, 0); err != nil || string(r.JSON) != want {
			t.Errorf("%s, %v, want %s", r.JSON, err, want)
		}
	}
}

// An answer that is too large says so with its first word.
func TestTooLargeStandsOnTop(t *testing.T) {
	r, err := guard.Check(map[string]any{"items": strings.Repeat("word ", 1000)}, 1000)
	if err != nil || !r.Truncated || !strings.HasPrefix(string(r.JSON), `{"truncated":true,"message":"The result was 4 KB, `) {
		t.Errorf("%s, %v", r.JSON, err)
	}
}
