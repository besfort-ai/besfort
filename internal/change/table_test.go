// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import "testing"

// Some words stand in place of a value only in the relay's answers about other tables. In the comment of a rule, they are a text like
// every other.
func TestWordsThatAreMarksOnlyInOtherTables(t *testing.T) {
	rule, other := Field{Is: Words}, Field{Is: Own, Fits: func([]string) error { return nil }}
	for v, both := range map[string]bool{
		"***": false, "•••": false, "(empty)": false, "(not sent by the FortiGate)": false,
		"****": true, "ENC XXXX": true, "ENC something": true, "(secret, not shown)": true,
	} {
		if err := rule.Takes(t.Context(), []string{v}); (err != nil) != both {
			t.Errorf("a rule, %q: %v", v, err)
		}
		if other.Takes(t.Context(), []string{v}) == nil || !IsMark(v) {
			t.Errorf("another table takes %q", v)
		}
	}
}
