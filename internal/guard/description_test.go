// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import "testing"

// Active Directory and Microsoft Entra leave out the same descriptions.
func TestDescription(t *testing.T) {
	for text, want := range map[string]struct{ leftOut, finding bool }{
		"": {}, "May connect from outside": {}, "Office on floor 3": {}, "Room 12": {},
		"Password: see the safe": {true, true}, "Start with Winter2026!": {true, true}, "Kennwort im Tresor": {true, true}, "x7Kp9wQz": {true, true},
		"pass\u200bword is made up": {true, true}, "42": {true, false}, "Room summer26": {true, false},
	} {
		if got := Description(text); (got == DescriptionLeftOut()) != want.leftOut || !want.leftOut && got != text {
			t.Errorf("%q: %q", text, got)
		}
		if got := TellsPassword(text); got != want.finding {
			t.Errorf("%q in a finding: %v", text, got)
		}
	}
}
