// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"testing"

	"github.com/besfort-ai/besfort/internal/checks"
)

// OPNsense doesn't send every setting of a rule in the old form, or of one that it made itself. So nobody knows whether a rule
// that such a one hides does the same, and the relay asks.
func TestWhichHiddenRuleCanGo(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		earlier Rule
		gone    bool
	}{
		"the same":             {Rule{Action: "pass"}, true},
		"another action":       {Rule{Action: "block"}, false},
		"with a shaper":        {Rule{Action: "pass", handling: handling{Shaper: "slow"}}, false},
		"in the old form":      {Rule{Action: "pass", OldForm: true}, false},
		"made by the OPNsense": {Rule{Action: "pass", Automatic: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := &Report{Device: "fw", possible: func(context.Context, *checks.Change) bool { return true }}
			f := &checks.Finding{ID: checkHidden.ID}
			r.repair(t.Context(), f, &Rule{ID: "a", Action: "pass"}, &c.earlier)
			if (f.Change != nil) != c.gone || (f.Question == "") != c.gone {
				t.Errorf("change %v, question %q", f.Change, f.Question)
			}
		})
	}
}
