// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"strings"
	"testing"
)

// The review of a domain says which old computer comes first, and only when there is an old one.
func TestOldComputerOpenToInternet(t *testing.T) {
	t.Parallel()
	for system, want := range map[string]bool{
		"Windows Server 2012 R2 Standard": true, "Windows 7 Professional": true,
		"Windows Server 2016 Standard": false, // it still gets updates for some days
		"Windows Server 2022 Standard": false, "Another system": false,
	} {
		l := newReview(t, 3)
		l.dir.Set(computer(4), "operatingSystem", system)
		r := review(t, l)
		says := strings.HasPrefix(r.Notes[0], "Of the computers that get no more free updates (AD-014), one that a firewall opens to the internet comes first, before everything else.") && strings.Contains(r.Notes[0], "open_to_internet")
		if all := strings.Join(r.Notes, "\n"); says != want || strings.Contains(all, "internet") != want || strings.Contains(r.Markdown(), "opens to the internet") != want {
			t.Errorf("%s: %q", system, r.Notes)
		}
		// Somebody who disabled it has done enough.
		l.dir.Set(computer(4), "userAccountControl", "4098")
		if all := strings.Join(review(t, l).Notes, "\n"); strings.Contains(all, "internet") {
			t.Errorf("%s, disabled: %s", system, all)
		}
	}
}
