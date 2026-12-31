// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
)

// Somebody can ask for one kind of finding.
func TestReviewOneCheck(t *testing.T) {
	t.Parallel()
	l := newReview(t, 40)
	whole, total, gaps := review(t, l), 0, 0
	for _, c := range activedirectory.Checks.Checks {
		one, err := call[activedirectory.ReviewPage](l, l.conn, "review_directory", `{"limit":200,"check":"`+c.ID+`"}`)
		if err != nil {
			t.Fatal(c.ID, err)
		}
		total, gaps = total+one.Total, gaps+len(one.NotChecked)
		if one.Total != whole.CountsByID[c.ID] || !maps.Equal(one.Counts, whole.Counts) || len(one.Checks) != 1 || one.Checks[0].ID != c.ID {
			t.Errorf("%s: %+v", c.ID, one)
		}
		for _, f := range one.Findings {
			if f.ID != c.ID {
				t.Errorf("%s: a finding of %s", c.ID, f.ID)
			}
		}
	}
	if total != whole.Total || total == 0 || gaps != len(whole.NotChecked) {
		t.Errorf("%d findings and %d gaps one by one, and %d and %d together", total, gaps, whole.Total, len(whole.NotChecked))
	}
	asked := len(l.dir.Requests())
	if _, err := call[activedirectory.ReviewPage](l, l.conn, "review_directory", `{"check":"AD-999"}`); err == nil || !strings.Contains(err.Error(), "no check with this ID. It has AD-001, ") || strings.Contains(err.Error(), "999") {
		t.Errorf("an unknown check: %v", err)
	}
	if more := len(l.dir.Requests()) - asked; more != 0 {
		t.Errorf("the domain was asked %d times for a check that doesn't exist", more)
	}
}
