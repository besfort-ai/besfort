// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"strings"
	"testing"
)

func TestSummary(t *testing.T) {
	all := []*Check{{ID: "a", Title: "Admin access from the internet"}, {ID: "b", Title: "No logs"}}
	found := []Finding{{ID: "b", Severity: Low}, {ID: "a", Severity: High}, {ID: "a", Severity: High}}
	got := Summary(all, nil, found)
	if want := "2 high, 1 low findings. Most severe: Admin access from the internet (high, 2 times); No logs (low)."; got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
	got = Summary(all, []string{"Old firmware"}, found)
	first, _, _ := strings.Cut(got, ". ")
	if !strings.HasPrefix(first, "Not everything could be checked") {
		t.Errorf("the first sentence does not say that something is missing: %q", got)
	}
	if got := Summary(all, nil, nil); !strings.HasPrefix(got, "No findings.") {
		t.Errorf("Summary of nothing = %q", got)
	}
	many := make([]string, 40)
	for i := range many {
		many[i] = strings.Repeat("long title ", 5)
	}
	if got := Summary(all, many, found); len(got) > MaxSummary || !strings.Contains(got, "2 high") {
		t.Errorf("Summary has %d characters: %q", len(got), got)
	}
}

func TestSummaryWithSkipped(t *testing.T) {
	t.Parallel()
	all := []*Check{{ID: "X-1", Title: "Open"}}
	findings := []Finding{{ID: "X-1", Severity: High}}
	for want, got := range map[string]string{
		"1 high findings, 0 checks not run completely.":                 SummaryWithSkipped(all, nil, findings, 0),
		"1 high findings, 1 check not run completely.":                  SummaryWithSkipped(all, []string{"Logs"}, findings, 1),
		"No findings in what was checked, 5 checks not run completely.": SummaryWithSkipped(all, []string{"Logs"}, nil, 5),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
}
