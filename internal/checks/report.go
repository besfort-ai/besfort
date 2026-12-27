// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"strings"
)

// Report is what a review found. Markdown writes it for a person.
type Report struct {
	Heading    string // the first lines, about the device. A name in them has to go through InMarkdown before
	Counts     map[string]int
	Open       OpenList
	NotChecked []Gap
	Findings   []Finding
	Checks     []*Check
	Notes      []string
}

// Markdown puts what could not be checked first, so nobody takes it for fine.
func (r Report) Markdown() string {
	var b strings.Builder
	b.WriteString(r.Heading + "\n\n")
	fmt.Fprintf(&b, "| High | Medium | Low | Info |\n|---|---|---|---|\n| %d | %d | %d | %d |\n\n", r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])
	if len(r.NotChecked) > 0 {
		b.WriteString("## Could not be checked, or only in part\n\n")
		for _, g := range r.NotChecked {
			fmt.Fprintf(&b, "- %s, %s: %s\n", g.ID, g.Title, InMarkdown(g.Reason))
		}
		b.WriteString("\n")
	}
	b.WriteString(r.Open.Markdown())
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "## [%s] %s (%s)\n\n%s\n\n", strings.ToUpper(string(f.Severity)), InMarkdown(f.Title), f.ID, InMarkdown(f.Detail))
		if i+1 < len(r.Findings) && r.Findings[i+1].ID == f.ID {
			continue // the reason stands once, after the last of them
		}
		for _, c := range r.Checks {
			if c.ID == f.ID {
				fmt.Fprintf(&b, "Why it matters: %s\n\nWhat to do: %s\n\n", c.Reason, c.Fix)
			}
		}
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", InMarkdown(n))
	}
	return b.String()
}
