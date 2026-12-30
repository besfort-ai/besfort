// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"strings"
)

// MaxSummary is the longest summary of a review.
const MaxSummary = 400

// Summary says in a few sentences how bad it is. It begins with what could not be checked, so nobody takes a review with
// gaps for a good result. notChecked names those checks, or what could not be read. Only words of the relay are in it, no names from a device.
func Summary(all []*Check, notChecked []string, findings []Finding) string {
	var b strings.Builder
	// add appends a sentence if it still fits.
	add := func(sentence string) bool {
		if b.Len()+1+len(sentence) > MaxSummary {
			return false
		}
		if b.Len() > 0 {
			b.WriteString(" ")
		}
		b.WriteString(sentence)
		return true
	}
	if len(notChecked) > 0 {
		add("Not everything could be checked, so there can be more problems (see not_checked and notes).")
	}
	title := map[string]string{}
	for _, c := range all {
		title[c.ID] = c.Title
	}
	var counts, worst []string
	for _, severity := range []Severity{High, Medium, Low, Info} {
		n := 0
		var ids []string
		times := map[string]int{}
		for _, f := range findings {
			if f.Severity != severity {
				continue
			}
			n++
			if times[f.ID] == 0 {
				ids = append(ids, f.ID)
			}
			times[f.ID]++
		}
		if n == 0 {
			continue
		}
		counts = append(counts, fmt.Sprintf("%d %s", n, severity))
		for _, id := range ids {
			how := string(severity)
			if times[id] > 1 {
				how += fmt.Sprintf(", %d times", times[id])
			}
			if title[id] != "" {
				worst = append(worst, fmt.Sprintf("%s (%s)", title[id], how))
			}
		}
	}
	switch {
	case len(findings) > 0:
		add(strings.Join(counts, ", ") + " findings.")
	case len(notChecked) > 0:
		add("No findings in what was checked.")
	default:
		add("No findings. That does not prove that everything is fine.")
	}
	// As many of the most severe ones as fit.
	for n := min(len(worst), 3); n > 0; n-- {
		if add("Most severe: " + strings.Join(worst[:n], "; ") + ".") {
			break
		}
	}
	if len(notChecked) > 0 {
		add("Missing or partial: " + notChecked[0] + ".")
	}
	return b.String()
}

// GapTitles are the titles of the checks that could not be done, or only in part.
func GapTitles(gaps []Gap) []string {
	titles := make([]string, len(gaps))
	for i, g := range gaps {
		titles[i] = g.Title
	}
	return titles
}
