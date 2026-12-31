// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package checks is the common form of everything a review finds, whatever system it looks
// at. A Check is described in one place, and the code that finds something refers to it.
package checks

import (
	"fmt"
	"slices"
	"strings"
)

// Severity says how bad something is.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

// Severities are all of them, the worst first.
var Severities = []Severity{High, Medium, Low, Info}

// Check describes one thing a review looks for.
type Check struct {
	// ID is a short prefix for the system and a number, such as FGT-001. It never means
	// something else later, also not when the check is gone.
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"-"` // the usual one
	// Unless says when the severity is another one, and which.
	Unless string `json:"-"`
	Reason string `json:"reason"`         // why it matters
	Fix    string `json:"fix"`            // what to do
	Docs   string `json:"docs,omitempty"` // the maker's documentation

	// The guide says more than an answer for an AI has room for.
	Example string `json:"-"` // one case that sets it off
	Repair  string `json:"-"` // where to do it on the device's own pages
	Leave   string `json:"-"` // when it is fine to leave it

	// Ask is what only a person can answer before anybody changes something. It is empty when every finding of this check has
	// one change that repairs it, and when the relay can't change what the check looks at.
	Ask string `json:"-"`

	// LeavesTo are the IDs of checks that come first: what one of them names is no finding of this one any more.
	LeavesTo []string `json:"-"`
}

// Finding is one case of a check. Why it matters and how to fix it are the same for all cases,
// so they stand in the check and not here.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Object   string   `json:"object"` // what it is about, such as "policy 3 (guest)"
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	// Objects names what the finding is about, each with a fingerprint of what the check looked at.
	// Only a Besfort server gets it, and only when it asks.
	Objects map[string]string `json:"objects,omitempty"`
	// Change repairs the finding, and Question is there in its place when only a person can know what is right. Both are
	// missing when the relay can't change this device or this kind of thing.
	Change   *Change `json:"prepare_change,omitempty"`
	Question string  `json:"question,omitempty"`

	looked  []looked
	unclear bool
}

// Found makes a finding of this check with its usual severity.
func (c *Check) Found(object, title, detail string) Finding {
	return Finding{ID: c.ID, Severity: c.Severity, Object: object, Title: title, Detail: detail}
}

// Used returns the checks that the findings refer to, in the order of all.
func Used[F any](all []*Check, findings []F, id func(F) string) []*Check {
	return slices.DeleteFunc(slices.Clone(all), func(c *Check) bool {
		return !slices.ContainsFunc(findings, func(f F) bool { return id(f) == c.ID })
	})
}

// System is one kind of device or service with its checks.
type System struct {
	Name   string
	Note   string // for the documentation, such as where the ideas come from
	Checks []*Check
	// NotLookedAt is what somebody could expect from the review, and it doesn't look at.
	NotLookedAt []string
}

// Page writes the documentation of all checks, for docs/checks.md. newest is the newest release, and has says whether it
// has a check with this ID. People read this page with that release, so a newer check says that it isn't there yet.
func Page(systems []System, newest string, has func(id string) bool) string {
	var b strings.Builder
	b.WriteString("# Checks\n\nWhat the reviews look for. A check runs only when somebody asks for a review.\n" +
		"An ID never gets another meaning. \"Why it matters\" and \"What to do\" are the same words as in a report.\n\n" +
		"These checks cover the settings each connector reads. No finding does not mean a system is free of other risks; see vendor documentation for how to change settings.\n\n" +
		"<!-- Made from the code by: make docs -->\n")
	for _, s := range systems {
		fmt.Fprintf(&b, "\n## %s\n", s.Name)
		if s.Note != "" {
			fmt.Fprintf(&b, "\n%s\n", s.Note)
		}
		for _, c := range s.Checks {
			severity := string(c.Severity)
			if c.Unless != "" {
				severity += ", " + c.Unless
			}
			fmt.Fprintf(&b, "\n### %s: %s\n\n", c.ID, c.Title)
			if !has(c.ID) {
				fmt.Fprintf(&b, "**Not in %s and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).\n\n", newest)
			}
			fmt.Fprintf(&b, "- Severity: %s\n- Example: %s\n- Why it matters: %s\n- What to do: %s\n- Fine to leave: %s\n",
				severity, c.Example, c.Reason, c.Fix, c.Leave)
			if c.Docs != "" {
				fmt.Fprintf(&b, "- [Official documentation](%s)\n", c.Docs)
			}
		}
	}
	b.WriteString("\nAll product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.\n")
	return b.String()
}

// Gap says what a check could not look at, and why.
type Gap struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}
