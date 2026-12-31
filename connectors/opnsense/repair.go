// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Proposes lets the review put the change that repairs a finding into it, when possible says yes to it. Call it before the
// first question. Without it, no finding has one.
func (c *Connector) Proposes(possible checks.Possible) {
	for _, cl := range c.clients {
		cl.possible = possible
	}
}

// handling is what the firewall does with the traffic of a rule and no check looks at. Rules in the old form and those that
// OPNsense makes itself lack these fields.
type handling struct {
	Shaper  loose `json:"shaper1"`
	Shaper2 loose `json:"shaper2"`
	Prio    loose `json:"set-prio"`
	PrioLow loose `json:"set-prio-low"`
	NoSync  loose `json:"nosync"`
	NoState loose `json:"nopfsync"`
	Timeout loose `json:"statetimeout"`
	First   loose `json:"udp-first"`
	Several loose `json:"udp-multiple"`
	Single  loose `json:"udp-single"`
	Start   loose `json:"adaptivestart"`
	End     loose `json:"adaptiveend"`
}

// loose is any value as OPNsense writes it, and nothing for one that isn't set.
type loose string

func (l *loose) UnmarshalJSON(b []byte) error {
	if *l = loose(strings.Trim(string(b), `"`)); slices.Contains([]loose{"0", "null", "false", "[]"}, *l) {
		*l = ""
	}
	return nil
}

// alike says whether two rules do the same with the traffic that fits them. It says no when OPNsense doesn't send all that one of
// them does.
func alike(a, b *Rule) bool {
	partly := func(r *Rule) bool { return r.OldForm || r.Automatic }
	return !partly(a) && !partly(b) && a.Action == b.Action && a.Log == b.Log && a.Gateway == b.Gateway && a.DivertTo == b.DivertTo && a.marks == b.marks &&
		slices.Equal(a.rest, b.rest) && slices.Equal(a.OtherLimits, b.OtherLimits) && a.handling == b.handling
}

// repair puts into a finding about a rule the change that repairs it, or the question that somebody has to answer first. earlier
// is the rule that hides this one.
func (r *Report) repair(ctx context.Context, f *checks.Finding, rule, earlier *Rule) {
	if r.possible == nil || rule.ID == "" || rule.OldForm || rule.Automatic {
		return
	}
	var change *checks.Change
	gone := checks.DeleteRule(r.Device, rule.ID)
	n := slices.IndexFunc(Checks.Checks, func(c *checks.Check) bool { return c.ID == f.ID })
	switch check := Checks.Checks[n]; {
	case check == checkNoLog:
		change = checks.EditRule(r.Device, rule.ID, map[string][]string{"logging": {"all"}})
	case check == checkOff, check == checkHidden && earlier != nil && alike(rule, earlier):
		change = gone
	}
	if change != nil && !r.aliasesUnread { // without the aliases, nobody can look afterwards
		change.Finding = f.ID
	}
	r.possible.Repair(ctx, f, Checks.Checks[n], change, gone)
}
