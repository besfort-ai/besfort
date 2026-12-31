// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Checks are the checks of one kind of firewall that look at a single form of rule. One that is nil
// doesn't exist there. The lists in Result that name rules without a check, such as NoSide, are filled all the same.
type Checks struct {
	AllowsEverything, AllowsAllOutbound, OpensService, NoLogging, NeverApplies, NeverUsed, LongUnused, SwitchedOff *checks.Check
}

func (c Checks) all() []*checks.Check {
	return []*checks.Check{c.SwitchedOff, c.AllowsEverything, c.AllowsAllOutbound, c.OpensService, c.NoLogging, c.NeverApplies, c.NeverUsed, c.LongUnused}
}

// Words are what the maker calls things, for the sentences.
type Words struct {
	Rule         string // such as "policy"
	Everybody    string // the source that lets everybody in, such as "source all"
	Everywhere   string // from everybody to everywhere, such as "Source all, destination all"
	EveryService string // such as "service ALL"
}

func (w Words) title() string { return strings.ToUpper(w.Rule[:1]) + w.Rule[1:] }

// Options say how to look.
type Options struct {
	Checks   Checks
	Words    Words
	Now      time.Time
	Stale    time.Duration // a rule that was not used for longer than this is reported
	Counters bool          // the hit counters were read
}

// Finding is one case of a check.
type Finding struct {
	checks.Finding
	Check *checks.Check
	Place int // of the rule in the list
	// HiddenBy is the place of the earlier rule that hides this one, from 1 on. It is 0 in every other finding.
	HiddenBy int
}

// Result is what the checks found, and what they could not judge. Rules stand in it with their labels.
type Result struct {
	Findings []Finding
	On       int    // how many rules are switched on, without those of the firewall itself
	OnKnown  bool   // whether that is known of every rule
	Active   []bool // for each rule: it is on, has not ended, and is judged. Always false for one of the firewall itself

	// Left is what the firewall left out, such as "status of policy", and where, by the check that
	// needs it.
	Left map[*checks.Check]map[string][]string
	// Unclear are the places of the rules where an answer that a check needs is CantTell, and Unknown
	// doesn't say why. Who translated them has to say it in the report.
	Unclear map[*checks.Check][]int
	// Limited are the rules that would be found without what limits them.
	Limited     map[*checks.Check][]string
	NoSide      []string // allow everything, but nobody knows whether that is the internet
	SomeOut     []int    // the places of rules that open every port to the internet, but only for certain sources
	SomeNoSide  []string // the same, when nobody knows whether they lead there
	PortsUnread bool     // a rule may allow every port, but nobody could look into its services
	Endless     []string // end, but nobody knows when
	TimesUnread []string // not judged, because nobody could read when they apply
	Unresolved  []string // let services in from the internet that nobody can look into
	NoCounter   []string
	NoNumber    bool  // a rule can't be matched with its counter
	MayBeUsed   []int // the places of rules without a use by the counter, which proves nothing there
	MayHide     []int // the places of rules that may hide later ones
}

// Lacks notes that the check can't judge something, because the firewall left out what.
func (r *Result) Lacks(c *checks.Check, what, where string) {
	if c == nil {
		return
	}
	if r.Left[c] == nil {
		r.Left[c] = map[string][]string{}
	}
	r.Left[c][what] = append(r.Left[c][what], where)
}

// Look runs the checks over all rules. It stops when ctx ends: each rule is compared with all before
// it, so many of them take a while.
func Look(ctx context.Context, all []Rule, o Options) (*Result, error) {
	r := &Result{OnKnown: true, Active: make([]bool, len(all)), Left: map[*checks.Check]map[string][]string{}, Unclear: map[*checks.Check][]int{}, Limited: map[*checks.Check][]string{}}
	mayHide := make([]bool, len(all))
	for i := range all {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if all[i].Given {
			continue
		}
		l := look{Result: r, Options: o, rule: &all[i], place: i, object: o.Words.Rule + " " + all[i].Label, title: o.Words.title() + " " + all[i].Label}
		if !l.applies() {
			continue
		}
		r.Active[i] = true
		l.reach()
		l.logs()
		hidden, err := l.hidden(ctx, all, mayHide)
		if err != nil {
			return nil, err
		}
		// A hidden rule has no hits because of that; say it once.
		if o.Counters && !hidden {
			l.use()
		}
	}
	for i, may := range mayHide {
		if may {
			r.MayHide = append(r.MayHide, i)
		}
	}
	return r, nil
}

// look is the look at one rule.
type look struct {
	*Result
	Options
	rule          *Rule
	place         int
	object, title string
}

func (l *look) add(c *checks.Check, title, detail string) {
	if c == nil {
		return
	}
	l.Findings = append(l.Findings, Finding{Finding: c.Found(l.object, title, detail), Check: c, Place: l.place})
}

// knows reports whether the firewall sent what the check has to know.
func (l *look) knows(c *checks.Check, q Question) bool {
	what := l.rule.Unknown[q]
	if what != "" {
		l.Lacks(c, what+" of "+l.Words.Rule, l.rule.Label)
	}
	return what == ""
}

// unclear notes an answer that is CantTell, unless Unknown says why.
func (l *look) unclear(q Question, all ...*checks.Check) {
	if l.rule.Unknown[q] != "" {
		return
	}
	for _, c := range all {
		if c != nil {
			l.Unclear[c] = append(l.Unclear[c], l.place)
		}
	}
}

// applies reports whether the rule is on and has not ended.
func (l *look) applies() bool {
	if l.rule.On == CantTell || l.rule.Unknown[WhetherOn] != "" { // then nobody knows whether the rest applies
		for _, c := range l.Checks.all() {
			l.knows(c, WhetherOn)
		}
		l.unclear(WhetherOn, l.Checks.all()...)
		l.OnKnown = false
		return false
	}
	if l.rule.On == No {
		l.add(l.Checks.SwitchedOff, "Disabled "+l.object, "The "+l.Words.Rule+" is switched off and matches no traffic.")
		return false
	}
	l.On++
	if l.rule.Over != "" {
		l.add(l.Checks.SwitchedOff, l.title+" has run out", l.rule.Over+" It matches no traffic any more.")
		return false
	}
	if l.rule.TimesUnread {
		l.TimesUnread = append(l.TimesUnread, l.rule.Label)
		return false
	}
	if l.rule.EndUnclear {
		l.Endless = append(l.Endless, l.rule.Label)
	}
	return true
}

// reach looks at how much the rule lets through.
func (l *look) reach() {
	r, c := l.rule, l.Checks
	if r.Allows == No { // whatever is missing
		return
	}
	known := l.knows(c.AllowsEverything, WhoGoesWhere)
	l.knows(c.AllowsAllOutbound, WhoGoesWhere)
	l.knows(c.OpensService, WhoGoesWhere)
	if r.Allows == CantTell {
		l.unclear(WhoGoesWhere, c.AllowsEverything, c.AllowsAllOutbound, c.OpensService)
	}
	if !known || r.Allows != Yes {
		return
	}
	// found reports the rule when it is open for sure, and names it when a further condition limits
	// what is open.
	found := func(open Answer, c *checks.Check, title, detail string) {
		if c == nil {
			return
		}
		if open != Yes || r.Limited {
			l.Limited[c] = append(l.Limited[c], r.Label)
			return
		}
		l.add(c, title, detail+r.More)
	}
	from, to := r.FromInternet, r.ToInternet
	open, some := r.Open()
	if r.MayBeEveryPort {
		wider := *r
		wider.EveryPort = true
		all, certain := wider.Open()
		l.PortsUnread = l.PortsUnread || all != No || certain != No && to != No && r.FromInside != No
	}
	switch {
	case open == Yes || open == CantTell && (some != Yes || to != Yes || from != No):
		check, title, services := c.AllowsEverything, l.title+" allows everything", l.Words.EveryService
		if to == Yes && from == No {
			check, title = c.AllowsAllOutbound, "Outbound "+l.object+" allows every service to the internet"
		}
		if r.EveryPort && !r.Services.All { // TCP and UDP are not everything
			title, services = l.title+" allows every port from everywhere to everywhere", "every port, through "+shown(r.Services)
			if check == c.AllowsAllOutbound {
				title = "Outbound " + l.object + " allows every port to the internet"
			}
		}
		if open == Yes && !r.Limited && to != No && from != Yes && (to == CantTell || from == CantTell) {
			l.NoSide = append(l.NoSide, r.Label)
		} else {
			found(open, check, title, fmt.Sprintf("%s, %s, from %s to %s.", l.Words.Everywhere, services, shown(r.In), shown(r.Out)))
		}
	case some == No || to == No || r.FromInside == No || c.AllowsAllOutbound == nil: // it doesn't lead to the internet, or all of it comes from there
	case some == CantTell || r.Limited:
		l.Limited[c.AllowsAllOutbound] = append(l.Limited[c.AllowsAllOutbound], r.Label)
	case to == CantTell || r.FromInside == CantTell:
		l.SomeNoSide = append(l.SomeNoSide, r.Label)
	default:
		l.SomeOut = append(l.SomeOut, l.place)
	}
	if from == CantTell {
		risky, _, _ := r.LetsIn(r.Risky)
		if other, _, _ := r.LetsIn(r.Unresolved); risky != No || other != No {
			l.unclear(WhoGoesWhere, c.OpensService)
		}
	}
	if from != Yes || c.OpensService == nil {
		return
	}
	open, where, partly := r.LetsIn(r.Risky)
	if open != No {
		found(open, c.OpensService, l.title+" opens "+Texts(r.Risky)+" to the whole internet",
			fmt.Sprintf("Traffic from %s with %s is allowed to %s on %s.", shown(r.In), l.Words.Everybody, Places(where), shown(r.Services))+r.RiskyNote)
	}
	if open == Yes && partly && !r.Limited { // a finding for IPv4, and nobody knows about IPv6, or the other way round
		l.Limited[c.OpensService] = append(l.Limited[c.OpensService], r.Label)
	}
	// When LetsIn can't say which services these are, the rule already counts as unclear.
	unclearAnyway, _, _ := r.LetsIn(nil)
	if open, _, _ := r.LetsIn(r.Unresolved); open != No && unclearAnyway == No {
		l.Unresolved = append(l.Unresolved, r.Label+" with "+Texts(r.Unresolved))
	}
}

// logs looks whether what the rule lets through leaves a trace.
func (l *look) logs() {
	r, c := l.rule, l.Checks.NoLogging
	switch {
	case r.Allows == No || !l.knows(c, WhatIsLogged):
	case r.Allows == CantTell || r.Logs == CantTell:
		l.unclear(WhatIsLogged, c)
	case r.Logs == No:
		l.add(c, l.title+" does not log traffic", r.NoLog+r.More)
	}
}

// hidden looks for an earlier rule that matches all that this one would.
func (l *look) hidden(ctx context.Context, all []Rule, mayHide []bool) (bool, error) {
	if l.Checks.NeverApplies == nil || !l.knows(l.Checks.NeverApplies, WhatComesFirst) {
		return false, nil
	}
	var maybe []int
	for k := range all[:l.place] {
		if k%100 == 0 && ctx.Err() != nil {
			return false, ctx.Err()
		}
		earlier := &all[k]
		if earlier.Over != "" || earlier.Unknown[WhatComesFirst] != "" && !earlier.Given { // the second was named itself
			continue
		}
		switch Hides(earlier, l.rule) {
		case No:
			continue
		case CantTell:
			maybe = append(maybe, k)
			continue
		}
		severity := l.Checks.NeverApplies.Severity
		detail := fmt.Sprintf("%s %s comes first and matches all traffic this %s would match, so this one never applies.%s", l.Words.title(), earlier.Label, l.Words.Rule, l.rule.Late)
		if earlier.Action != l.rule.Action && (!earlier.Stops || !l.rule.Stops) {
			severity = checks.High
			detail += fmt.Sprintf(" The earlier %s has the opposite action (%s instead of %s).", l.Words.Rule, earlier.does(), l.rule.does())
		}
		l.add(l.Checks.NeverApplies, l.title+" is hidden by an earlier "+l.Words.Rule, detail)
		last := &l.Findings[len(l.Findings)-1]
		last.Severity, last.HiddenBy = severity, k+1
		return true, nil
	}
	for _, k := range maybe {
		mayHide[k] = true
	}
	return false, nil
}

// does names the action in a sentence.
func (r *Rule) does() string { return checks.Name(cmp.Or(r.ActionShown, r.Action)) }

// use looks at the hit counter.
func (l *look) use() {
	r, c := l.rule, l.Checks
	switch {
	case !l.knows(c.NeverUsed, WhetherUsed):
		l.knows(c.LongUnused, WhenUsed)
		l.NoNumber = true
	case r.Hits == nil:
		l.NoCounter = append(l.NoCounter, r.Label)
	case r.InUse:
	case *r.Hits == 0 && r.MayBeUsed:
		l.MayBeUsed = append(l.MayBeUsed, l.place)
	case *r.Hits == 0:
		l.add(c.NeverUsed, l.title+" has no hits", "No connection matched it since the counters were last reset (reboot or manual reset)."+r.UseNote+r.More)
	case !l.knows(c.LongUnused, WhenUsed):
	case r.LastUsed == nil:
		l.unclear(WhenUsed, c.LongUnused)
	case l.Now.Sub(*r.LastUsed) <= l.Stale:
	case r.MayBeUsed:
		l.MayBeUsed = append(l.MayBeUsed, l.place)
	default:
		l.add(c.LongUnused, l.title+" last matched a new connection on "+r.LastUsed.Format("2 Jan 2006"),
			fmt.Sprintf("No new connection matched it for %d days.%s%s", int(l.Now.Sub(*r.LastUsed).Hours()/24), r.UseNote, r.More))
	}
}
