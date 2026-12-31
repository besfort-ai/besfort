// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package rules is the common form of a firewall rule, whoever made the firewall, and what every
// review asks about one. The reader of each kind of firewall translates its rules into this form.
//
// Every field can be unknown, and unknown is never taken for good or bad: an Answer is then
// CantTell, a number or a time is nil, and Unknown says what the firewall left out.
package rules

import (
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Answer is what is known about a question. One that nobody filled in is CantTell. The order
// counts: min and max of two answers are their "and" and "or".
type Answer int

const (
	No       Answer = -1
	CantTell Answer = 0
	Yes      Answer = 1
)

// Rule is one rule of a firewall. Its place in the list is the order in which the firewall looks at
// the rules, and the first one that fits decides. Numbers that the maker gives play no part in that.
type Rule struct {
	Label string // how sentences name it, such as "3 (guest)"

	// Given says that the firewall made the rule itself. It can hide others, and nothing is found
	// about it.
	Given bool
	// Late is a sentence, with a space in front, that says why others can come before this rule, if
	// its place in the maker's list doesn't show it.
	Late string
	// Skipped says that the firewall leaves the rule out at times, such as while a line is down. Later
	// rules decide then.
	Skipped bool
	// Stops says that the rule keeps its traffic out. Two that both do so are no opposites, whatever the
	// maker calls them.
	Stops bool
	// Midway says that the rule also takes TCP packets that don't begin a connection. An earlier one that
	// allows traffic and doesn't say so leaves them to it.
	Midway bool
	// Marks says that the rule does something that also counts when another one decides, such as setting a tag
	// for a later rule. So nobody can say that it does nothing.
	Marks bool

	On     Answer
	Over   string // a sentence that says why the rule has ended by itself, if it has
	Period string // the name of the times in which it applies, or empty for always
	Ends   bool   // it stops by itself one day, or nobody knows when
	// EndUnclear says that the rule may have ended already.
	EndUnclear bool
	// TimesUnread says that nobody could read when the rule applies. It can be over, and then nothing else
	// about it is true.
	TimesUnread bool

	Action string // in the maker's words
	// ActionShown is the action for a sentence, when the maker's word can't stand there.
	ActionShown string
	// Allows says whether the rule simply lets its traffic through. No stands also for one that does
	// something else with it, such as sending it into a tunnel: the checks of what a rule lets
	// through don't look at those.
	Allows Answer

	In, Out                  List // the interfaces
	FromInternet, ToInternet Answer
	FromInside               Answer // whether traffic of your own can come in there, also next to the internet
	Paths                    []Path // for IPv4 and for IPv6, in the same order in every rule. None means not known
	Services                 List
	// EveryPort says that its services open every port together, whatever they are called. MayBeEveryPort
	// says that they may, because nobody could look into them.
	EveryPort, MayBeEveryPort bool
	// Limited says that the rule applies to less than all of this says, for example only to some users.
	Limited bool

	// Risky are those of its services that should not be open to the internet, and Unresolved those that
	// nobody can look into. They play a part unless FromInternet is No.
	Risky, Unresolved []Service
	RiskyNote         string // a sentence for a finding about Risky, with a space in front

	Logs  Answer
	NoLog string // a sentence that says why nothing is logged

	Hits     *int64     // nil when the rule has no counter
	LastUsed *time.Time // nil when it was never used or nobody knows
	InUse    bool       // something goes through it right now, whatever the counter says
	// MayBeUsed says that a counter without a hit, or an old last use, proves nothing for this rule.
	MayBeUsed bool
	UseNote   string // a sentence about the counter, with a space in front

	// More are sentences for the reader of a finding, each with a space in front.
	More string

	// Unknown has what the firewall left out, in its own words, by the question that needs it. Who
	// translates a rule fills it. An empty field here can then mean anything.
	Unknown map[Question]string
}

// Question is what a check has to know about a rule.
type Question int

const (
	WhetherOn      Question = iota
	WhoGoesWhere            // the action, the lists and everything that limits them
	WhatIsLogged            // the action and the logging
	WhatComesFirst          // the same as WhoGoesWhere, and when the rule applies
	WhetherUsed
	WhenUsed
)

// Path is where the traffic comes from and where it goes, for one kind of address.
type Path struct{ From, To List }

// Service is one service of a rule.
type Service struct {
	Name  string
	Shown string // for sentences, such as "Office (RDP, SSH)"
}

// List is what stands in one place of a rule, such as its sources. One without names lets nothing
// through.
type List struct {
	Names []string
	All   bool // one of the names stands for everything
	Not   bool // the rule is for everything but the names
	// Makers says that the names are lists of the maker, such as an internet service. They take the
	// place of addresses, and nobody knows here which addresses and ports they hold.
	Makers  bool
	Unclear bool   // the names may stand for everything, or nearly
	Nobody  bool   // the names hold no address at all
	Shown   string // what sentences say in place of the names
}

// Unnamed stands for a list of the maker whose name is not known.
const Unnamed = "(internet service)"

// nothing reports whether the list lets nothing through: it is empty, or everything is left out.
func (l List) nothing() bool { return len(l.Names) == 0 || l.Not && l.All }

// Everything reports whether nothing is left out.
func (l List) Everything() bool { return l.All && !l.Not }

// open says whether the list lets everything through. One with Not lets through all but its names,
// and nobody knows here how much that is.
func (l List) open() Answer {
	switch {
	case l.Everything():
		return Yes
	case l.Not && !l.nothing(), l.Unclear:
		return CantTell
	}
	return No
}

// finder reports whether a name is in the list. For many questions about a long list it makes a map,
// because two long lists would take minutes otherwise. For a few questions the map takes longer.
func finder(list []string, questions int) func(name string) bool {
	if questions < 10 || len(list) < 10 || len(list)*questions < 1000 {
		return func(name string) bool { return slices.Contains(list, name) }
	}
	all := make(map[string]bool, len(list))
	for _, n := range list {
		all[n] = true
	}
	return func(name string) bool { return all[name] }
}

// allIn reports whether every name of small is in big.
func allIn(small, big []string) bool {
	if len(small) > 0 && !slices.Contains(big, small[0]) {
		return false // most lists have nothing in common, and this is faster than a map
	}
	found := finder(big, len(small))
	return !slices.ContainsFunc(small, func(n string) bool { return !found(n) })
}

// Shared reports whether one name is in both.
func Shared(a, b []string) bool { return slices.ContainsFunc(b, finder(a, len(b))) }

// Covers says whether l has everything that b has.
func (l List) Covers(b List) Answer {
	result := l.coversByName(b)
	if result == No && l.Unclear && !l.Not {
		return CantTell // l may have everything
	}
	return result
}

func (l List) coversByName(b List) Answer {
	switch {
	case l.Everything():
		return Yes
	case len(l.Names) == 0 || len(b.Names) == 0:
		if len(l.Names) == len(b.Names) {
			return Yes
		}
		return No
	case b.Everything(), l.nothing():
		return No
	case l.Makers && b.Makers && (slices.Contains(l.Names, Unnamed) || slices.Contains(b.Names, Unnamed)):
		return CantTell
	case l.Not && b.Not:
		if !l.Makers && !b.Makers && allIn(l.Names, b.Names) {
			return Yes
		}
		return CantTell
	case l.Not:
		if l.Makers == b.Makers && Shared(l.Names, b.Names) {
			return No
		}
		return CantTell
	case b.Not || l.Makers != b.Makers || !allIn(b.Names, l.Names):
		return No
	case l.Makers: // one of the maker and an own one can have the same name
		return CantTell
	}
	return Yes
}

// ports are the services on one path. A list of the maker as the destination has ports of its own,
// which nobody knows here. The services of the rule don't count then.
func (r *Rule) ports(p Path) List {
	if p.To.Makers {
		return List{Names: []string{Unnamed}, Makers: true, Not: p.To.Not}
	}
	return r.Services
}

// Open says whether the rule lets everybody in, to everywhere and on every port. IPv4 and IPv6 have
// lists of their own, and one of them is enough. some is the same for a rule that has a source, but
// not all.
func (r *Rule) Open() (all, some Answer) {
	if r.Unknown[WhoGoesWhere] != "" || len(r.Paths) == 0 {
		return CantTell, CantTell
	}
	all, some = No, No
	for _, p := range r.Paths {
		ports := r.ports(p)
		wide := ports.open()
		if r.EveryPort && !ports.Not {
			wide = Yes
		}
		wide = min(wide, p.To.open())
		all = max(all, min(p.From.open(), wide))
		switch {
		case p.From.nothing(), p.From.Nobody && !p.From.Not:
			// It is for nobody.
		case p.From.Not && p.From.Unclear: // what is kept out may be everybody
			some = max(some, min(CantTell, wide))
		default:
			some = max(some, wide)
		}
	}
	return all, some
}

// LetsIn says whether the rule opens one of these services to everybody, and where that leads. A
// list that leads nowhere opens nothing, whoever may use it. When IPv4 is open for sure and IPv6
// only maybe, only the destinations of IPv4 are named, and the other way round. unclear says that
// there is such a maybe.
func (r *Rule) LetsIn(services []Service) (result Answer, where []List, unclear bool) {
	if r.Unknown[WhoGoesWhere] != "" || len(r.Paths) == 0 {
		return CantTell, nil, true
	}
	names := make([]string, len(services))
	for i, s := range services {
		names[i] = s.Name
	}
	result = No
	for _, p := range r.Paths {
		ports, one := r.ports(p), p.From.open()
		switch {
		case p.To.nothing(), ports.nothing():
			one = No
		case ports.Makers, ports.Not: // nobody knows here which services these are
			one = min(one, CantTell)
		case !Shared(names, ports.Names):
			one = No
		case p.To.Not && p.To.Unclear: // what is kept out may be everything
			one = min(one, CantTell)
		}
		unclear = unclear || one == CantTell
		if one > result {
			result, where = one, nil
		}
		if one != No && one == result {
			where = append(where, p.To)
		}
	}
	return result, where, unclear
}

// Texts are the services for a sentence.
func Texts(all []Service) string {
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.Shown
	}
	return strings.Join(out, ", ")
}

// Places describes destinations for a sentence. What is left out comes last, so that nobody reads a
// destination after it as left out too.
func Places(all []List) string {
	var out, but []string
	for _, l := range all {
		list, text := &out, shown(l)
		if l.Not {
			list, text = &but, "everything but "+text
		}
		if !slices.Contains(*list, text) { // often IPv4 and IPv6 have the same
			*list = append(*list, text)
		}
	}
	return strings.Join(append(out, but...), " and ")
}

func shown(l List) string {
	if l.Shown != "" {
		return l.Shown
	}
	return strings.Join(checks.Names(l.Names), ", ")
}

// Hides says whether rule a matches every packet that rule b matches, judged by the names of the
// objects only. IPv4 and IPv6 have lists of their own, so each of the two has to be covered.
func Hides(a, b *Rule) Answer {
	unsure := a.On == CantTell || a.Unknown[WhetherOn] != ""
	if a.On == No && !unsure {
		return No
	}
	if a.Unknown[WhatComesFirst] != "" || b.Unknown[WhatComesFirst] != "" {
		return CantTell
	}
	result, applies, perhaps := min(a.In.Covers(b.In), a.Out.Covers(b.Out)), false, false
	if result == No || a.Period != "" && a.Period != b.Period {
		return No
	}
	if len(a.Paths) == 0 || len(a.Paths) != len(b.Paths) {
		return CantTell
	}
	for i, theirs := range b.Paths {
		from, to := theirs.From, theirs.To
		if from.nothing() || to.nothing() || !to.Makers && len(b.Services.Names) > 0 && b.Services.nothing() {
			continue // b lets nothing of this kind through
		}
		mine := a.Paths[i]
		reach := mine.To.Covers(to)
		if mine.To.Makers && mine.To.Not && !to.Makers && !b.Services.Everything() {
			reach = max(reach, CantTell) // what a leaves out has ports of its own, maybe others than b's
		}
		one := min(mine.From.Covers(from), reach)
		if !mine.To.Makers {
			ports := a.Services.Covers(b.ports(theirs))
			if to.Makers && !to.Not && !a.Services.nothing() {
				ports = max(ports, CantTell) // the list of the maker may have no other ports than these
			}
			one = min(one, ports)
		}
		if one == No && (from.Not && from.Unclear || to.Not && to.Unclear) {
			perhaps = true // what b leaves out may be everything, and then b lets nothing of this kind through
			continue
		}
		result, applies = min(result, one), true
	}
	if !applies {
		return No
	}
	if perhaps || unsure || a.Limited || a.Ends || a.Skipped || b.Marks || b.Midway && !a.Midway && a.Allows != No {
		return min(result, CantTell)
	}
	return result
}
