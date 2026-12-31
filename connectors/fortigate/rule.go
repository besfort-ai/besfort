// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// answer is what is known about a question.
type answer = rules.Answer

const (
	no       = rules.No
	cantTell = rules.CantTell
	yes      = rules.Yes
)

// neededFor are the fields without which a question about a policy can't be answered.
var neededFor = map[rules.Question][]string{
	rules.WhetherOn:      {"status"},
	rules.WhoGoesWhere:   whomFields,
	rules.WhatIsLogged:   {"action", "logtraffic"},
	rules.WhatComesFirst: append(slices.Clone(whomFields), "schedule"),
	rules.WhetherUsed:    {"policyid"},
	rules.WhenUsed:       {"policyid", "last_used"},
}

var words = rules.Words{Rule: "policy", Everybody: "source all", Everywhere: "Source all, destination all", EveryService: "service ALL"}

// translator turns policies into the common form of a rule.
type translator struct {
	in              ReviewInput
	now             time.Time
	outside, inside func(interfaces []string) answer // whether one of them faces the internet, and whether your own traffic can come in there
	services        openedBy
	hits            map[int]PolicyHits
	oneWay          bool // see countsOneWay
}

func (f translator) rule(i int) rules.Rule {
	p := f.in.Policies[i]
	r := p.lists()
	r.Label = f.in.policyLabel(i)
	if !p.Enabled {
		return r // the rest plays no part
	}
	var when string
	r.Over, when, r.EndUnclear = f.in.ending(p, f.now)
	r.TimesUnread = f.in.unscheduled(p)
	r.More = p.inside + when
	r.FromInternet, r.ToInternet, r.FromInside = f.outside(p.From), f.outside(p.To), f.inside(p.From)
	if p.missing([]string{"srcintf"}) {
		r.FromInternet, r.FromInside = cantTell, cantTell
	}
	if p.missing([]string{"dstintf"}) {
		r.ToInternet = cantTell
	}
	if r.Allows == yes {
		r.EveryPort = f.services.every(p.Services)
		r.MayBeEveryPort = f.in.ServicesUnread != nil && !r.EveryPort &&
			slices.ContainsFunc(p.Services, func(n string) bool { return !riskyInbound[n] || strings.HasPrefix(n, "ALL_") })
	}
	if r.Allows == yes && r.FromInternet != no {
		var plain openPorts
		var certain []somewhere
		everywhere := toEverywhere(&r)
		for _, s := range p.Services {
			all := f.services.of(s)
			o := all.to(everywhere)
			plain, certain = plain|all.ports, also(certain, o.somewhere)
			if len(o.risky) > 0 {
				r.Risky = append(r.Risky, rules.Service{Name: s, Shown: described(s, o.risky)})
			}
			if !o.sure {
				r.Unresolved = append(r.Unresolved, rules.Service{Name: s, Shown: checks.Name(s)})
			}
		}
		r.RiskyNote = f.services.onlyFor(certain, plain)
	}
	r.Logs, r.NoLog = p.logs()
	f.use(p, &r)
	return r
}

// toEverywhere reports whether a policy is from everybody to everywhere over IPv4. The destinations in
// a service are for IPv4.
func toEverywhere(r *rules.Rule) bool {
	return r.Paths[0].From.Everything() && r.Paths[0].To.Everything()
}

// use fills in what the hit counter says.
func (f translator) use(p Policy, r *rules.Rule) {
	h := f.hits[p.ID]
	r.Hits, r.LastUsed = h.HitCount, h.LastUsed
	// The counters go up when a new connection matches. A session that is still open is use too.
	r.InUse = h.ActiveSessions != nil && *h.ActiveSessions > 0
	if h.ActiveSessions == nil {
		r.UseNote = " The FortiGate did not say whether a session is still open."
	}
	r.MayBeUsed = f.oneWay && p.Action == "ipsec" || h.HitCount != nil && *h.HitCount == 0 && h.Bytes != nil && *h.Bytes > 0
	if missing := (Policy{NotSent: h.NotSent}).firstMissing(neededFor[rules.WhenUsed]); missing != "" && r.Unknown[rules.WhenUsed] == "" {
		r.Unknown[rules.WhenUsed] = missing
	}
}

// lists has what the policy says about itself: what it does, where, and for whom.
func (p Policy) lists() rules.Rule {
	r := rules.Rule{
		Action: p.Action, ActionShown: actionName(p.Action),
		In: listOf(p.From, "any"), Out: listOf(p.To, "any"),
		Paths:    []rules.Path{{From: p.src(false), To: p.dst(false)}, {From: p.src(true), To: p.dst(true)}},
		Services: listOf(p.Services, "ALL"),
		Limited:  p.limited(),
		Ends:     p.Expires != "",
		Unknown:  map[rules.Question]string{},
	}
	r.Services.Not = p.negates("service")
	for q, fields := range neededFor {
		if missing := p.firstMissing(fields); missing != "" {
			r.Unknown[q] = missing
		}
	}
	switch {
	case r.Unknown[rules.WhetherOn] != "":
	case p.Enabled:
		r.On = yes
	default:
		r.On = no
	}
	switch {
	case p.missing([]string{"action"}):
	case p.Action == "accept":
		r.Allows = yes
	default:
		r.Allows = no
	}
	if p.Schedule != "always" {
		r.Period = p.Schedule
	}
	return r
}

// listOf is a list of names. word is what FortiOS calls everything there.
func listOf(names []string, word string) rules.List {
	return rules.List{Names: names, All: slices.Contains(names, word)}
}

// src and dst are the two sides of the policy in IPv4, or in IPv6 with six.
func (p Policy) src(six bool) rules.List {
	if six {
		return p.side("srcaddr6", p.Sources6, "internet-service6-src", p.from6)
	}
	return p.side("srcaddr", p.Sources, "internet-service-src", p.SourceServices)
}

func (p Policy) dst(six bool) rules.List {
	if six {
		return p.side("dstaddr6", p.Destinations6, "internet-service6", p.to6)
	}
	return p.side("dstaddr", p.Destinations, "internet-service", p.InternetServices)
}

func (p Policy) side(field string, addresses []string, internet string, services []string) rules.List {
	if len(services) > 0 {
		return rules.List{Names: services, Makers: true, Not: p.negates(internet)}
	}
	l := listOf(addresses, "all")
	l.Not, l.Unclear = p.negates(field), slices.Contains(p.unclearLists, field)
	l.Nobody = !slices.ContainsFunc(addresses, func(n string) bool { return n != "none" })
	return l
}

// negates reports whether a list of the policy is negated. Without the names of the lists, any
// of them can be.
func (p Policy) negates(field string) bool {
	return p.Negated && (p.negatedLists == nil || slices.Contains(p.negatedLists, field))
}

// limited reports whether the policy applies to less than its interfaces, addresses, internet
// services, services and schedule say.
func (p Policy) limited() bool {
	return len(p.Users) > 0 || slices.ContainsFunc(p.OtherLimits, func(l string) bool {
		field, _, _ := strings.Cut(l, ":")
		return field != "internet-service6" && field != "internet-service6-src"
	})
}

// knownLogging is false when the FortiGate didn't send how the policy logs, or with a word that the relay doesn't know.
func (p Policy) knownLogging() bool {
	return slices.Contains([]string{"all", "utm", "disable"}, p.Logging)
}

// logs says whether the policy logs the traffic that it allows, and if not, why.
func (p Policy) logs() (answer, string) {
	switch {
	case p.Logging == "disable":
		return no, "Allowed traffic leaves no log entry, so it cannot be investigated later."
	case !p.knownLogging() || p.Logging == "utm" && (p.ProfileGroup != "" || !p.inspected() && p.profilesUnsent()):
		return cantTell, ""
	case p.Logging == "utm" && !p.inspected(): // "Security events" logs nothing then
		return no, "It logs security events only, and those come from security profiles, but " + p.noProfile() + ". So allowed traffic leaves no log entry."
	}
	return yes, ""
}

// profilesUnsent reports whether the FortiGate left out what says whether there is a security profile.
func (p Policy) profilesUnsent() bool {
	return p.missing(utmFields[:1]) || p.NoProfileChosen && p.missing(utmFields)
}

// noProfile says why no security profile looks at the traffic.
func (p Policy) noProfile() string {
	if p.NoProfileChosen {
		return "security profiles are switched on, but none is chosen"
	}
	return "it has no security profile"
}
