// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// What the names say about two lists. "Can't tell" is no way out where the answer is clear.
func TestListCovers(t *testing.T) {
	list := func(names ...string) List { return List{Names: names, All: slices.Contains(names, "all")} }
	not := func(names ...string) List { return List{Names: names, All: slices.Contains(names, "all"), Not: true} }
	service := func(names ...string) List { return List{Names: names, Makers: true} }
	unclear := func(names ...string) List { return List{Names: names, Unclear: true} }
	for i, x := range []struct {
		a, b List
		want Answer
	}{
		{list("all"), not("LAN"), Yes},
		{list("all"), service("Tor"), Yes},
		{list("LAN", "DMZ"), list("LAN"), Yes},
		{list("LAN"), list("LAN", "DMZ"), No},
		{list("LAN"), list("all"), No},
		{list("LAN"), not("LAN"), No},
		{list("LAN"), service("LAN"), No},
		{list(), list("LAN"), No},
		{list("LAN"), list(), No}, // an empty list and one with a name are not the same thing
		{list(), list(), Yes},
		{not("LAN"), list("all"), No},
		{not("all"), list("LAN"), No},
		{not("LAN"), list("LAN", "DMZ"), No},
		{not("LAN"), list("DMZ"), CantTell}, // the two may share addresses
		{not("LAN"), not("LAN", "DMZ"), Yes},
		{not("LAN", "DMZ"), not("LAN"), CantTell}, // DMZ may be a part of LAN
		{not("LAN"), service("LAN"), CantTell},    // the same name, but two different things
		{unclear("feed"), list("LAN"), CantTell},  // it may stand for everything
		{unclear("feed"), list("all"), CantTell},
		{unclear("feed"), not("LAN"), CantTell},
		{unclear("feed"), service("Tor"), CantTell},
		{unclear("feed"), list("feed"), Yes},
		{list("LAN"), unclear("feed"), No},
		{List{Names: []string{"feed"}, Unclear: true, Not: true}, list("all"), No},
		{List{Names: []string{"feed"}, Unclear: true, Not: true}, list("feed"), No},
		{service("Tor"), list("all"), No},
		{service("Tor"), service("Mail"), No},
		{service("Tor"), service("Tor"), CantTell}, // one may be FortiGuard's and one your own
		{service("Tor"), service(Unnamed), CantTell},
		{service(Unnamed), service("Tor"), CantTell},
		{List{Names: []string{"Tor"}, Makers: true, Not: true}, List{Names: []string{"Tor"}, Makers: true, Not: true}, CantTell},
	} {
		if got := x.a.Covers(x.b); got != x.want {
			t.Errorf("%d: %+v covers %+v: %d, want %d", i, x.a, x.b, got, x.want)
		}
	}
}

// Who gets everywhere on every port, and where RDP is open to everybody.
func TestOpenAndLetsIn(t *testing.T) {
	list := func(names ...string) List { return List{Names: names, All: slices.Contains(names, "all")} }
	all, lan := list("all"), list("lan")
	but := func(l List, unclear bool) List { l.Not, l.Unclear = true, unclear; return l }
	unclear := func(l List) List { l.Unclear = true; return l }
	nobody := List{Names: []string{"none"}, Nobody: true}
	tor := List{Names: []string{"Tor"}, Makers: true}
	for name, x := range map[string]struct {
		from, to, services List
		everyPort          bool
		all, some, rdp     Answer
	}{
		"everybody, everywhere, every port": {all, all, all, false, Yes, Yes, No},
		"some":                              {lan, all, all, false, No, Yes, No},
		"nobody":                            {nobody, all, all, false, No, No, No},
		"everybody but nobody":              {but(nobody, false), all, all, false, CantTell, Yes, No},
		"no source":                         {list(), all, all, false, No, No, No},
		"everybody left out":                {but(all, false), all, all, false, No, No, No},
		"all but the lan":                   {but(lan, false), all, all, false, CantTell, Yes, No},
		"all but maybe everybody":           {but(lan, true), all, all, false, CantTell, CantTell, No},
		"maybe everybody":                   {unclear(lan), all, all, false, CantTell, Yes, No},
		"a list of the maker":               {tor, all, all, false, No, Yes, No},
		"every port by other names":         {all, all, list("low", "high"), true, Yes, Yes, No},
		"some, every port by other names":   {lan, all, list("low", "high"), true, No, Yes, No},
		"everything but every port":         {all, all, but(list("low", "high"), false), true, CantTell, CantTell, CantTell},
		"not every port":                    {all, all, list("RDP"), false, No, No, Yes},
		"to one place":                      {all, lan, list("RDP"), false, No, No, Yes},
		"to nowhere":                        {all, list(), list("RDP"), false, No, No, No},
		"to all but the lan":                {all, but(lan, false), list("RDP"), false, No, No, Yes},
		"to all but maybe everything":       {all, but(lan, true), list("RDP"), false, No, No, CantTell},
		"another service to maybe nowhere":  {all, but(lan, true), list("DNS"), false, No, No, No},
		"some to maybe nowhere":             {lan, but(lan, true), list("RDP"), false, No, No, No},
		"to a list of the maker":            {all, tor, list("RDP"), false, No, No, CantTell},
	} {
		r := Rule{Paths: []Path{{x.from, x.to}}, Services: x.services, EveryPort: x.everyPort}
		everybody, some := r.Open()
		rdp, where, maybe := r.LetsIn([]Service{{Name: "RDP"}})
		if everybody != x.all || some != x.some || rdp != x.rdp || maybe != (rdp == CantTell) || (len(where) > 0) != (rdp != No) {
			t.Errorf("%s: open to all %d, to some %d, RDP %d to %v, want %d, %d, %d", name, everybody, some, rdp, where, x.all, x.some, x.rdp)
		}
	}
	// One of IPv4 and IPv6 is enough, and only the places that are open for sure are named.
	r := Rule{Paths: []Path{{all, but(lan, true)}, {all, lan}}, Services: list("RDP")}
	if rdp, where, maybe := r.LetsIn([]Service{{Name: "RDP"}}); rdp != Yes || !maybe || len(where) != 1 || where[0].Not {
		t.Errorf("open over IPv6, and maybe over IPv4: %d to %v, %t", rdp, where, maybe)
	}
}

func TestHidesWithUnclearRules(t *testing.T) {
	all, lan, wan := List{Names: []string{"all"}, All: true}, List{Names: []string{"lan"}}, List{Names: []string{"wan"}}
	paths := []Path{{From: all, To: all}}
	base := Rule{On: Yes, In: lan, Out: wan, Paths: paths, Services: all}
	but := func(change func(*Rule)) *Rule { r := base; change(&r); return &r }
	for name, x := range map[string]struct {
		a, b *Rule
		want Answer
	}{
		"the same":                           {&base, &base, Yes},
		"off":                                {but(func(r *Rule) { r.On = No }), &base, No},
		"nobody knows whether it is on":      {but(func(r *Rule) { r.On = CantTell }), &base, CantTell},
		"nobody filled in whether it is on":  {but(func(r *Rule) { r.On = Rule{}.On }), &base, CantTell},
		"off, whatever else is missing":      {but(func(r *Rule) { r.On, r.Unknown = No, map[Question]string{WhatComesFirst: "x"} }), &base, No},
		"left out at times":                  {but(func(r *Rule) { r.Skipped = true }), &base, CantTell},
		"on, but nobody could read it":       {but(func(r *Rule) { r.Unknown = map[Question]string{WhetherOn: "status"} }), &base, CantTell},
		"off, but nobody could read it":      {but(func(r *Rule) { r.On, r.Unknown = No, map[Question]string{WhetherOn: "status"} }), &base, CantTell},
		"after one that is":                  {&base, but(func(r *Rule) { r.Skipped = true }), Yes},
		"also within a connection":           {but(func(r *Rule) { r.Allows = Yes }), but(func(r *Rule) { r.Midway = true }), CantTell},
		"both of them":                       {but(func(r *Rule) { r.Allows, r.Midway = Yes, true }), but(func(r *Rule) { r.Midway = true }), Yes},
		"after one that allows nothing":      {but(func(r *Rule) { r.Allows = No }), but(func(r *Rule) { r.Midway = true }), Yes},
		"all but one way in":                 {but(func(r *Rule) { r.In = List{Names: []string{"dmz"}, Not: true} }), &base, CantTell},
		"all but one way out":                {but(func(r *Rule) { r.Out = List{Names: []string{"dmz"}, Not: true} }), &base, CantTell},
		"another way in, and an unclear out": {but(func(r *Rule) { r.In, r.Out = wan, List{Names: []string{"dmz"}, Not: true} }), &base, No},
	} {
		if got := Hides(x.a, x.b); got != x.want {
			t.Errorf("%s: %d, want %d", name, got, x.want)
		}
	}
}

// A rule whose addresses nobody filled in is neither open nor closed.
func TestRuleWithoutPaths(t *testing.T) {
	all := List{Names: []string{"all"}, All: true}
	full := Rule{On: Yes, In: all, Out: all, Services: all, Paths: []Path{{From: all, To: all}, {From: all, To: all}}}
	empty := full
	empty.Paths = nil
	for r, want := range map[*Rule]Answer{&empty: CantTell, &full: Yes} {
		if all, some := r.Open(); all != want || some != want {
			t.Errorf("%d paths, open: %v and %v", len(r.Paths), all, some)
		}
	}
	if one, where, unclear := empty.LetsIn([]Service{{Name: "RDP"}}); one != CantTell || where != nil || !unclear {
		t.Errorf("lets in: %v %v %t", one, where, unclear)
	}
	if a, b, c := Hides(&empty, &full), Hides(&full, &empty), Hides(&empty, &empty); a != CantTell || b != CantTell || c != CantTell || Hides(&full, &full) != Yes {
		t.Errorf("hides: %v %v %v", a, b, c)
	}
}

// The lists of a rule can be very long. To compare two of them must not take minutes, because
// nothing stops it in between.
func TestLongLists(t *testing.T) {
	list := func(from, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("address %d", from+i)
		}
		return out
	}
	const many = 200_000
	began := time.Now()
	for name, x := range map[string]struct {
		a, b List
		want Answer
	}{
		"the same":            {List{Names: list(0, many)}, List{Names: list(0, many)}, Yes},
		"one missing":         {List{Names: list(0, many)}, List{Names: list(1, many)}, No},
		"nothing in common":   {List{Names: list(0, many), Not: true}, List{Names: list(many, many)}, CantTell},
		"one in common":       {List{Names: list(0, many), Not: true}, List{Names: list(many-1, many)}, No},
		"both negated":        {List{Names: list(1, many-1), Not: true}, List{Names: list(0, many), Not: true}, Yes},
		"both negated, other": {List{Names: list(0, many), Not: true}, List{Names: list(1, many), Not: true}, CantTell},
	} {
		if got := x.a.Covers(x.b); got != x.want {
			t.Errorf("%s: %d, want %d", name, got, x.want)
		}
	}
	// For one name against a long list, a map of the list would take much longer than a look at each.
	long, short := List{Names: list(0, many)}, List{Names: []string{"server"}}
	not := List{Names: long.Names, Not: true}
	if n := testing.AllocsPerRun(1, func() {
		if long.Covers(short) != No || not.Covers(short) != CantTell {
			t.Error("a name that is not in the list")
		}
	}); n > 10 {
		t.Errorf("one name against a long list made %v things in memory", n)
	}
	// Half of the services of a rule are harmless, the other half is unknown.
	r := Rule{Paths: []Path{{List{Names: []string{"all"}, All: true}, List{Names: []string{"server"}}}}, Services: List{Names: list(0, many)}}
	services := func(from int) []Service {
		out := make([]Service, many)
		for i, name := range list(from, many) {
			out[i].Name = name
		}
		return out
	}
	if open, _, _ := r.LetsIn(services(many)); open != No {
		t.Errorf("no such service: %d", open)
	}
	if open, _, _ := r.LetsIn(services(many - 1)); open != Yes {
		t.Errorf("one such service: %d", open)
	}
	// Looking for each name in the whole list would take minutes.
	if took := time.Since(began); took > 40*time.Second {
		t.Errorf("it took %s", took)
	}
}
